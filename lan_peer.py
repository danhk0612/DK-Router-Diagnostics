"""독립 USB LAN 단말과 선택한 Wi-Fi 사이의 제한된 양방향 전송 시험."""
import argparse
import hashlib
import json
import math
import socket
import statistics
import struct
import time
import uuid


PORT = 45831
BLOCK = 8192


def compare_measurements(client, server, run_id):
    if (client["run_id"] != run_id or server["run_id"] != run_id or
            client["cap_bps"] != server["cap_bps"] or client["udp_count"] != server["udp_count"]):
        raise ValueError("양단의 시험 ID 또는 전송 조건이 다릅니다.")
    directions = {}
    for name, tx, rx in (("upload", client["sent"], server["received"]),
                         ("download", server["sent"], client["received"])):
        if (tx["bytes"] != rx["bytes"] or not 4096 <= tx["bytes"] <= 4194304 or
                tx["sha256"] != rx["sha256"] or len(tx["sha256"]) != 64 or
                not all(math.isfinite(v["seconds"]) and v["seconds"] > 0 for v in (tx, rx))):
            raise ValueError("양단의 전송량, 해시 또는 측정 시간이 일치하지 않습니다.")
        seconds = max(tx["seconds"], rx["seconds"])
        directions[name] = dict(bytes=tx["bytes"], seconds=seconds, mbps=tx["bytes"] * 8 / seconds / 1e6)
    count = client["udp_count"]
    returned = client["udp"]["unique_received"]
    arrived = server["udp"]["unique_received"]
    if not 0 <= returned <= arrived <= count or count != 20:
        raise ValueError("양단 UDP 수신 개수가 올바르지 않습니다.")
    result = dict(cap_bps=client["cap_bps"], tcp=directions, udp=dict(sent=count, arrived=arrived,
                returned=returned, roundtrip_missing=count-returned, median_rtt_ms=client["udp"]["median_rtt_ms"] or None))
    if "stream" in client or "stream" in server:
        rates = {}
        for name, sender, receiver in (("upload", client, server), ("download", server, client)):
            if not sender.get("stream") or not receiver.get("stream"):
                raise ValueError("양단 UDP 전송률 기록이 필요합니다.")
            sent = sender["stream"]["sent"]
            received = receiver["stream"]["received"]
            unique, span = received["packets"], received["span_seconds"]
            planned = min(sender["sent"]["bytes"] // 1024, 256)
            no_peer = name == "download" and server["stream"]["received"]["packets"] == 0
            if (sent != (0 if no_peer else planned) or not 0 <= unique <= sent
                    or not math.isfinite(span) or span < 0):
                raise ValueError("UDP 개수 또는 측정 시간 오류")
            rates[name] = dict(sent=sent, received=unique, missing=sent-unique, bytes=unique*1024,
                               mbps=(unique-1)*1024*8/span/1e6 if unique > 1 and span > 0 else None)
        result["udp_stream"] = rates
    return result


def udp_stream(control, udp, auth, remote, server, count, rate):
    """방향마다 다른 표지와 순번을 사용하고 TCP로 양단의 수신 준비를 동기화한다."""
    padding = bytes(1024 - len(auth) - 3)

    def send(address, direction):
        for n in range(count):
            start = time.perf_counter()
            udp.sendto(auth + direction + struct.pack("!H", n) + padding, address)
            time.sleep(max(0, 8192 / rate - (time.perf_counter() - start)))
        return count

    def receive(address, direction):
        seen = set()
        first = last = None
        peer = None
        deadline = time.perf_counter() + count * 8192 / rate + 2
        while len(seen) < count and time.perf_counter() < deadline:
            try:
                data, source = udp.recvfrom(2048)
            except TimeoutError:
                continue
            if source[0] != address or (peer and peer != source) or (not server and source != remote):
                continue
            if len(data) != 1024 or not data.startswith(auth + direction) or data[len(auth)+3:] != padding:
                continue
            n = struct.unpack_from("!H", data, len(auth)+1)[0]
            if n >= count or n in seen:
                continue
            last = time.perf_counter()
            if first is None:
                first = last
            peer = source
            seen.add(n)
        return dict(packets=len(seen), span_seconds=last-first if seen else 0), peer

    if server:
        control.sendall(b"U")
        received, address = receive(remote, b"U")
        control.sendall(b"D" if address else b"0")
        if control.recv(1) != b"R":
            raise ValueError("UDP 수신 준비 확인 실패")
        sent = send(address, b"D") if address else 0
    else:
        if control.recv(1) != b"U":
            raise ValueError("UDP 송신 준비 확인 실패")
        sent = send(remote, b"U")
        marker = control.recv(1)
        if marker not in (b"D", b"0"):
            raise ValueError("UDP 방향 전환 확인 실패")
        control.sendall(b"R")
        received = receive(remote[0], b"D")[0] if marker == b"D" else dict(packets=0, span_seconds=0)
    return dict(sent=sent, received=received)


def transfer(sock, size, send, rate):
    digest = hashlib.sha256()
    chunk = bytes(range(256)) * (BLOCK // 256)
    start = time.perf_counter()
    total = 0
    while total < size:
        amount = min(BLOCK, size - total)
        if send:
            data = chunk[:amount]
            sock.sendall(data)
        else:
            data = sock.recv(amount)
            if not data:
                raise EOFError("전송 중 연결 종료")
        digest.update(data)
        total += len(data)
        if send:
            time.sleep(max(0, total * 8 / rate - (time.perf_counter() - start)))
    return {"bytes": total, "seconds": time.perf_counter() - start, "sha256": digest.hexdigest()}


def udp_trials(sock, request, remote, server):
    delays, seen = [], set()
    end = time.perf_counter() + 6
    for n in range(20):
        payload = request + bytes([n])
        start = time.perf_counter()
        if not server:
            sock.sendto(payload, remote)
        while time.perf_counter() < (end if server else start + 0.2):
            try:
                data, peer = sock.recvfrom(512)
            except TimeoutError:
                continue
            if server:
                if peer[0] == remote and len(data) == len(request) + 1 and data[:-1] == request and data[-1] < 20:
                    seen.add(data[-1])
                    sock.sendto(data, peer)
                    break
            elif peer == remote and data == payload:
                seen.add(n)
                delays.append((time.perf_counter() - start) * 1000)
                break
    return {"unique_received": len(seen), "median_rtt_ms": statistics.median(delays) if delays else None}


def measure(local, peer, run_id, *, device=None, index=None, size=262144, rate=4194304, ready=None, port=PORT,
            stream=False):
    if not 4096 <= size <= 4194304 or not 65536 <= rate <= 8388608 or size * 8 / rate > 8:
        raise ValueError("방향별 전송량 4KiB~4MiB, 속도 64K~8Mbit/s, 최대 8초를 확인하세요.")
    server = device is not None
    auth = uuid.UUID(run_id).bytes
    header = auth + struct.pack("!II", size, rate)
    count = min(size // 1024, 256)
    stream_result = None
    with socket.socket() as tcp, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        for sock in (tcp, udp):
            if server:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, device.encode() + b"\0")
            else:
                sock.setsockopt(socket.IPPROTO_IP, 31, struct.pack("!I", index))
            sock.bind((local, port if server else 0))
        tcp.settimeout(55 if server else 5)
        udp.settimeout(0.1)
        if server:
            tcp.listen(1)
            ready(local)
            conn, source = tcp.accept()
            with conn:
                conn.settimeout(10)
                if source[0] != peer or conn.recv(len(header), socket.MSG_WAITALL) != header:
                    raise ValueError("시험 단말 또는 검사 ID 불일치")
                incoming = transfer(conn, size, False, rate)
                outgoing = transfer(conn, size, True, rate)
                datagrams = udp_trials(udp, auth, peer, True)
                if stream:
                    stream_result = udp_stream(conn, udp, auth, peer, True, count, rate)
        else:
            tcp.connect((peer, port))
            tcp.settimeout(10)
            tcp.sendall(header)
            outgoing = transfer(tcp, size, True, rate)
            incoming = transfer(tcp, size, False, rate)
            datagrams = udp_trials(udp, auth, (peer, port), False)
            if stream:
                stream_result = udp_stream(tcp, udp, auth, (peer, port), False, count, rate)
    result = dict(run_id=run_id, sent=outgoing, received=incoming, udp=datagrams, udp_count=20, cap_bps=rate)
    if stream:
        result["stream"] = stream_result
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    for field in ("local", "peer", "run_id"):
        parser.add_argument(field)
    parser.add_argument("--index", type=int, required=True)
    args = parser.parse_args()
    print(json.dumps(measure(args.local, args.peer, args.run_id, index=args.index)))
