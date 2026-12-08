"""지정한 Wi-Fi 인터페이스로 직결 시험 WAN 서버에 프로토콜별 요청 한 번을 보낸다."""
import argparse
import ipaddress
import json
import socket
import selectors
import struct
import time
import uuid


def exchange(index, local_ip, run_id):
    ipaddress.IPv4Address(local_ip)
    nonce = uuid.UUID(run_id).hex.encode()
    request, expected = b"RDT1 Q " + nonce, b"RDT1 R " + nonce
    results = {}
    for protocol, kind in (("TCP", socket.SOCK_STREAM), ("UDP", socket.SOCK_DGRAM)):
        with socket.socket(socket.AF_INET, kind) as sock:
            sock.settimeout(4)
            sock.setsockopt(socket.IPPROTO_IP, 31, struct.pack("!I", index))
            sock.bind((local_ip, 0))
            try:
                sock.connect(("198.18.0.1", 45831))
                sock.sendall(request)
                data = sock.recv(256)
                if protocol == "TCP":
                    while data and len(data) < len(expected):
                        block = sock.recv(len(expected) - len(data))
                        if not block:
                            break
                        data += block
                results[protocol] = "PASS" if data == expected else "INCONCLUSIVE"
            except OSError as exc:
                results[protocol] = "INCONCLUSIVE"
                results[protocol + "_error"] = type(exc).__name__
    return results


def receive_forward(index, local_ip, run_id):
    nonce = uuid.UUID(run_id).hex.encode()
    remote = "198.18.0.1"
    port = 45831
    request, reply = b"RDT1 Q " + nonce, b"RDT1 R " + nonce
    results = {"TCP": "INCONCLUSIVE", "UDP": "INCONCLUSIVE"}
    with (socket.socket() as tcp, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp,
          socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as trigger, selectors.DefaultSelector() as selector):
        for sock in (tcp, udp, trigger):
            sock.setsockopt(socket.IPPROTO_IP, 31, struct.pack("!I", index))
            sock.bind((local_ip, 0 if sock is trigger else port))
        tcp.listen(1)
        selector.register(tcp, selectors.EVENT_READ)
        selector.register(udp, selectors.EVENT_READ)
        trigger.sendto(b"RDT1 START " + nonce, (remote, port))
        deadline = time.monotonic() + 12
        while time.monotonic() < deadline and "INCONCLUSIVE" in results.values():
            for key, _ in selector.select(max(0, deadline - time.monotonic())):
                if key.fileobj is udp:
                    data, peer = udp.recvfrom(512)
                    if peer[0] == remote and data == request:
                        udp.sendto(reply, peer)
                        results["UDP"] = "PASS"
                else:
                    conn, peer = tcp.accept()
                    with conn:
                        if peer[0] == remote:
                            conn.settimeout(2)
                            try:
                                with conn.makefile("rb") as stream:
                                    if stream.read(len(request)) == request:
                                        conn.sendall(reply)
                                        results["TCP"] = "PASS"
                            except OSError:
                                continue
    return results


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("index", type=int)
    parser.add_argument("source")
    parser.add_argument("run_id")
    parser.add_argument("--forward", action="store_true")
    parser.add_argument("--dns-gateway", type=ipaddress.IPv4Address)
    parser.add_argument("--performance", nargs=2, type=int, metavar=("BYTES", "BPS"))
    args = parser.parse_args()
    run = receive_forward if args.forward else exchange
    results = {}
    if args.performance:
        import lan_peer
        size, rate = args.performance
        prefix = b"RDT2 PERF " + uuid.UUID(args.run_id).hex.encode()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as trigger:
            trigger.setsockopt(socket.IPPROTO_IP, 31, struct.pack("!I", args.index))
            trigger.bind((args.source, 0))
            trigger.settimeout(5)
            trigger.connect(("198.18.0.1", 45831))
            trigger.send(prefix + struct.pack("!II", size, rate))
            if trigger.recv(256) != prefix:
                raise ValueError("WAN 단말의 시험 ID 불일치")
        results["performance"] = lan_peer.measure(args.source, "198.18.0.1", args.run_id, index=args.index,
                                                  size=size, rate=rate, port=45832, stream=True)
    if args.dns_gateway:
        import dns_probe
        results["dns"] = dns_probe.measure(args.index, args.source, str(args.dns_gateway), args.run_id)
    results.update(run(args.index, args.source, args.run_id))
    print(json.dumps(results))
