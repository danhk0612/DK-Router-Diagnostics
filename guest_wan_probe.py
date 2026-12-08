"""독립 WAN 게스트에서 단일 DHCP 클라이언트와 검사 ID가 일치하는 왕복만 처리한다."""
import base64
import io
import json
from pathlib import Path
import selectors
import socket
import subprocess
import struct
import sys
import time
import zlib
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, "/run/rdt-deps.zip")
import dpkt
import dns_probe
from wan_lease import LEASE, SERVER, response

PORT = 45831


def signal(tag, value):
    with open("/dev/ttyS0", "wb", buffering=0) as serial:
        serial.write(b"\n" + tag.encode() + b" " + json.dumps(value).encode() + b"\n")


def forward_probe(interface, request, reply):
    completed = []
    for name, kind in (("TCP", socket.SOCK_STREAM), ("UDP", socket.SOCK_DGRAM)):
        with socket.socket(socket.AF_INET, kind) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, interface.encode() + b"\0")
            sock.bind((str(SERVER), 0))
            sock.settimeout(3)
            try:
                sock.connect((str(LEASE), PORT))
                sock.sendall(request)
                flags = socket.MSG_WAITALL if name == "TCP" else 0
                if sock.recv(len(reply) if flags else 512, flags) == reply:
                    completed.append(name)
            except OSError:
                continue
    return completed


def trial(mac, peer, run_id, direction="outbound"):
    nics = [p for p in Path("/sys/class/net").iterdir() if p.name != "lo"]
    if len(nics) != 1 or (nics[0] / "address").read_text().strip() != mac:
        raise ValueError("USB identity mismatch")
    nic = nics[0]
    if not any((p / "idVendor").exists() for p in nic.resolve().parents):
        raise ValueError("Not a USB interface")
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        route = subprocess.run(["ip", "-j", "route", "get", str(LEASE)], capture_output=True)
        if route.returncode == 0:
            break
        time.sleep(0.5)
    path = json.loads(route.stdout or b"[{}]")[0]
    if path.get("prefsrc") != str(SERVER) or path.get("dev") != nic.name or "gateway" in path:
        raise ValueError("WAN direct route unavailable")
    subprocess.run(["ip", "neigh", "replace", str(LEASE), "lladdr", peer.hex(":"),
                    "nud", "permanent", "dev", nic.name], check=True)
    nonce = run_id.encode()
    request, reply = b"RDT1 Q " + nonce, b"RDT1 R " + nonce
    done, offers, events = set(), set(), []
    performance = None
    capture = io.BytesIO()
    writer = dpkt.pcapng.Writer(capture)
    deadline = time.monotonic() + 150
    with ThreadPoolExecutor(max_workers=1) as workers, selectors.DefaultSelector() as selector, socket.socket(socket.AF_PACKET, socket.SOCK_RAW,
            socket.htons(3)) as tap, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as dhcp, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp, socket.socket() as tcp, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as dns:
        tap.bind((nic.name, 0))
        for sock in (dhcp, udp, tcp):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, nic.name.encode() + b"\0")
        dhcp.bind(("", 67))
        udp.bind((str(SERVER), PORT))
        tcp.bind((str(SERVER), PORT))
        tcp.listen(2)
        for sock in (tap, dhcp, udp, tcp):
            selector.register(sock, selectors.EVENT_READ)
        if direction == "dns":
            dns.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, nic.name.encode() + b"\0")
            dns.bind((str(SERVER), 53))
            selector.register(dns, selectors.EVENT_READ)
        signal("RDT_WAN_READY", run_id)
        while time.monotonic() < deadline:
            for key, _ in selector.select(0.5):
                sock = key.fileobj
                if sock is tap:
                    frame = tap.recv(2048)
                    if peer not in (frame[:6], frame[6:12]) or capture.tell() > 131072:
                        continue
                    try:
                        ip = dpkt.ethernet.Ethernet(frame).data
                    except dpkt.UnpackError:
                        continue
                    segment = getattr(ip, "data", None)
                    if isinstance(segment, (dpkt.udp.UDP, dpkt.tcp.TCP)) and (
                        PORT in (segment.sport, segment.dport) or {segment.sport, segment.dport} == {67, 68}
                        or (direction == "dns" and 53 in (segment.sport, segment.dport))
                    ):
                        writer.writepkt(frame)
                elif sock is dhcp:
                    data, source = dhcp.recvfrom(4096)
                    answer = response(data, peer, offers, advertise_dns=direction == "dns") if source == ("0.0.0.0", 68) else None
                    if answer:
                        kind, xid, data = answer
                        dhcp.sendto(data, (str(LEASE), 68))
                        offers.add(xid)
                        if kind == 5 and "ACK" not in events:
                            events.append("ACK")
                            signal("RDT_WAN_LEASE", run_id)
                elif sock is dns:
                    data, source = dns.recvfrom(2048)
                    payload = dns_probe.answer(data, run_id) if source[0] == str(LEASE) else None
                    if payload:
                        dns.sendto(payload, source)
                        label = dpkt.dns.DNS(data).qd[0].name.lower().split("-")[0]
                        if label not in events:
                            events.append(label)
                elif sock is udp:
                    data, source = udp.recvfrom(512)
                    prefix = (b"RDT2 PERF " if data.startswith(b"RDT2 PERF ") else b"RDT1 PERF ") + nonce
                    if (direction == "performance" and performance is None and "ACK" in events and
                            source[0] == str(LEASE) and len(data) == len(prefix) + 8 and data.startswith(prefix)):
                        import lan_peer
                        size, rate = struct.unpack("!II", data[-8:])
                        performance = workers.submit(lan_peer.measure, str(SERVER), str(LEASE), run_id, device=nic.name,
                            size=size, rate=rate, port=PORT + 1, ready=lambda _, token=prefix, addr=source: udp.sendto(token, addr),
                            stream=prefix.startswith(b"RDT2 "))
                    elif (direction == "forward" and "ACK" in events and "trigger" not in events
                            and source[0] == str(LEASE) and data == b"RDT1 START " + nonce):
                        events.append("trigger")
                        done.update(forward_probe(nic.name, request, reply))
                        deadline = min(deadline, time.monotonic() + 3)
                    elif direction != "forward" and source[0] == str(LEASE) and data == request:
                        udp.sendto(reply, source)
                        done.add("UDP")
                else:
                    conn, source = tcp.accept()
                    with conn:
                        if direction == "forward" or source[0] != str(LEASE):
                            continue
                        conn.settimeout(2)
                        try:
                            data = conn.recv(len(request), socket.MSG_WAITALL)
                            if data == request:
                                conn.sendall(reply)
                                done.add("TCP")
                        except OSError:
                            continue
            if direction == "disconnect" and len(done) == 2:
                if "positive" not in events:
                    events.append("positive")
                    signal("RDT_POSITIVE", run_id)
                if "no_carrier" not in events and (nic / "carrier").read_text().strip() == "0":
                    events.append("no_carrier")
                    signal("RDT_NO_CARRIER", run_id)
                    deadline = min(deadline, time.monotonic() + 18)
            elif len(done) == 2:
                deadline = min(deadline, time.monotonic() + 2)
    return dict(run_id=run_id, direction=direction, protocols=sorted(done), lease_events=events,
                performance=performance.result() if performance else None,
                pcap=base64.b64encode(zlib.compress(capture.getvalue())).decode())


if __name__ == "__main__":
    try:
        result = trial(sys.argv[1], bytes.fromhex(sys.argv[2]), sys.argv[3], *sys.argv[4:])
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        result = dict(run_id=sys.argv[3], error=str(exc))
    signal("RDT_WAN_RESULT", result)
