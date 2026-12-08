"""직결 시험 NIC와 캡처에서 확인한 클라이언트 한 대에 한정한 임시 DHCP 시험."""
import hashlib
import ipaddress
import json
import socket
import struct
import time

import dpkt

SERVER = ipaddress.IPv4Address("198.18.0.1")
LEASE = ipaddress.IPv4Address("198.18.0.2")


def peer_from_capture(path, local_mac):
    peers = set()
    with path.open("rb") as file:
        for _, data in dpkt.pcapng.Reader(file):
            try:
                eth = dpkt.ethernet.Ethernet(data)
                ip = eth.data
                if eth.src == local_mac or eth.src[0] & 1 or not isinstance(ip, dpkt.ip.IP):
                    continue
                udp = ip.data
                if not isinstance(udp, dpkt.udp.UDP) or (udp.sport, udp.dport) != (68, 67):
                    continue
                msg = dpkt.dhcp.DHCP(udp.data)
                if (msg.op, msg.hrd, msg.hln, msg.magic, msg.giaddr) == (1, 1, 6, dpkt.dhcp.DHCP_MAGIC, 0):
                    if msg.chaddr[:6] == eth.src and dict(msg.opts).get(53) == b"\x01":
                        peers.add(eth.src)
            except (dpkt.UnpackError, IndexError):
                continue
    if len(peers) != 1:
        raise ValueError("직결 캡처에서 하나의 WAN 클라이언트를 확인해야 합니다.")
    return peers.pop()


def response(data, peer, offered, *, advertise_dns=False):
    try:
        msg = dpkt.dhcp.DHCP(data)
    except (dpkt.UnpackError, IndexError):
        return None
    if (msg.op, msg.hrd, msg.hln, msg.magic, msg.giaddr, msg.flags, msg.ciaddr) != (
            1, 1, 6, dpkt.dhcp.DHCP_MAGIC, 0, 0, 0):
        return None
    if msg.chaddr[:6] != peer:
        return None
    options = dict(msg.opts)
    if options.get(53) == b"\x01":
        kind = 2
    elif (options.get(53) == b"\x03" and msg.xid in offered
          and options.get(54) == SERVER.packed and options.get(50) == LEASE.packed):
        kind = 5
    else:
        return None
    opts = [(53, bytes([kind])), (54, SERVER.packed), (51, struct.pack("!I", 60)),
            (1, b"\xff\xff\xff\x00"), (3, SERVER.packed)]
    if advertise_dns:
        opts.append((6, SERVER.packed))
    if 61 in options:
        opts.append((61, options[61]))
    reply = dpkt.dhcp.DHCP(op=2, xid=msg.xid, chaddr=peer, yiaddr=int(LEASE), opts=opts)
    return kind, msg.xid, bytes(reply).ljust(300, b"\x00")


def serve(index, peer):
    from engine import inventory
    from management import endpoint

    rows = inventory()
    row = next((r for r in rows if r["index"] == index and r["kind"] == "ethernet"), None)
    if (row is None or any(r["DestinationPrefix"] == "0.0.0.0/0" for r in row["routes"])
            or endpoint(rows, row["guid"], str(LEASE)) != (index, str(SERVER))):
        raise ValueError("직결 시험 NIC의 임시 주소와 전용 경로가 필요합니다.")
    offered = set()
    events = []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        sock.setsockopt(socket.IPPROTO_IP, 28, 1)  # IP_IFLIST
        sock.setsockopt(socket.IPPROTO_IP, 29, index)  # IP_ADD_IFLIST
        if sock.getsockopt(socket.IPPROTO_IP, 33, 64) != struct.pack("=I", index):
            raise ValueError("수신 인터페이스 범위를 검증하지 못했습니다.")
        sock.setsockopt(socket.IPPROTO_IP, 31, struct.pack("!I", index))
        sock.bind(("", 67))
        sock.settimeout(1)
        deadline = time.monotonic() + 75
        while time.monotonic() < deadline and len(events) < 8:
            try:
                data, sender = sock.recvfrom(4096)
            except TimeoutError:
                continue
            if sender != ("0.0.0.0", 68):
                continue
            packet = response(data, peer, offered)
            if packet is None:
                continue
            kind, xid, payload = packet
            sock.sendto(payload, (str(LEASE), 68))
            if kind == 2:
                offered.add(xid)
                events.append("DISCOVER/OFFER")
            else:
                events.append("REQUEST/ACK")
                break
    return dict(events=events, lease_seconds=60,
                status="ACK_SENT" if "REQUEST/ACK" in events else "INCONCLUSIVE")


def verify_trial(path, pc, peer):
    exchanges = {}
    stages = ["DISCOVER", "OFFER", "REQUEST", "ACK"]
    accepted = False
    with path.open("rb") as file:
        digest = hashlib.file_digest(file, "sha256").hexdigest()
        file.seek(0)
        for _, raw in dpkt.pcapng.Reader(file):
            try:
                eth = dpkt.ethernet.Ethernet(raw)
                ip = eth.data
                if not isinstance(ip, dpkt.ip.IP):
                    continue
                if eth.src == peer and ip.src == LEASE.packed and 4 in exchanges.values():
                    accepted = True
                udp = ip.data
                if not isinstance(udp, dpkt.udp.UDP):
                    continue
                inbound = (eth.src, udp.sport, udp.dport) == (peer, 68, 67)
                outbound = (eth.src, eth.dst, udp.sport, udp.dport) == (pc, peer, 67, 68)
                if not (inbound or outbound):
                    continue
                msg = dpkt.dhcp.DHCP(udp.data)
                opts = dict(msg.opts)
            except (dpkt.UnpackError, IndexError):
                continue
            if msg.chaddr[:6] != peer or msg.magic != dpkt.dhcp.DHCP_MAGIC:
                continue
            stage = exchanges.get(msg.xid, 0)
            kind = opts.get(53)
            if inbound and msg.op == 1 and kind == b"\x01" and stage == 0:
                exchanges[msg.xid] = 1
            elif (outbound and msg.op == 2 and msg.yiaddr == int(LEASE)
                  and opts.get(54) == SERVER.packed and opts.get(51) == struct.pack("!I", 60)
                  and ip.src == SERVER.packed and ip.dst == LEASE.packed):
                if (stage, kind) in {(1, b"\x02"), (3, b"\x05")}:
                    exchanges[msg.xid] = stage + 1
            elif (stage == 2 and inbound and msg.op == 1 and kind == b"\x03"
                  and opts.get(50) == LEASE.packed and opts.get(54) == SERVER.packed):
                exchanges[msg.xid] = 3
    best = max(exchanges.values(), default=0)
    return dict(status="PASS" if best == 4 else "INCONCLUSIVE", stages=stages[:best],
                scope="직결 WAN DHCP 4단계 교환", observed_source_after_ack=accepted,
                pcapng_sha256=digest)
