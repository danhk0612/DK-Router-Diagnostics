"""Windows pktmon 단일 LAN 어댑터 캡처와 해당 회차의 HTTP 관측을 대조한다."""
import hashlib
import ipaddress
import re
from collections import Counter

import dpkt


def nat_frame(raw, wifi):
    if not wifi:
        return dpkt.ethernet.Ethernet(raw)
    # pktmon Wi-Fi 미니포트는 Ethernet 링크 유형으로 표시한 802.11 데이터도 기록한다.
    if len(raw) < 32 or raw[0] not in (0x08, 0x88) or raw[1] & 0x40:
        return None
    direction = raw[1] & 3
    if direction not in (1, 2):
        return None
    offset = 24
    if raw[0] == 0x88:
        offset += 2
        if raw[1] & 0x80:
            offset += 4
    if raw[offset:offset + 8] != bytes.fromhex("aaaa030000000800"):
        return None
    dst, src = (raw[16:22], raw[10:16]) if direction == 1 else (raw[4:10], raw[16:22])
    return dpkt.ethernet.Ethernet(dst=dst, src=src, type=0x0800, data=dpkt.ip.IP(raw[offset + 8:]))


def udp_leg(path, client, server, port, nonce, wifi=False):
    """한 쪽 Ethernet pcapng에서 요청과 응답의 IP·포트·MAC 역방향을 대조한다."""
    addresses = tuple(ipaddress.IPv4Address(v).packed for v in (client, server))
    request = b"RDT1 Q " + nonce
    reply = b"RDT1 R " + nonce
    requests = set()
    completed = set()
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
        stream.seek(0)
        reader = dpkt.pcapng.Reader(stream)
        if reader.datalink() != dpkt.pcap.DLT_EN10MB:
            raise ValueError("단일 Ethernet 구성요소 캡처가 필요합니다.")
        for _, raw in reader:
            try:
                frame = nat_frame(raw, wifi)
            except dpkt.UnpackError:
                continue
            if frame is None:
                continue
            ip = frame.data
            if not isinstance(ip, dpkt.ip.IP) or not isinstance(ip.data, dpkt.udp.UDP):
                continue
            udp = ip.data
            if frame.src == frame.dst or frame.src[0] & 1 or frame.dst[0] & 1:
                continue
            if (ip.src, ip.dst) == addresses and udp.dport == port and udp.data == request:
                requests.add((udp.sport, frame.src, frame.dst))
            elif (ip.dst, ip.src) == addresses and udp.sport == port and udp.data == reply:
                key = (udp.dport, frame.dst, frame.src)
                if key in requests:
                    completed.add(key)
    return digest, requests, completed


def tcp_leg(path, client, server, port, nonce, wifi=False):
    addresses = tuple(ipaddress.IPv4Address(v).packed for v in (client, server))
    request, reply = b"RDT1 Q " + nonce, b"RDT1 R " + nonce
    sessions, completed = {}, set()
    steps = ["SYN", "SYN-ACK", "검사 요청", "검사 응답"]
    best = 0
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
        stream.seek(0)
        reader = dpkt.pcapng.Reader(stream)
        if reader.datalink() != dpkt.pcap.DLT_EN10MB:
            raise ValueError("단일 Ethernet 구성요소 캡처가 필요합니다.")
        for _, raw in reader:
            try:
                eth = nat_frame(raw, wifi)
            except dpkt.UnpackError:
                continue
            if eth is None:
                continue
            ip = eth.data
            if not isinstance(ip, dpkt.ip.IP) or not isinstance(ip.data, dpkt.tcp.TCP):
                continue
            if eth.src == eth.dst or eth.src[0] & 1 or eth.dst[0] & 1:
                continue
            tcp = ip.data
            outgoing = (ip.src, ip.dst) == addresses and tcp.dport == port
            if outgoing:
                key = (tcp.sport, eth.src, eth.dst)
            elif (ip.dst, ip.src) == addresses and tcp.sport == port:
                key = (tcp.dport, eth.dst, eth.src)
            else:
                continue
            flags = tcp.flags
            if flags & dpkt.tcp.TH_RST:
                sessions.pop(key, None)
                continue
            if flags & dpkt.tcp.TH_SYN and outgoing and not flags & dpkt.tcp.TH_ACK:
                sessions[key] = (1, (tcp.seq + 1) & 0xffffffff, None)
            elif key in sessions and flags & dpkt.tcp.TH_ACK:
                stage, client_seq, server_seq = sessions[key]
                if not outgoing and stage == 1 and flags & dpkt.tcp.TH_SYN and tcp.ack == client_seq:
                    sessions[key] = (2, client_seq, (tcp.seq + 1) & 0xffffffff)
                elif outgoing and stage == 2 and not flags & dpkt.tcp.TH_SYN and (
                    tcp.seq, tcp.ack, tcp.data
                ) == (client_seq, server_seq, request):
                    sessions[key] = (3, client_seq, server_seq)
                elif not outgoing and stage == 3 and not flags & dpkt.tcp.TH_SYN and (
                    tcp.seq, tcp.ack, tcp.data
                ) == (server_seq, (client_seq + len(request)) & 0xffffffff, reply):
                    completed.add((key[0], client_seq, server_seq))
                    sessions[key] = (4, client_seq, server_seq)
            if key in sessions:
                best = max(best, sessions[key][0])
                if flags & dpkt.tcp.TH_FIN and not outgoing:
                    sessions.pop(key)
    return digest, steps[:best], completed


def verify_udp_nat(inside, outside, mode, internal, public, remote, inside_port, outside_port, run_id):
    return verify_nat(inside, outside, mode, internal, public, remote, inside_port, outside_port, run_id, "UDP")


def verify_nat(inside, outside, mode, internal, public, remote, inside_port, outside_port, run_id, protocol, inside_wifi=False):
    if not re.fullmatch("[0-9a-f]{32}", run_id):
        raise ValueError("검사 ID는 32자리 소문자 16진수여야 합니다.")
    if len({ipaddress.IPv4Address(v) for v in (internal, public, remote)}) != 3:
        raise ValueError("서로 다른 내부·공유기 WAN·시험 WAN 단말 주소가 필요합니다.")
    if not all(1 <= p <= 65535 for p in (inside_port, outside_port)):
        raise ValueError("포트 범위를 확인하세요.")
    if mode == "outbound":
        if inside_port != outside_port:
            raise ValueError("외부 방향 검사에서는 양쪽에서 같은 시험 서버 포트를 지정하세요.")
        legs = ((internal, remote), (public, remote))
    elif mode == "forward":
        legs = ((remote, internal), (remote, public))
    else:
        raise ValueError("검사 방향을 확인하세요.")
    nonce = run_id.encode("ascii")
    inspect = {"TCP": tcp_leg, "UDP": udp_leg}[protocol]
    lan_hash, lan_requests, lan = inspect(inside, *legs[0], inside_port, nonce, inside_wifi)
    wan_hash, wan_requests, wan = inspect(outside, *legs[1], outside_port, nonce)
    if lan_hash == wan_hash:
        raise ValueError("서로 다른 내부망 및 WAN 캡처를 지정하세요.")
    matched = False
    if len(lan) == len(wan) == 1:
        inside_flow, outside_flow = next(iter(lan)), next(iter(wan))
        # 포워딩에서는 원격 클라이언트 포트가 보존되는 일반 DNAT를 검증한다.
        matched = mode == "outbound" or inside_flow[0] == outside_flow[0]
        if protocol == "TCP":
            matched = matched and inside_flow[1:] == outside_flow[1:]
    progress = {}
    if protocol == "TCP":
        progress = dict(inside_stages=lan_requests, outside_stages=wan_requests)
        lan_requests = len(lan_requests) >= 3
        wan_requests = len(wan_requests) >= 3
    return dict(run_id=run_id, mode=mode, protocol=protocol, capture_match=matched,
                inside_request=bool(lan_requests), inside_roundtrip=bool(lan), **progress,
                outside_request=bool(wan_requests), outside_roundtrip=bool(wan),
                inside_sha256=lan_hash, outside_sha256=wan_hash, status="INCONCLUSIVE",
                limitation="캡처 증거만 대조. 독립 단말·케이블 분리 대조·실제 규칙은 별도 검증.")


def wan_requests(packets, pc_mac):
    pc = bytes.fromhex(pc_mac.replace("-", "").replace(":", ""))
    if len(pc) != 6:
        raise ValueError("시험 NIC의 MAC 주소가 필요합니다.")
    messages = Counter()
    transactions = set()
    for _, raw in packets:
        try:
            frame = dpkt.ethernet.Ethernet(raw)
            if frame.src == pc or frame.src[0] & 1 or not isinstance(frame.data, dpkt.ip.IP):
                continue
            udp = frame.data.data
            if not isinstance(udp, dpkt.udp.UDP) or (udp.sport, udp.dport) != (68, 67):
                continue
            msg = dpkt.dhcp.DHCP(udp.data)
        except (dpkt.UnpackError, IndexError):
            continue
        if (msg.op, msg.hrd, msg.hln, msg.magic) != (1, 1, 6, dpkt.dhcp.DHCP_MAGIC):
            continue
        if msg.chaddr[:6] != frame.src or msg.giaddr:
            continue
        kind = dict(msg.opts).get(53)
        if kind in (b"\x01", b"\x03"):
            messages["DISCOVER" if kind == b"\x01" else "REQUEST"] += 1
            transactions.add((frame.src, msg.xid))
    return dict(scope="직결 WAN 상대 장치의 DHCP 클라이언트 요청",
                status="PASS" if messages else "INCONCLUSIVE",
                messages=dict(messages), transactions=len(transactions),
                lease_status="NOT_RUN")


def verify_wan(capture, pc_mac):
    with capture.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
        stream.seek(0)
        reader = dpkt.pcapng.Reader(stream)
        if reader.datalink() != dpkt.pcap.DLT_EN10MB:
            raise ValueError("시험용 유선 NIC의 Ethernet 캡처가 필요합니다.")
        return dict(wan_requests(reader, pc_mac), pcapng_sha256=digest)


def correlate(packets, source, target, run_id):
    client, server = (ipaddress.IPv4Address(ip).packed for ip in (source, target))
    if not re.fullmatch("[0-9a-f]{32}", run_id):
        raise ValueError("올바른 검사 ID가 필요합니다.")
    marker = b"\r\nx-router-diagnostic: " + run_id.encode("ascii") + b"\r\n"
    sessions = {}
    best = []
    for _, raw in packets:
        try:
            ip = dpkt.ethernet.Ethernet(raw).data
        except dpkt.UnpackError:
            continue
        if not isinstance(ip, dpkt.ip.IP) or not isinstance(ip.data, dpkt.tcp.TCP):
            continue
        tcp = ip.data
        outbound = (ip.src, ip.dst, tcp.dport) == (client, server, 80)
        inbound = (ip.src, ip.dst, tcp.sport) == (server, client, 80)
        if not (outbound or inbound):
            continue
        port = tcp.sport if outbound else tcp.dport
        syn = bool(tcp.flags & dpkt.tcp.TH_SYN)
        ack = bool(tcp.flags & dpkt.tcp.TH_ACK)
        if outbound and syn and not ack:
            sessions[port] = (tcp.seq, ["SYN"])
        if port not in sessions:
            continue
        seq, stages = sessions[port]
        if inbound and syn and ack and tcp.ack == (seq + 1) % 2**32 and len(stages) == 1:
            stages.append("SYN-ACK")
        elif outbound and len(stages) == 2 and tcp.data.startswith(b"HEAD / HTTP/") and marker in tcp.data.lower():
            stages.append("HEAD + 검사 ID")
        elif inbound and len(stages) == 3 and re.match(rb"HTTP/1\.[01] [1-5][0-9]{2}\b", tcp.data):
            stages.append(tcp.data.split(b" ", 2)[1].decode("ascii"))
            return stages
        if len(stages) > len(best):
            best = list(stages)
    return best


def verify(capture, report, source, target):
    if report["source"] != "windows" or report["mode"] not in {"lan", "wifi"}:
        raise ValueError("Windows 단일 내부망 관측 보고서가 필요합니다.")
    with capture.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
        stream.seek(0)
        reader = dpkt.pcapng.Reader(stream)
        if reader.datalink() != dpkt.pcap.DLT_EN10MB:
            raise ValueError("Ethernet 형식의 단일 구성요소 캡처가 필요합니다.")
        stages = correlate(reader, source, target, report["id"])
    observed = next(r for r in report["results"] if r["check"] == "admin")
    complete = (len(stages) == 4 and observed["status"] == "PASS"
                and f"HTTP 응답 {stages[-1]}." in observed["observation"])
    return dict(run_id=report["id"], status="PASS" if complete else "INCONCLUSIVE",
                scope="선택한 LAN 쪽 HTTP 왕복", stages=stages, pcapng_sha256=digest)
