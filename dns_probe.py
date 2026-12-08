"""지정한 검사 ID의 .test 이름에만 응답하는 격리 WAN DNS 검사용 메시지."""
import socket
import struct

import dpkt


def query(run_id, via_proxy):
    name = ("proxy-" if via_proxy else "direct-") + run_id + ".test"
    return dpkt.dns.DNS(id=int(run_id[:4], 16), qd=[dpkt.dns.DNS.Q(name=name)])


def answer(raw, run_id):
    try:
        msg = dpkt.dns.DNS(raw)
    except (dpkt.UnpackError, UnicodeError, IndexError):
        return None
    if msg.qr or msg.opcode or len(msg.qd) != 1:
        return None
    q = msg.qd[0]
    names = {query(run_id, mode).qd[0].name for mode in (False, True)}
    if q.name.lower() not in names or (q.type, q.cls) != (1, 1):
        return None
    msg.qr = 1
    msg.aa = 1
    msg.an = [dpkt.dns.DNS.RR(name=q.name, type=1, cls=1, ttl=0, rdata=socket.inet_aton("192.0.2.42"))]
    return bytes(msg)


def matches(raw, sent):
    try:
        reply = dpkt.dns.DNS(raw)
    except (dpkt.UnpackError, UnicodeError, IndexError):
        return False
    return (reply.id == sent.id and reply.qr and not reply.rcode and not reply.tc
            and len(reply.qd) == len(reply.an) == 1
            and reply.qd[0].name.lower() == reply.an[0].name.lower() == sent.qd[0].name.lower()
            and reply.qd[0].type == reply.an[0].type == 1 and reply.qd[0].cls == reply.an[0].cls == 1
            and reply.an[0].rdata == socket.inet_aton("192.0.2.42"))


def capture_exchange(path, client_ip, resolver_ip, name, wifi=False):
    from wire_evidence import nat_frame

    client, server = map(socket.inet_aton, (client_ip, resolver_ip))
    pending = {}
    completed = False
    with path.open("rb") as stream:
        for _, raw in dpkt.pcapng.Reader(stream):
            try:
                frame = nat_frame(raw, wifi)
                if frame is None or not isinstance(frame.data, dpkt.ip.IP):
                    continue
                ip = frame.data
                if not isinstance(ip.data, dpkt.udp.UDP):
                    continue
                udp = ip.data
                if 53 not in (udp.sport, udp.dport):
                    continue
                msg = dpkt.dns.DNS(udp.data)
                if len(msg.qd) != 1 or msg.qd[0].name.lower() != name:
                    continue
                if (ip.src, ip.dst, udp.dport, msg.qr) == (client, server, 53, 0):
                    pending[udp.sport, msg.id] = msg
                elif (ip.src, ip.dst, udp.sport, msg.qr) == (server, client, 53, 1):
                    sent = pending.get((udp.dport, msg.id))
                    if sent and matches(udp.data, sent):
                        completed = True
            except (dpkt.UnpackError, UnicodeError, IndexError):
                continue
    return {"query_seen": bool(pending), "answer_matched": completed}


def measure(index, local, gateway, run_id):
    outcomes = {}
    for via_proxy, resolver in ((False, "198.18.0.1"), (True, gateway)):
        sent = query(run_id, via_proxy)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.setsockopt(socket.IPPROTO_IP, 31, struct.pack("!I", index))
            sock.bind((local, 0))
            sock.settimeout(4)
            sock.connect((resolver, 53))
            sock.send(bytes(sent))
            try:
                ok = matches(sock.recv(2048), sent)
            except OSError:
                ok = False
            outcomes["proxy" if via_proxy else "direct"] = "PASS" if ok else "INCONCLUSIVE"
    return outcomes
