import socket

import dpkt
import pytest
import wan_lease

from wire_evidence import correlate, wan_requests
from wire_evidence import verify_udp_nat
from wire_evidence import nat_frame


CLIENT, SERVER = "192.0.2.2", "192.0.2.1"
RUN = "a" * 32


@pytest.mark.parametrize("direction", [1, 2])
def test_wifi_pktmon_qos_address_mapping(direction):
    client, ap, router = (bytes([n]) * 6 for n in (2, 4, 6))
    addresses = ap + client + router if direction == 1 else client + ap + router
    header = bytes((0x88, direction)) + b"\x00" * 2 + addresses + b"\x00" * 4
    payload = bytes(dpkt.ip.IP(src=socket.inet_aton(CLIENT), dst=socket.inet_aton(SERVER)))
    raw = header + bytes.fromhex("aaaa030000000800") + payload
    eth = nat_frame(raw, True)
    assert (eth.src, eth.dst) == ((client, router) if direction == 1 else (router, client))
    assert eth.data.src == socket.inet_aton(CLIENT)
    assert nat_frame(raw[:1] + bytes([direction | 0x40]) + raw[2:], True) is None


def frame(outbound, flags, data=b"", port=51000, ack=2):
    src, dst = (CLIENT, SERVER) if outbound else (SERVER, CLIENT)
    sport, dport = (port, 80) if outbound else (80, port)
    tcp = dpkt.tcp.TCP(sport=sport, dport=dport, seq=1, ack=ack, flags=flags, data=data)
    ip = dpkt.ip.IP(src=socket.inet_aton(src), dst=socket.inet_aton(dst), p=6, data=tcp)
    return 0, bytes(dpkt.ethernet.Ethernet(type=0x0800, data=ip))


@pytest.fixture
def packets():
    return [frame(True, 2), frame(False, 18),
            frame(True, 24, f"HEAD / HTTP/1.0\r\nX-Router-Diagnostic: {RUN}\r\n\r\n".encode()),
            frame(False, 24, b"HTTP/1.1 200 OK\r\n\r\n")]


def test_correlated_capture(packets):
    assert correlate(packets, CLIENT, SERVER, RUN) == ["SYN", "SYN-ACK", "HEAD + 검사 ID", "200"]


def test_uncorrelated_capture(packets):
    for partial in [packets[1:], packets[:-1], packets[::-1],
                    [packets[0], frame(False, 18, ack=7), *packets[2:]],
                    [*packets[:3], frame(False, 24, b"HTTP/1.1 200 OK\r\n", port=51001)]]:
        assert len(correlate(partial, CLIENT, SERVER, RUN)) < 4
    assert len(correlate(packets, CLIENT, SERVER, "b" * 32)) < 4
    assert correlate(packets, "192.0.2.3", SERVER, RUN) == []


def test_wan_requests_excludes_pc_and_tracks_retries():
    pc = b"\x02\x00\x00\x00\x00\x01"
    router = b"\x02\x00\x00\x00\x00\x02"

    def dhcp(src, chaddr, kind):
        msg = dpkt.dhcp.DHCP(chaddr=chaddr, xid=17, opts=[(53, bytes([kind]))])
        udp = dpkt.udp.UDP(sport=68, dport=67, data=bytes(msg))
        udp.ulen = len(udp)
        ip = dpkt.ip.IP(p=17, data=udp)
        return 0, bytes(dpkt.ethernet.Ethernet(src=src, type=0x0800, data=ip))

    ignored = [dhcp(pc, pc, 1), dhcp(router, pc, 1), dhcp(router, router, 8)]
    assert wan_requests(ignored, pc.hex())["status"] == "INCONCLUSIVE"
    capture = ignored + [dhcp(router, router, k) for k in (1, 1, 3)]
    evidence = wan_requests(capture, pc.hex())
    assert evidence["messages"] == {"DISCOVER": 2, "REQUEST": 1}
    assert evidence["transactions"] == 1
    assert evidence["lease_status"] == "NOT_RUN"


def test_single_lease_responder():
    peer = b"\x02\x00\x00\x00\x00\x02"
    msg = dpkt.dhcp.DHCP(chaddr=peer, xid=11, opts=[(53, b"\x01")])
    kind, xid, offer = wan_lease.response(bytes(msg), peer, set())
    assert (kind, xid, dpkt.dhcp.DHCP(offer).yiaddr) == (2, 11, int(wan_lease.LEASE))
    assert wan_lease.response(bytes(msg), b"other!", set()) is None
    msg.flags = 32768
    assert wan_lease.response(bytes(msg), peer, set()) is None
    msg.flags = 0
    msg.opts = [(53, b"\x03"), (50, wan_lease.LEASE.packed), (54, wan_lease.SERVER.packed)]
    assert wan_lease.response(bytes(msg), peer, set()) is None
    assert wan_lease.response(bytes(msg), peer, {11})[0] == 5
    msg.opts[-1] = (54, b"\x00" * 4)
    assert wan_lease.response(bytes(msg), peer, {11}) is None
@pytest.mark.parametrize("direction", ["forward", "outbound"])
def test_udp_translation(tmp_path, direction):
    internal, public, remote = "192.0.2.2", "198.18.0.2", "198.18.0.1"
    nonce = "c" * 32
    inside, outside = tmp_path / "inside.pcapng", tmp_path / "outside.pcapng"
    mac1, mac2 = bytes.fromhex("020000000001"), bytes.fromhex("020000000002")
    port = 7000 if direction == "forward" else 9000

    def write(path, src, dst, sport, dport, reply_port=None):
        with path.open("wb") as stream:
            writer = dpkt.pcapng.Writer(stream)
            for s, d, sp, dp, marker, sm, dm in [
                (src, dst, sport, dport, "Q", mac1, mac2),
                (dst, src, dport, reply_port or sport, "R", mac2, mac1),
            ]:
                data = f"RDT1 {marker} {nonce}".encode()
                udp = dpkt.udp.UDP(sport=sp, dport=dp, data=data, ulen=8 + len(data))
                ip = dpkt.ip.IP(src=socket.inet_aton(s), dst=socket.inet_aton(d), p=17, data=udp)
                writer.writepkt(bytes(dpkt.ethernet.Ethernet(src=sm, dst=dm, type=0x0800, data=ip)))

    a, b = (remote, internal) if direction == "forward" else (internal, remote)
    c, d = (remote, public) if direction == "forward" else (public, remote)
    write(inside, a, b, 10001, port)
    write(outside, c, d, 10001 if direction == "forward" else 10002, 9000)
    args = (direction, internal, public, remote, port, 9000, nonce)
    observed = verify_udp_nat(inside, outside, *args)
    assert observed["capture_match"] and observed["status"] == "INCONCLUSIVE"
    with pytest.raises(ValueError):
        verify_udp_nat(inside, inside, *args)
    assert not verify_udp_nat(inside, outside, *args[:-1], "d" * 32)["capture_match"]
    wrong = tmp_path / "wrong-reply.pcapng"
    write(wrong, a, b, 10001, port, reply_port=10009)
    assert not verify_udp_nat(wrong, outside, *args)["capture_match"]


@pytest.mark.parametrize("mode", ["forward", "outbound"])
def test_tcp_nat_evidence(tmp_path, mode):
    from wire_evidence import verify_nat

    internal, public, remote = "192.0.2.2", "198.18.0.2", "198.18.0.1"
    req, reply = b"RDT1 Q " + RUN.encode(), b"RDT1 R " + RUN.encode()
    mac1, mac2 = bytes.fromhex("020000000001"), bytes.fromhex("020000000002")

    def write(path, src, dst, client_port, port, *, server_seq=222, broken=False):
        start = 0xffffffff
        packets = [(True, 2, start, 0, b""), (False, 18, server_seq, 0, b""),
                   (True, 24, 0, server_seq + 1, req),
                   (False, 24, server_seq + 1, len(req) + int(broken), reply)]
        with path.open("wb") as stream:
            writer = dpkt.pcapng.Writer(stream)
            for outgoing, flags, seq, ack, data in packets:
                a, b, p, q = (src, dst, client_port, port) if outgoing else (dst, src, port, client_port)
                tcp = dpkt.tcp.TCP(sport=p, dport=q, seq=seq, ack=ack, flags=flags, data=data)
                ip = dpkt.ip.IP(src=socket.inet_aton(a), dst=socket.inet_aton(b), p=6, data=tcp)
                sm, dm = (mac1, mac2) if outgoing else (mac2, mac1)
                writer.writepkt(bytes(dpkt.ethernet.Ethernet(src=sm, dst=dm, type=0x0800, data=ip)))

    inside, outside = tmp_path / "inside.pcapng", tmp_path / "outside.pcapng"
    port = 7000 if mode == "forward" else 9000
    a, b = (remote, internal) if mode == "forward" else (internal, remote)
    c, d = (remote, public) if mode == "forward" else (public, remote)
    args = (mode, internal, public, remote, port, 9000, RUN, "TCP")
    write(inside, a, b, 10001, port)
    write(outside, c, d, 10001 if mode == "forward" else 10002, 9000)
    result = verify_nat(inside, outside, *args)
    assert result["capture_match"] and result["status"] == "INCONCLUSIVE"
    wrong = tmp_path / "wrong.pcapng"
    write(wrong, a, b, 10001, port, broken=True)
    result = verify_nat(wrong, outside, *args)
    assert not result["capture_match"] and len(result["inside_stages"]) == 3
    write(wrong, a, b, 10001, port, server_seq=333)
    assert not verify_nat(wrong, outside, *args)["capture_match"]
