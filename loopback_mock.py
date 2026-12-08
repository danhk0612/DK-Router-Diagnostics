"""127.0.0.1 임시 포트에서 정상 요청/응답을 전달하는 모의 양단."""
import socket
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack

import dpkt
import dns_probe


def dns_exchange(run_id, via_proxy):
    """모의 권한 서버에 직접 또는 UDP 프록시를 거쳐 한 개의 A 질의를 보낸다."""
    query = dns_probe.query(run_id, via_proxy)
    with ExitStack() as stack:
        client, proxy, server = [stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
                                 for _ in range(3)]
        for sock in (client, proxy, server):
            sock.bind(("127.0.0.1", 0))
            sock.settimeout(2)
        resolver = proxy if via_proxy else server
        client.sendto(bytes(query), resolver.getsockname())
        if via_proxy:
            raw, sender = proxy.recvfrom(512)
            if sender != client.getsockname():
                return False
            forwarded = dpkt.dns.DNS(raw)
            forwarded.id ^= 0xffff
            proxy.sendto(bytes(forwarded), server.getsockname())
        raw, peer = server.recvfrom(512)
        answer = dns_probe.answer(raw, run_id)
        if peer != (proxy if via_proxy else client).getsockname() or answer is None:
            return False
        server.sendto(answer, peer)
        if via_proxy:
            raw, source = proxy.recvfrom(512)
            reply = dpkt.dns.DNS(raw)
            if source != server.getsockname() or reply.id != forwarded.id:
                return False
            reply.id = query.id
            proxy.sendto(bytes(reply), sender)
        raw, source = client.recvfrom(512)
        return source == resolver.getsockname() and dns_probe.matches(raw, query)


def exchange(protocol, nonce, pair):
    kind = socket.SOCK_STREAM if protocol == "tcp" else socket.SOCK_DGRAM
    payload = nonce.encode("ascii")
    stages = []

    def packet(sock):
        if kind == socket.SOCK_DGRAM:
            return sock.recvfrom(128)
        data = bytearray()
        while len(data) < len(payload):
            block = sock.recv(len(payload) - len(data))
            if not block:
                break
            data.extend(block)
        return bytes(data), None

    def send(sock, data, peer):
        if peer is None:
            sock.sendall(data)
        else:
            sock.sendto(data, peer)

    def receive(server, handler):
        if kind == socket.SOCK_STREAM:
            conn, _ = server.accept()
            with conn:
                conn.settimeout(2)
                handler(conn)
        else:
            handler(server)

    def internal(conn):
        data, peer = packet(conn)
        stages.append(("inside-in", pair[1], data.decode("ascii")))
        send(conn, data, peer)

    def relay(conn):
        data, peer = packet(conn)
        stages.append(("wan-in", pair[0], data.decode("ascii")))
        with socket.socket(socket.AF_INET, kind) as upstream:
            upstream.settimeout(2)
            upstream.connect(inside.getsockname())
            upstream.sendall(data)
            reply, _ = packet(upstream)
            stages.append(("inside-out", pair[1], reply.decode("ascii")))
            send(conn, reply, peer)

    with socket.socket(socket.AF_INET, kind) as inside, socket.socket(socket.AF_INET, kind) as wan:
        for server in (inside, wan):
            server.bind(("127.0.0.1", 0))
            server.settimeout(2)
            if kind == socket.SOCK_STREAM:
                server.listen(1)
        with ThreadPoolExecutor(max_workers=2) as workers:
            inner = workers.submit(receive, inside, internal)
            outer = workers.submit(receive, wan, relay)
            with socket.socket(socket.AF_INET, kind) as client:
                client.settimeout(2)
                client.connect(wan.getsockname())
                client.sendall(payload)
                reply, _ = packet(client)
                stages.append(("wan-out", pair[0], reply.decode("ascii")))
            inner.result()
            outer.result()
    return stages
