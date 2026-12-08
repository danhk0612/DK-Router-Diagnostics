"""사용자가 지정한 격리된 LAN 단말 한 곳에서 HTTP 응답 헤더만 확인한다."""
import http.client
import ipaddress
import socket
import ssl
import struct
import time
from contextlib import ExitStack


def endpoint(rows, guid, target):
    address = ipaddress.IPv4Address(target)
    if not any(address in ipaddress.ip_network(n) for n in
               ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "198.18.0.0/15")):
        raise ValueError("격리 LAN의 IPv4 주소를 지정하세요.")
    matches = []
    for row in rows:
        for cidr in row["addresses"]:
            local = ipaddress.ip_interface(cidr)
            if local.ip == address:
                raise ValueError("PC 자신의 주소는 사용할 수 없습니다.")
            if row["state"] == "Up" and address in local.network:
                if address in (local.network.network_address, local.network.broadcast_address):
                    raise ValueError("유니캐스트 대상만 가능합니다.")
                matches.append((row, local.ip))
    if len(matches) != 1 or matches[0][0]["guid"] != guid:
        raise ValueError("대상이 선택한 어댑터의 유일한 직접 연결 서브넷에 있어야 합니다.")
    row, source = matches[0]
    return row["index"], str(source)


def check(rows, guid, target, run_id, scheme="http"):
    index, source = endpoint(rows, guid, target)
    if scheme not in ("http", "https"):
        raise ValueError("관리 프로토콜은 HTTP 또는 HTTPS를 선택하세요.")
    port = 443 if scheme == "https" else 80
    try:
        with ExitStack() as stack:
            sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
            sock.settimeout(3)
            sock.setsockopt(socket.IPPROTO_IP, 31, struct.pack("!I", index))  # Windows IP_UNICAST_IF
            sock.bind((source, 0))
            sock.connect((target, port))
            if scheme == "https":
                context = ssl.create_default_context()
                sock = stack.enter_context(context.wrap_socket(sock, server_hostname=target))
            request = (f"HEAD / HTTP/1.0\r\nHost: {target}\r\n"
                       f"X-Router-Diagnostic: {run_id}\r\nConnection: close\r\n\r\n")
            sock.sendall(request.encode("ascii"))
            with http.client.HTTPResponse(sock) as reply:
                reply.begin()
                if scheme == "https":
                    return "PASS", f"HTTPS 응답 {reply.status}. 서버 인증서 및 대상 IP 일치 확인"
                return "PASS", f"HTTP 응답 {reply.status}. 장비 신원 및 인증 미검증"
    except ssl.SSLCertVerificationError:
        return "INCONCLUSIVE", "HTTPS 서버 인증서 검증 실패. 신뢰 체인·유효 기간·대상 IP 확인 필요"
    except ssl.SSLError:
        return "INCONCLUSIVE", "TLS 연결 협상 실패"
    except (OSError, http.client.HTTPException):
        return "INCONCLUSIVE", f"{scheme.upper()} 응답 확인 불가. 주소·프로토콜·경로 확인 필요"


def _checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(word for (word,) in struct.iter_unpack("!H", data))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return (~total) & 65535


def echo(rows, guid, target, run_id):
    index, source = endpoint(rows, guid, target)
    nonce = bytes.fromhex(run_id)
    if len(nonce) != 16:
        raise ValueError("ICMP 검사 ID는 16바이트여야 합니다.")
    identifier, sequence = struct.unpack("!HH", nonce[:4])
    body = struct.pack("!HH", identifier, sequence) + nonce
    packet = b"\x08\0\0\0" + body
    packet = packet[:2] + struct.pack("!H", _checksum(packet)) + body
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP) as sock:
            sock.setsockopt(socket.IPPROTO_IP, 31, struct.pack("!I", index))
            sock.bind((source, 0))
            start = time.perf_counter()
            sock.sendto(packet, (target, 0))
            while (remaining := 2 - (time.perf_counter() - start)) > 0:
                sock.settimeout(remaining)
                raw, sender = sock.recvfrom(65535)
                if len(raw) < 20 or raw[0] >> 4 != 4 or sender[0] != target:
                    continue
                offset = (raw[0] & 15) * 4
                if (offset < 20 or raw[9] != socket.IPPROTO_ICMP or raw[12:16] != socket.inet_aton(target)
                        or raw[16:20] != socket.inet_aton(source)):
                    continue
                reply = raw[offset:]
                if reply[:2] == b"\0\0" and reply[4:] == body and _checksum(reply) == 0:
                    elapsed = (time.perf_counter() - start) * 1000
                    return "PASS", f"ICMP Echo 1/1 · 검사 ID 일치 · 왕복 {elapsed:.2f} ms"
    except PermissionError:
        return "INCONCLUSIVE", "ICMP 원시 소켓 권한이 필요함"
    except OSError:
        pass
    return "INCONCLUSIVE", "지정한 인터페이스에서 ICMP Echo 응답을 확인하지 못함"
