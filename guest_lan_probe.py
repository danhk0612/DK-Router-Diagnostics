"""시험 VM 전용. 실제 USB LAN 단말에서 DHCP와 HTTP 응답을 읽어 직렬 포트로 기록한다."""
import http.client
import ipaddress
import json
from pathlib import Path
import socket
import subprocess
import sys
import time


def inspect(mac, target, run_id, wifi_peer=None):
    deadline = time.monotonic() + 55
    result = dict(run_id=run_id, status="INCONCLUSIVE", usb=False, dhcp=False)
    while time.monotonic() < deadline:
        for nic in Path("/sys/class/net").iterdir():
            if (nic / "address").read_text().strip().lower() != mac:
                continue
            usb = next((p for p in nic.resolve().parents if (p / "idVendor").exists()), None)
            if usb is None:
                return result
            result.update(usb=True, vid=(usb / "idVendor").read_text().strip(),
                          pid=(usb / "idProduct").read_text().strip())
            addresses = json.loads(subprocess.check_output(["ip", "-j", "-4", "addr", "show", "dev", nic.name]))
            if not addresses:
                continue
            for ip in addresses[0]["addr_info"]:
                if not ip.get("dynamic"):
                    continue
                subnet = ipaddress.ip_interface(f"{ip['local']}/{ip['prefixlen']}").network
                if ipaddress.ip_address(target) not in subnet or target == ip["local"]:
                    continue
                result["dhcp"] = True
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                    sock.settimeout(4)
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, nic.name.encode() + b"\0")
                    sock.bind((ip["local"], 0))
                    sock.connect((target, 80))
                    sock.sendall(f"HEAD / HTTP/1.0\r\nHost: {target}\r\nX-Router-Diagnostic: {run_id}\r\n\r\n".encode())
                    with http.client.HTTPResponse(sock) as response:
                        response.begin()
                        result.update(status="PASS", http_status=response.status)
                if wifi_peer and result["status"] == "PASS":
                    from lan_peer import measure
                    if ipaddress.ip_address(wifi_peer) not in subnet or wifi_peer in (ip["local"], target):
                        raise ValueError("Wi-Fi 단말 주소가 시험 LAN과 일치하지 않습니다.")
                    def ready(local):
                        with open("/dev/ttyS0", "wb", buffering=0) as serial:
                            record = json.dumps({"run_id": run_id, "ip": local}).encode()
                            serial.write(b"\nRDT_LAN_READY " + record + b"\n")
                    result["lan_wifi"] = measure(ip["local"], wifi_peer, run_id, device=nic.name, ready=ready)
                return result
        time.sleep(1)
    return result


if __name__ == "__main__":
    try:
        evidence = inspect(*sys.argv[1:])
    except (OSError, EOFError, ValueError, subprocess.SubprocessError, http.client.HTTPException) as exc:
        evidence = dict(run_id=sys.argv[3], status="INCONCLUSIVE", error=type(exc).__name__)
    with open("/dev/ttyS0", "wb", buffering=0) as serial:
        serial.write(b"\nRDT_GUEST " + json.dumps(evidence).encode() + b"\n")
