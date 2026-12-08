"""빈 시험 폴더에 VMware 부팅 설정과 NoCloud 시드를 만든다."""
import argparse
import base64
import io
import ipaddress
import json
from pathlib import Path
import re
import uuid
import zipfile

import pycdlib


def prepare(folder, mac, usb_id, target, modules=None, base_modules=None, wan_discovery=None, forward=False, disconnect=False, wifi_peer=None, dns=False, performance=False):
    if (forward or disconnect or dns or performance) and not wan_discovery:
        raise ValueError("포워딩 실측에는 WAN 직결 캡처가 필요합니다.")
    mac = mac.lower().replace("-", ":")
    if not re.fullmatch(r"(?:[a-f0-9]{2}:){5}[a-f0-9]{2}", mac):
        raise ValueError("물리 NIC MAC 주소가 필요합니다.")
    if not re.fullmatch(r"[a-fA-F0-9]{4}:[a-fA-F0-9]{4}", usb_id):
        raise ValueError("USB VID:PID가 필요합니다.")
    target = str(ipaddress.IPv4Address(target))
    if not (folder / "guest.vmdk").is_file():
        raise ValueError("이 VM 전용 guest.vmdk가 필요합니다.")
    vmx, seed = folder / "trial.vmx", folder / "seed.iso"
    if vmx.exists() or seed.exists():
        raise FileExistsError("새 시험 폴더를 사용하세요.")
    run_id = uuid.uuid4().hex
    content = Path(__file__).with_name("guest_lan_probe.py").read_bytes()
    metadata = {"instance-id": run_id, "local-hostname": "rdt-lan"}
    net = {"version": 2, "ethernets": {"usbtest": {"match": {"macaddress": mac},
           "dhcp4": True, "dhcp4-overrides": {"use-routes": False, "use-dns": False},
           "dhcp6": False, "accept-ra": False, "optional": True}}}
    config = {"write_files": [{"path": "/run/guest_lan_probe.py", "encoding": "b64",
                               "content": base64.b64encode(content).decode()}],
              "runcmd": [["python3", "/run/guest_lan_probe.py", mac, target, run_id]],
              "power_state": {"mode": "poweroff", "delay": "now", "timeout": 10}}
    if wifi_peer:
        if wan_discovery:
            raise ValueError("LAN 양단 시험에는 LAN 연결이 필요합니다.")
        config["runcmd"][0].append(str(ipaddress.IPv4Address(wifi_peer)))
        config["write_files"].append({"path": "/run/lan_peer.py", "encoding": "b64",
            "content": base64.b64encode(Path(__file__).with_name("lan_peer.py").read_bytes()).decode()})
    if wan_discovery:
        import dpkt
        from wan_lease import peer_from_capture

        peer = peer_from_capture(wan_discovery, bytes.fromhex(mac.replace(":", "")))
        net["ethernets"]["usbtest"] = {"match": {"macaddress": mac}, "dhcp4": False,
                    "dhcp6": False, "accept-ra": False, "addresses": ["198.18.0.1/24"], "optional": True}
        library = io.BytesIO()
        with zipfile.ZipFile(library, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            for p in Path(dpkt.__file__).parent.glob("*.py"):
                archive.write(p, "dpkt/" + p.name)
            archive.write(Path(__file__).with_name("wan_lease.py"), "wan_lease.py")
            archive.write(Path(__file__).with_name("dns_probe.py"), "dns_probe.py")
            archive.write(Path(__file__).with_name("lan_peer.py"), "lan_peer.py")
        config["write_files"] = [
            {"path": path, "encoding": "b64", "content": base64.b64encode(raw).decode()}
            for path, raw in [("/run/rdt-deps.zip", library.getvalue()),
                              ("/run/guest_wan_probe.py", Path(__file__).with_name("guest_wan_probe.py").read_bytes())]]
        config["runcmd"] = [["python3", "/run/guest_wan_probe.py", mac, peer.hex(), run_id]]
        if forward:
            config["runcmd"][0].append("forward")
        elif disconnect:
            config["runcmd"][0].append("disconnect")
        elif dns:
            config["runcmd"][0].append("dns")
        elif performance:
            config["runcmd"][0].append("performance")
    if modules:
        if not base_modules:
            raise ValueError("게스트 커널과 일치하는 기본 모듈 및 추가 모듈 패키지가 모두 필요합니다.")
        # 모든 명령은 공유 폴더가 없는 전용 게스트 안에서만 실행한다.
        config["runcmd"].insert(0, ["sh", "-ec",
            'mkdir -p /run/rdt-seed /var/tmp/rdt-modules && mount -o ro /dev/disk/by-label/CIDATA /run/rdt-seed && '
            'test "$(dpkg-deb -f /run/rdt-seed/base.deb Package)" = "linux-modules-$(uname -r)" && '
            'test "$(dpkg-deb -f /run/rdt-seed/modules.deb Package)" = "linux-modules-extra-$(uname -r)" && '
            'dpkg-deb -x /run/rdt-seed/base.deb /var/tmp/rdt-modules && '
            'dpkg-deb -x /run/rdt-seed/modules.deb /var/tmp/rdt-modules && '
            'cp -a /var/tmp/rdt-modules/lib/modules/$(uname -r)/. /lib/modules/$(uname -r)/ && '
            'depmod -a && modprobe r8152 && '
            'netplan apply'])
    cd = pycdlib.PyCdlib()
    cd.new(vol_ident="CIDATA", rock_ridge="1.09", joliet=3)
    for name, iso_name, data in [
        ("meta-data", "META", json.dumps(metadata)),
        ("network-config", "NETWORK", json.dumps(net)),
        ("user-data", "USER", "#cloud-config\n" + json.dumps(config)),
    ]:
        raw = data.encode()
        cd.add_fp(io.BytesIO(raw), len(raw), iso_path=f"/{iso_name}.;1", rr_name=name, joliet_path="/" + name)
    if modules:
        cd.add_file(str(base_modules), iso_path="/BASE.DEB;1", rr_name="base.deb", joliet_path="/base.deb")
        cd.add_file(str(modules), iso_path="/MODULES.DEB;1", rr_name="modules.deb", joliet_path="/modules.deb")
    cd.write(str(seed))
    cd.close()
    vid, pid = usb_id.split(":")
    settings = {
        ".encoding": "UTF-8", "config.version": "8", "virtualHW.version": "19",
        "guestOS": "ubuntu-64", "displayName": "Router Diagnostics LAN " + run_id[:8],
        "memsize": "1536", "numvcpus": "2", "firmware": "bios", "uuid.action": "create",
        "scsi0.present": "TRUE", "scsi0.virtualDev": "lsilogic", "scsi0:0.present": "TRUE",
        "scsi0:0.fileName": "guest.vmdk", "ide1:0.present": "TRUE", "ide1:0.deviceType": "cdrom-image",
        "ide1:0.fileName": "seed.iso", "ethernet0.present": "FALSE", "floppy0.present": "FALSE",
        "sound.present": "FALSE", "usb.present": "TRUE", "usb_xhci.present": "TRUE",
        "pciBridge4.present": "TRUE", "pciBridge4.virtualDev": "pcieRootPort", "pciBridge4.functions": "8",
        "usb.generic.autoconnect": "FALSE", "usb.autoConnect.device0": f"vid:0x{vid} pid:0x{pid} autoclean:1",
        "serial0.present": "TRUE", "serial0.fileType": "file", "serial0.fileName": "probe-serial.log",
        "isolation.tools.hgfs.disable": "TRUE", "sharedFolder.maxNum": "0",
    }
    vmx.write_text("".join(f'{k} = "{v}"\n' for k, v in settings.items()), encoding="utf-8")
    (folder / "instance-id").write_text(run_id, encoding="ascii")
    return vmx


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("folder", type=Path)
    parser.add_argument("--modules", type=Path)
    parser.add_argument("--base-modules", type=Path)
    parser.add_argument("--wan-discovery", type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--forward", action="store_true")
    mode.add_argument("--disconnect", action="store_true")
    mode.add_argument("--wifi-peer")
    mode.add_argument("--dns", action="store_true")
    mode.add_argument("--performance", action="store_true")
    for name in ("mac", "usb-id", "target"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args()
    print(prepare(args.folder, args.mac, args.usb_id, args.target, args.modules, args.base_modules, args.wan_discovery, args.forward, args.disconnect, args.wifi_peer, args.dns, args.performance))
