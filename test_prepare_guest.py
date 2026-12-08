import io
import json
import socket
from concurrent.futures import ThreadPoolExecutor

import pycdlib
import pytest
import guest_lan_probe

from prepare_guest import prepare
from lan_peer import transfer, measure, compare_measurements, udp_stream


def test_guest_seed_is_limited_to_test_hardware(tmp_path):
    (tmp_path / "guest.vmdk").touch()
    vmx = prepare(tmp_path, "02-00-00-00-00-01", "0bda:8156", "192.0.2.1")
    settings = vmx.read_text(encoding="utf-8")
    assert 'ethernet0.present = "FALSE"' in settings
    assert 'usb.autoConnect.device0 = "vid:0x0bda pid:0x8156 autoclean:1"' in settings
    assert 'sharedFolder.maxNum = "0"' in settings

    cd = pycdlib.PyCdlib()
    cd.open(str(tmp_path / "seed.iso"))
    try:
        net, commands = io.BytesIO(), io.BytesIO()
        cd.get_file_from_iso_fp(net, rr_path="/network-config")
        cd.get_file_from_iso_fp(commands, rr_path="/user-data")
        nic = json.loads(net.getvalue())["ethernets"]["usbtest"]
        assert nic["match"]["macaddress"] == "02:00:00:00:00:01"
        assert nic["dhcp4-overrides"] == {"use-routes": False, "use-dns": False}
        config = json.loads(commands.getvalue().split(b"\n", 1)[1])
        assert config["runcmd"][-1][-2:] == ["192.0.2.1", (tmp_path / "instance-id").read_text()]
    finally:
        cd.close()
    with pytest.raises(FileExistsError):
        prepare(tmp_path, "02-00-00-00-00-01", "0bda:8156", "192.0.2.1")


def test_usb_without_ipv4_is_inconclusive(tmp_path, monkeypatch):
    mac = "02:00:00:00:00:01"
    (tmp_path / "idVendor").write_text("0bda")
    (tmp_path / "idProduct").write_text("8156")
    net = tmp_path / "net"
    (net / "test").mkdir(parents=True)
    (net / "test/address").write_text(mac)
    monkeypatch.setattr(guest_lan_probe, "Path", lambda _: net)
    monkeypatch.setattr(guest_lan_probe.subprocess, "check_output", lambda _: b"[]")
    times = iter([0, 0, 56])
    monkeypatch.setattr(guest_lan_probe.time, "monotonic", lambda: next(times))
    monkeypatch.setattr(guest_lan_probe.time, "sleep", lambda _: None)
    observation = guest_lan_probe.inspect(mac, "192.0.2.1", "fixture")
    assert observation["usb"] and not observation["dhcp"]
    assert observation["status"] == "INCONCLUSIVE"


def test_lan_peer_byte_count_and_digest():
    a, b = socket.socketpair()
    with a, b, ThreadPoolExecutor(max_workers=1) as pool:
        b.settimeout(2)
        incoming = pool.submit(transfer, b, 17001, False, 1000000)
        outgoing = transfer(a, 17001, True, 1000000)
        received = incoming.result(timeout=2)
        assert outgoing["sha256"] == received["sha256"]
        assert outgoing["bytes"] == received["bytes"] == 17001
        assert outgoing["seconds"] >= 17001 * 8 / 1000000
    with pytest.raises(ValueError):
        measure("127.0.0.1", "127.0.0.2", "a" * 32, size=10000000)


def test_bounded_throughput_and_loss_use_both_endpoints():
    tx = dict(bytes=8192, sha256="a"*64, seconds=0.1)
    rx = dict(tx, seconds=0.2)
    client = dict(run_id="id", sent=tx, received=rx, cap_bps=1000000, udp_count=20,
                  udp=dict(unique_received=17, median_rtt_ms=4.5))
    server = dict(client, udp=dict(unique_received=18, median_rtt_ms=None))
    metrics = compare_measurements(client, server, "id")
    assert metrics["tcp"]["upload"]["mbps"] == pytest.approx(8192*8/0.2/1e6)
    assert metrics["udp"]["roundtrip_missing"] == 3 and metrics["udp"]["arrived"] == 18
    with pytest.raises(ValueError):
        compare_measurements(client, dict(server, received=dict(rx, sha256="b"*64)), "id")
    with pytest.raises(ValueError):
        compare_measurements(client, dict(server, run_id="another"), "id")
    client["stream"] = dict(sent=8, received=dict(packets=6, span_seconds=0.25))
    server["stream"] = dict(sent=8, received=dict(packets=7, span_seconds=0.5))
    rates = compare_measurements(client, server, "id")["udp_stream"]
    assert rates["upload"]["mbps"] == pytest.approx(6 * 8192 / 0.5 / 1e6)
    assert rates["download"]["missing"] == 2
    server["stream"]["sent"] = 0
    with pytest.raises(ValueError):
        compare_measurements(client, server, "id")


def test_udp_series_counts_unique_matching_payloads():
    control, client = socket.socketpair()
    nonce = bytes(range(16))
    with (control, client, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as wan,
          socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as local, ThreadPoolExecutor(max_workers=1) as pool):
        wan.bind(("127.0.0.1", 0))
        local.bind(("127.0.0.1", 0))
        wan.settimeout(0.1)
        local.settimeout(2)
        client.settimeout(3)
        remote = wan.getsockname()
        job = pool.submit(udp_stream, control, wan, nonce, "127.0.0.1", True, 3, 1048576)
        assert client.recv(1) == b"U"
        for n in (1, 1, 0, 2):
            data = nonce + b"U" + n.to_bytes(2, "big") + bytes(1005)
            if n == 2:
                local.sendto(data[:-1] + b"x", remote)
                local.sendto(b"0" * 16 + data[16:], remote)
            local.sendto(data, remote)
        assert client.recv(1) == b"D"
        client.sendall(b"R")
        assert [int.from_bytes(local.recv(1024)[17:19], "big") for _ in range(3)] == [0, 1, 2]
        result = job.result(timeout=3)
        assert result["sent"] == result["received"]["packets"] == 3
