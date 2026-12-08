import json
import sqlite3
import uuid

import pytest
import engine
import dns_probe
import dpkt
import management
from monitor import repeat


@pytest.mark.parametrize("mode", engine.MODES)
def test_modes(mode):
    rows, roles = engine.fixtures(mode)
    report = engine.run(mode, rows, roles, simulated=True)
    assert report["source"] == "simulation"
    assert {r["check"] for r in report["results"]} == set(engine.CHECKS)
    statuses = {r["check"]: r["status"] for r in report["results"]}
    dual = "wan" in roles and len(roles) > 1
    assert statuses["tcp"] == statuses["udp"] == ("PASS" if dual else "SKIP_UNSUPPORTED")
    assert statuses["dns"] == ("PASS" if dual else "SKIP_UNSUPPORTED")
    actual = engine.run(mode, rows, roles)
    assert all(r["status"] != "PASS" for r in actual["results"] if r["check"] in engine.DUAL)


def test_wrong_role():
    rows, roles = engine.fixtures("wan-lan-wifi")
    roles["wan"] = roles["lan"]
    with pytest.raises(ValueError):
        engine.bind("wan-lan-wifi", rows, roles)
    rows[0]["kind"] = "virtual"
    with pytest.raises(ValueError):
        engine.bind("wan", rows, {"wan": rows[0]["guid"]})


def test_preview_never_sends_and_shows_conditions(monkeypatch):
    def unexpected(*args):
        pytest.fail("사전 점검 중 송신")
    monkeypatch.setattr(engine.loopback_mock, "exchange", unexpected)
    monkeypatch.setattr(engine.loopback_mock, "dns_exchange", unexpected)
    monkeypatch.setattr(management, "check", unexpected)
    monkeypatch.setattr(management, "echo", unexpected)
    rows, roles = engine.fixtures("wan-lan")
    plan = engine.run("wan-lan", rows, roles, simulated=True, checks=["tcp", "dns"], preview=True)
    assert {r["check"] for r in plan["checks"] if r["status"] == "가능"} == {"tcp", "dns"}
    rows, roles = engine.fixtures("lan")
    rows[0].update(index=3, addresses=["192.168.50.2/24"])
    for target, expected in [("192.168.50.1", "가능"), ("192.168.51.1", "제외"), ("", "조건부")]:
        plan = engine.run("lan", rows, roles, management_ip=target, icmp_ip=target, preview=True)
        assert next(r["status"] for r in plan["checks"] if r["check"] == "admin") == expected
        assert plan["adapters"]["lan"]["addresses"] == ["192.168.50.2/24"]


def test_icmp_checksum_and_unselected_target():
    assert management._checksum(bytes.fromhex("0001f203f4f5f6f7")) == 0x220d
    assert management._checksum(b"\x01") == 0xfeff
    rows, roles = engine.fixtures("wifi")
    with pytest.raises(ValueError):
        engine.run("wifi", rows, roles, icmp_ip="8.8.8.8", checks=["icmp"])
    result = engine.run("wifi", rows, roles, icmp_ip="8.8.8.8", checks=["link"])
    assert next(r["status"] for r in result["results"] if r["check"] == "icmp") == "NOT_RUN"


def test_dns_rejects_other_name_transaction_and_malformed_reply():
    run_id = uuid.uuid4().hex
    direct = dns_probe.query(run_id, False)
    response = dns_probe.answer(bytes(direct), run_id)
    assert dns_probe.matches(response, direct)
    assert not dns_probe.matches(response, dns_probe.query(run_id, True))
    wrong = dpkt.dns.DNS(response)
    wrong.id ^= 1
    assert not dns_probe.matches(bytes(wrong), direct)
    assert dns_probe.answer(bytes(direct), uuid.uuid4().hex) is None
    assert dns_probe.answer(b"", run_id) is None
    assert not dns_probe.matches(b"", direct)


def test_disconnected():
    rows, roles = engine.fixtures("wan-lan")
    rows[0]["state"] = "Disconnected"
    result = engine.run("wan-lan", rows, roles, simulated=True)
    assert any(r["status"] == "NOT_RUN" and r["check"] == "udp" for r in result["results"])


def test_wifi_signal_local_ssid_stays_out_of_report():
    rows, roles = engine.fixtures("wifi")
    rows[0]["radio"] = dict(ssid="private-test-name", channel=36, signal_percent=92)
    observed = engine.run("wifi", rows, roles, checks=["wifi"])
    radio = next(r for r in observed["results"] if r["check"] == "wifi")
    assert radio["status"] == "PASS" and "92%" in radio["observation"]
    assert "private-test-name" not in json.dumps(observed)
    assert engine.run("wifi", rows, roles, preview=True)["adapters"]["wifi"]["radio"]["ssid"] == "private-test-name"


def test_unselected_probes_do_not_execute(monkeypatch):
    def unexpected(*args):
        pytest.fail("제외한 검사 실행")
    monkeypatch.setattr(engine.loopback_mock, "dns_exchange", unexpected)
    monkeypatch.setattr(engine.loopback_mock, "exchange", unexpected)
    rows, roles = engine.fixtures("wan-wifi")
    report = engine.run("wan-wifi", rows, roles, simulated=True, checks=["link"])
    assert all(r["status"] == ("PASS" if r["check"] == "link" else "NOT_RUN") for r in report["results"])


@pytest.mark.parametrize("protocol", ["tcp", "udp"])
def test_missing_or_misrouted_evidence(protocol):
    pair = ("outside", "inside")
    nonce = uuid.uuid4().hex
    trace = engine.loopback_mock.exchange(protocol, nonce, pair)
    for invalid in [trace[:-1], trace[::-1], [(trace[0][0], "inside", nonce)] + trace[1:]]:
        assert engine.forwarding(invalid, nonce, pair) == "INCONCLUSIVE"
    assert engine.forwarding(trace, "wrong", pair) == "INCONCLUSIVE"
    assert engine.forwarding(trace, nonce, ("same", "same")) == "INCONCLUSIVE"


def test_save_and_compare(tmp_path):
    rows, roles = engine.fixtures("wifi")
    report = engine.run("wifi", rows, roles, simulated=True, model="<example>")
    path = engine.save(report, tmp_path)
    assert "&lt;example&gt;" in path.read_text(encoding="utf-8")
    assert json.loads(path.with_suffix(".json").read_text(encoding="utf-8")) == report
    assert rows[0]["addresses"][0] not in path.read_text(encoding="utf-8")
    with sqlite3.connect(tmp_path / "history.sqlite") as conn:
        assert conn.execute("select count(*) from runs").fetchone() == (1,)
    assert engine.compare(report, report) == []
    with pytest.raises(ValueError):
        engine.compare(report, dict(report, source="windows"))


@pytest.mark.parametrize("target", ["192.168.2.1", "192.168.1.255", "127.0.0.1", "8.8.8.8", "192.168.1.2"])
def test_target_guard(target):
    rows = [dict(state="Up", guid="test", addresses=["192.168.1.2/24"], index=4)]
    with pytest.raises(ValueError):
        management.endpoint(rows, "test", target)
    assert management.endpoint(rows, "test", "192.168.1.1") == (4, "192.168.1.2")
    with pytest.raises(ValueError):
        management.endpoint(rows * 2, "test", "192.168.1.1")


def test_repeat_bounds_and_cancel():
    log = []
    repeat(lambda: log.append("sample"), 3, 2, wait=log.append)
    assert log == ["sample", 2, "sample", 2, "sample"]
    with pytest.raises(ValueError):
        repeat(lambda: None, 1440, 3600)
    def cancel(_):
        raise KeyboardInterrupt()
    with pytest.raises(KeyboardInterrupt):
        repeat(lambda: log.append("once"), 3, 1, wait=cancel)
    assert log.count("once") == 1


@pytest.mark.parametrize("state", ["COMPLETED", "ABORTED", "ERROR"])
def test_series_records_saved_rounds(tmp_path, state):
    from threading import Event
    stop = Event()
    saved = []
    def sample():
        if saved and state == "ERROR":
            raise ValueError("fixture")
        saved.append(str(len(saved) + 1))
        if state == "ABORTED":
            stop.set()
        return saved[-1]
    options = dict(folder=tmp_path, mode="wan-wifi", source="simulation", wait=lambda _: None)
    if state == "ERROR":
        with pytest.raises(ValueError):
            repeat(sample, 2, 1, **options)
    else:
        assert repeat(sample, 2, 1, cancel=stop if state == "ABORTED" else None, **options) == state
    record = json.loads(next((tmp_path / "series").glob("*.json")).read_text(encoding="utf-8"))
    assert record["state"] == state and record["reports"] == saved
    assert record["requested"] == 2 and record["source"] == "simulation"


def test_load_profile_requires_simulation_and_limits_sessions(monkeypatch):
    rows, roles = engine.fixtures("wan-lan")
    calls = []
    original = engine.loopback_mock.exchange
    def track(protocol, nonce, pair):
        calls.append(protocol)
        return original(protocol, nonce, pair)
    monkeypatch.setattr(engine.loopback_mock, "exchange", track)
    options = dict(profile="load", checks=["load"], sessions=2)
    engine.run("wan-lan", rows, roles, preview=True, simulated=True, **options)
    engine.run("wan-lan", rows, roles, **options)
    assert not calls
    result = engine.run("wan-lan", rows, roles, simulated=True, **options)
    assert calls == ["tcp", "udp"]
    assert next(r["status"] for r in result["results"] if r["check"] == "load") == "PASS"
    with pytest.raises(ValueError):
        engine.run("wan-lan", rows, roles, profile="load", sessions=21)
