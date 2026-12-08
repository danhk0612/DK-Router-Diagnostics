"""독립 WAN 단말의 직렬 기록과 Windows Wi-Fi 캡처에서 같은 시험을 대조한다."""
import argparse
import base64
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import zlib

from wire_evidence import verify_nat


def verify_folder(folder, wifi_component=None, *, export_wan=True):
    with TemporaryDirectory() as temp:
        return _verify_folder(folder, wifi_component, folder if export_wan else Path(temp))


def _verify_folder(folder, wifi_component, extraction):
    paths = sorted(folder.glob("inside-*.pcapng"))
    if not paths:
        raise ValueError("내부 캡처 파일이 없습니다.")
    metadata = folder / "capture-components.json"
    components = json.loads(metadata.read_text(encoding="utf-8-sig")) if metadata.is_file() else {}
    if wifi_component is None:
        wifi_component = components.get("wifi_miniport")
    physical_component = components.get("ethernet_miniport", wifi_component)
    if wifi_component is not None and folder / f"inside-{wifi_component}.pcapng" not in paths:
        raise ValueError("지정한 Wi-Fi 미니포트 캡처가 없습니다.")
    run_id = (folder / "instance-id").read_text().strip()
    marker = b"RDT_WAN_RESULT "
    records = [json.loads(line[len(marker):]) for line in
               (folder / "probe-serial.log").read_bytes().splitlines() if line.startswith(marker)]
    if len(records) != 1 or records[0]["run_id"] != run_id:
        raise ValueError("WAN 결과의 시험 ID를 확인하세요.")
    record = records[0]
    direction = record.get("direction", "outbound")
    if direction in ("disconnect", "dns", "performance"):
        direction = "outbound"
    if "error" in record:
        raise ValueError(record["error"])
    decoder = zlib.decompressobj()
    data = decoder.decompress(base64.b64decode(record["pcap"], validate=True), 140000)
    if not decoder.eof or decoder.unused_data:
        raise ValueError("WAN 캡처 크기 또는 압축 형식 오류")
    outside = folder / "outside.pcapng"
    if outside.exists():
        if outside.read_bytes() != data:
            raise ValueError("WAN 캡처와 게스트 직렬 기록이 다릅니다.")
    else:
        outside = extraction / "outside.pcapng"
        outside.write_bytes(data)
    internal = (folder / "inside-ip.txt").read_text().strip()
    results = {}
    for path in paths:
        try:
            results[path.name] = [verify_nat(path, outside, direction, internal, "198.18.0.2",
                                  "198.18.0.1", 45831, 45831, run_id, protocol,
                                  inside_wifi=path.name == f"inside-{wifi_component}.pcapng")
                                  for protocol in ("TCP", "UDP")]
        except ValueError as exc:
            results[path.name] = {"error": str(exc)}
    evidence = dict(run_id=run_id, guest_protocols=record["protocols"], captures=results)
    if record.get("direction") == "disconnect":
        events = record.get("lease_events", [])
        dropped = ("positive" in events and "no_carrier" in events and
                   events.index("positive") < events.index("no_carrier"))
        after_path = folder / "after-unplug.json"
        after = json.loads(after_path.read_text(encoding="utf-8-sig")) if after_path.is_file() else {}
        before = json.loads((folder / "client.json").read_text(encoding="utf-8-sig"))
        radio = results.get(f"inside-{physical_component}.pcapng", [])
        matched = {leg["protocol"] for leg in radio if leg["capture_match"]} if isinstance(radio, list) else set()
        protocols = {}
        for protocol in ("TCP", "UDP"):
            positive = before.get(protocol) == "PASS" and protocol in matched and protocol in record["protocols"]
            outcome = after.get("outcome", {})
            timed_out = (after.get("run_id") == run_id and outcome.get(protocol) == "INCONCLUSIVE"
                         and outcome.get(protocol + "_error") == "TimeoutError")
            protocols[protocol] = dict(before_roundtrip=positive, after_timeout=timed_out,
                                       status="PASS" if positive and dropped and timed_out else "INCONCLUSIVE")
        evidence["disconnect"] = dict(carrier_lost_after_positive=dropped, protocols=protocols)
    if record.get("direction") == "performance":
        from lan_peer import compare_measurements
        client = json.loads((folder / "client.json").read_text(encoding="utf-8-sig"))
        evidence["performance"] = compare_measurements(client["performance"], record["performance"], run_id)
    if record.get("direction") == "dns":
        import dns_probe
        gateway = json.loads((folder / "host-before.json").read_text(encoding="utf-8-sig"))["gateway"]
        observations = {}
        for via_proxy in (False, True):
            name = dns_probe.query(run_id, via_proxy).qd[0].name
            legs = {"wan": dns_probe.capture_exchange(outside, "198.18.0.2", "198.18.0.1", name)}
            for path in paths:
                legs[path.name] = dns_probe.capture_exchange(path, internal, gateway if via_proxy else "198.18.0.1",
                                                            name, path.name == f"inside-{wifi_component}.pcapng")
            observations["proxy" if via_proxy else "direct"] = legs
        evidence["dns"] = observations
    return evidence


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("folder", type=Path)
    parser.add_argument("--wifi-component", type=int, help="802.11 미니포트 구성 요소 ID")
    args = parser.parse_args()
    folder = args.folder
    result = verify_folder(folder, args.wifi_component)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    (folder / "evidence.json").write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
