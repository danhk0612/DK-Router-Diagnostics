"""공유기 진단 엔진. OS 관측과 메모리상의 시험 자료를 분리한다."""
import loopback_mock
import management
import html
import json
import sqlite3
from contextlib import closing
import subprocess
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

MODES = {
    "lan": ("lan",), "wan": ("wan",), "wifi": ("wifi",),
    "wan-wifi": ("wan", "wifi"), "lan-wifi": ("lan", "wifi"),
    "wan-lan": ("wan", "lan"), "wan-lan-wifi": ("wan", "lan", "wifi"),
    "existing": ("existing",),
}
CHECKS = {
    "link": "연결 상태와 협상 속도", "ip": "IPv4 주소", "lease": "기존 DHCP 임대",
    "icmp": "ARP 및 ICMP", "admin": "관리 페이지 응답", "wifi": "Wi-Fi 연결 신호와 링크",
    "wan-dhcp": "WAN DHCP 협상", "wan-static": "WAN 고정 주소",
    "dns": "DNS 전달", "nat": "외부 방향 NAT", "tcp": "TCP 포트포워딩",
    "udp": "UDP 포트포워딩", "firewall": "양방향 방화벽 정책", "loopback": "NAT loopback",
    "throughput": "양방향 처리량", "load": "부하 및 장시간 안정성",
    "dmz": "DMZ 및 UPnP", "retain": "재부팅 후 설정 유지", "internal": "내부 자원 및 로그",
    "physical": "전원 및 발열", "isp": "실회선 및 DDNS",
}
DUAL = {"nat", "tcp", "udp", "dns", "firewall", "throughput", "load"}
PROFILES = {
    "custom": ("사용자 지정", 1, 10, tuple(CHECKS)),
    "basic": ("기본", 1, 10, ("link", "ip", "lease", "wifi", "admin", "icmp")),
    "detailed": ("정밀", 3, 10, tuple(CHECKS)),
    "load": ("부하", 3, 5, ("link", "tcp", "udp", "load")),
    "long": ("장시간", 61, 60, ("link", "ip", "lease", "wifi", "admin", "icmp", "tcp", "udp", "dns")),
}


def inventory():
    script = Path(__file__).with_name("inventory.ps1")
    proc = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
         script.read_text(encoding="utf-8-sig")], capture_output=True, timeout=40,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    if proc.returncode:
        raise RuntimeError(proc.stderr.decode("utf-8", "replace"))
    return json.loads(proc.stdout.decode("utf-8-sig"))


def fixtures(mode):
    rows = []
    roles = {}
    for index, role in enumerate(MODES[mode], 1):
        guid = f"fixture-{index}"
        roles[role] = guid
        rows.append(dict(guid=guid, name=role, kind="wifi" if role == "wifi" else "ethernet",
                         state="Up", speed="1 Gbps", addresses=[f"192.0.2.{index}/24"],
                         dhcp="Enabled", lease=True))
    return rows, roles


def bind(mode, rows, roles):
    if set(roles) != set(MODES[mode]) or len(set(roles.values())) != len(roles):
        raise ValueError("모든 역할에 서로 다른 어댑터를 지정하세요.")
    selected = {}
    for role, guid in roles.items():
        row = next((r for r in rows if r["guid"] == guid), None)
        kinds = {"wifi"} if role == "wifi" else {"ethernet"}
        if role == "existing":
            kinds.add("wifi")
        if not row or row["kind"] not in kinds:
            raise ValueError(f"{role} 역할에 맞는 물리 어댑터를 선택하세요.")
        selected[role] = row
    return selected


def forwarding(trace, nonce, interfaces):
    # 정규화된 모의 관측 레코드용. 실제 캡처 디코더가 아니다.
    expected = ["wan-in", "inside-in", "inside-out", "wan-out"]
    if len(trace) != 4 or len(set(interfaces)) != 2:
        return "INCONCLUSIVE"
    sequence = [(stage, iface, nonce) for stage, iface in zip(expected, [
        interfaces[0], interfaces[1], interfaces[1], interfaces[0]])]
    return "PASS" if trace == sequence else "INCONCLUSIVE"


def run(mode, rows, roles, *, simulated=False, model="", firmware="", management_ip="", management_scheme="http", icmp_ip="", checks=None, preview=False, profile="custom", sessions=4):
    selected = bind(mode, rows, roles)
    if profile not in PROFILES or not 1 <= sessions <= 20:
        raise ValueError("검사 강도와 회차당 부하 세션 수(1~20)를 확인하세요.")
    enabled = set(PROFILES[profile][3] if checks is None else checks)
    if not enabled or enabled.difference(CHECKS):
        raise ValueError("지원되는 검사 항목을 한 개 이상 선택하세요.")
    run_id = uuid.uuid4().hex
    if (management_ip or icmp_ip) and (simulated or mode not in {"lan", "wifi"}):
        raise ValueError("대상 IP 검사는 격리 확인된 LAN 또는 Wi-Fi 단독 모드에서만 실행하세요.")
    results = []

    def add(key, status, reason, role=""):
        if key not in enabled:
            status, reason = "NOT_RUN", "사용자 지정에서 제외"
        if preview:
            if key not in enabled or status in {"SKIP_UNSUPPORTED", "NOT_RUN"}:
                status = "제외"
            elif status == "INCONCLUSIVE":
                status = "조건부"
            else:
                status = "가능"
        results.append(dict(check=key, role=role, status=status, observation=reason))

    for role, row in selected.items():
        up = row["state"] == "Up"
        add("link", "PASS" if up else "WARN", f"{row['state']} / {row['speed']}", role)
        add("ip", ("PASS" if row["addresses"] else "WARN") if up else "NOT_RUN",
            f"OS 등록 IPv4 {len(row['addresses'])}개" if up else "링크 미연결", role)
        if role != "wan":
            leased = up and row["dhcp"] == "Enabled" and row["lease"]
            add("lease", "PASS" if leased else "INCONCLUSIVE",
                "기존 임대 기록 확인. 신규 협상 및 임대 서버 신원 미검증" if leased else "활성 임대 확인 불가", role)

    if mode == "wan":
        add("lease", "SKIP_UNSUPPORTED", "WAN 단독에서는 내부 DHCP 임대를 관측할 수 없음")
    dual = "wan" in selected and bool({"lan", "wifi"} & selected.keys())
    all_up = all(row["state"] == "Up" for row in selected.values())
    for key in CHECKS.keys() - {"link", "ip", "lease"}:
        if key not in enabled:
            add(key, "NOT_RUN", "사용자 지정에서 제외")
            continue
        status, reason = "NOT_RUN", "능동 검사 미구현"
        if (key == "admin" and management_ip) or (key == "icmp" and icmp_ip):
            ip = management_ip if key == "admin" else icmp_ip
            if preview:
                try:
                    management.endpoint(rows, roles[mode], ip)
                    protocol = management_scheme.upper() if key == "admin" else "ICMP"
                    status, reason = "READY", f"{protocol} 대상 IPv4가 선택한 어댑터에 직접 연결됨"
                except ValueError as exc:
                    status, reason = "NOT_RUN", str(exc)
            elif key == "admin":
                status, reason = management.check(rows, roles[mode], management_ip, run_id, management_scheme)
            else:
                status, reason = management.echo(rows, roles[mode], icmp_ip, run_id)
        elif key == "icmp" and not simulated:
            entries = sum(len(row.get("neighbors", [])) for row in selected.values())
            status, reason = "INCONCLUSIVE", f"선택 인터페이스 ARP 캐시 {entries}개. 대상 신원 및 ICMP 미검증"
        elif key in DUAL:
            if mode == "lan-wifi" and key == "throughput" and not simulated:
                status, reason = "INCONCLUSIVE", "독립 USB LAN 단말 및 Wi-Fi 임대 확인 후 guest-lan-trial.ps1로 실측"
            elif not dual:
                status, reason = "SKIP_UNSUPPORTED", "WAN 및 독립된 내부 단말 필요"
            elif not all_up:
                status, reason = "NOT_RUN", "선택한 어댑터 미연결"
            elif key == "load" and profile == "load" and simulated:
                status, reason = "READY", f"루프백 순차 부하 · 회차당 {sessions}세션 · 시작 간격 최소 0.2초"
                if not preview:
                    matched = 0
                    pair = (roles["wan"], roles.get("lan", roles.get("wifi")))
                    for i in range(sessions):
                        start = time.monotonic()
                        nonce = uuid.uuid4().hex
                        protocol = "tcp" if i % 2 == 0 else "udp"
                        trace = loopback_mock.exchange(protocol, nonce, pair)
                        matched += forwarding(trace, nonce, pair) == "PASS"
                        if i + 1 < sessions:
                            time.sleep(max(0, 0.2 - (time.monotonic() - start)))
                    status = "PASS" if matched == sessions else "INCONCLUSIVE"
                    reason = f"루프백 순차 부하 {sessions}세션 중 {matched}개 요청·응답 대조 성공"
            elif key == "load" and profile == "load":
                status, reason = "INCONCLUSIVE", "실장비 부하는 독립 WAN 단말과 nat-outbound-trial.ps1 -TestPerformance 필요"
            elif preview and simulated and key in {"tcp", "udp", "dns"}:
                status, reason = "READY", "루프백 모의 단말에서 요청 및 응답 대조"
            elif simulated and key == "dns":
                observations = []
                for via_proxy in (False, True):
                    try:
                        observations.append(loopback_mock.dns_exchange(run_id, via_proxy))
                    except OSError:
                        observations.append(False)
                status = "PASS" if all(observations) else "INCONCLUSIVE"
                reason = "루프백 DNS " + ", ".join(
                    f"{label} {'응답 일치' if ok else '미확인'}"
                    for label, ok in zip(("직접 질의", "프록시 전달"), observations))
            elif simulated and key in {"tcp", "udp"}:
                nonce = uuid.uuid4().hex
                pair = (roles["wan"], roles.get("lan", roles.get("wifi")))
                trace = loopback_mock.exchange(key, nonce, pair)
                status, reason = forwarding(trace, nonce, pair), "루프백 모의 전달 기록 4개 순서·역할·nonce 확인"
            else:
                status, reason = "INCONCLUSIVE", "독립 경로와 양측 패킷 캡처 및 분리 대조 미검증"
        elif key.startswith("wan-") and "wan" not in selected:
            status, reason = "SKIP_UNSUPPORTED", "WAN 역할 필요"
        elif key == "wifi":
            wireless = next((r for r in selected.values() if r["kind"] == "wifi"), None)
            if wireless is None:
                status, reason = "SKIP_UNSUPPORTED", "Wi-Fi 역할 필요"
            elif wireless["state"] != "Up":
                status, reason = "NOT_RUN", "Wi-Fi 미연결"
            elif (wireless.get("radio") or {}).get("signal_percent") is not None:
                radio = wireless["radio"]
                status, reason = "PASS", f"현재 신호 {radio['signal_percent']}% · 채널 {radio.get('channel', '미확인')} · 링크 {wireless['speed']}. 재연결 별도 검증"
            else:
                status, reason = "INCONCLUSIVE", "현재 연결 신호 자료 미확인"
        elif key in {"dmz", "retain"}:
            reason = "기본 검사 제외. 설정 변경 승인 및 원복 필요"
        elif key in {"isp", "physical", "internal"}:
            status, reason = "SKIP_UNSUPPORTED", "현재 관측 범위 밖"
        elif key == "loopback":
            status, reason = "SKIP_UNSUPPORTED", "별도 내부 수신기 및 우회 방지 증거 필요"
        elif key == "admin" and set(selected) == {"wan"}:
            status, reason = "SKIP_UNSUPPORTED", "관리망 역할 필요"
        elif key == "admin" and mode in {"lan", "wifi"} and not simulated:
            status, reason = "INCONCLUSIVE", "격리된 관리 IPv4 입력 필요"
        elif key == "wan-dhcp" and "wan" in selected and not simulated:
            status, reason = "INCONCLUSIVE", "직결 WAN 패킷 캡처 및 독립 임대 시험 필요"
        add(key, status, reason)
    results.sort(key=lambda r: list(CHECKS).index(r["check"]))
    if preview:
        adapters = {}
        for role, row in selected.items():
            adapters[role] = {key: row.get(key) for key in ("guid", "name", "description", "kind", "state",
                                                             "speed", "addresses", "routes", "metric", "dhcp", "radio")}
        return dict(mode=mode, profile=profile, source="simulation" if simulated else "windows", adapters=adapters, checks=results)
    return dict(id=run_id, time=datetime.now(timezone.utc).isoformat(), mode=mode, profile=profile,
                source="simulation" if simulated else "windows", model=model, firmware=firmware,
                results=results)


def save(report, folder, *, round_number=None, rounds=None, interval=None):
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    base = folder / report["id"]
    if round_number is not None:
        report = dict(report, round_number=round_number, scheduled_rounds=rounds, interval_seconds=interval)
    data = json.dumps(report, ensure_ascii=False, indent=2)
    esc = lambda value: html.escape(str(value))
    rows = "".join("<tr>" + "".join(f"<td>{esc(v)}</td>" for v in
                   [CHECKS[r["check"]], r["role"], r["status"], r["observation"]]) + "</tr>"
                   for r in report["results"])
    heading = "모의 시험" if report["source"] == "simulation" else "Windows 로컬 관측"
    details = [report["time"], report["mode"], report["model"], report["firmware"]]
    if report.get("profile") in PROFILES:
        details.append(PROFILES[report["profile"]][0])
    if "round_number" in report:
        details.append(f"예정 {report['scheduled_rounds']}회 중 {report['round_number']}회차")
        if report["scheduled_rounds"] > 1:
            details.append(f"대기 간격 {report['interval_seconds']}초")
    summary = " · ".join(esc(value) for value in details if value)
    page = (f'<!doctype html><html lang="ko"><meta charset="utf-8"><title>공유기 진단</title>'
            f'<h1>{heading}</h1><p>{summary}</p><p>대상 장비 신원 및 물리 경로 미검증. '
            'IP·SSID·GUID 미포함.</p><table border="1"><tr><th>검사</th><th>역할</th>'
            f'<th>상태</th><th>관측 및 제한</th></tr>{rows}</table></html>')
    base.with_suffix(".json").write_text(data, encoding="utf-8")
    base.with_suffix(".html").write_text(page, encoding="utf-8")
    with closing(sqlite3.connect(folder / "history.sqlite")) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS runs(id TEXT PRIMARY KEY, report TEXT NOT NULL)")
        db.execute("INSERT OR REPLACE INTO runs VALUES (?,?)", (report["id"], data))
    return base.with_suffix(".html")


def compare(first, second):
    if (first["source"], first["mode"]) != (second["source"], second["mode"]):
        raise ValueError("동일 모드 및 동일 자료 유형만 비교할 수 있습니다.")
    before = {(r["check"], r["role"]): r for r in first["results"]}
    return [dict(previous=before.get((r["check"], r["role"])), current=r)
            for r in second["results"] if before.get((r["check"], r["role"])) != r]



