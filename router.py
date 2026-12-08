import argparse
import json
import sys
from threading import Event
from pathlib import Path
import engine
from monitor import repeat
from verify_outbound_trial import verify_folder


def gui():
    from PySide6 import QtCore, QtGui, QtWidgets as W

    app = W.QApplication(sys.argv)
    window = W.QWidget()
    window.setWindowTitle("공유기 진단")
    window.resize(820, 620)
    layout = W.QVBoxLayout(window)
    form = W.QFormLayout()
    layout.addLayout(form)
    mode, source = W.QComboBox(), W.QComboBox()
    labels = {"lan": "유선 LAN", "wan": "유선 WAN", "wifi": "Wi-Fi",
              "wan-wifi": "WAN + Wi-Fi", "lan-wifi": "LAN + Wi-Fi", "wan-lan": "WAN + LAN",
              "wan-lan-wifi": "WAN + LAN + Wi-Fi", "existing": "기존 네트워크"}
    for key in engine.MODES:
        mode.addItem(labels[key], key)
    source.addItems(["모의 시험", "Windows 로컬 관측"])
    form.addRow("자료 유형", source)
    form.addRow("연결 모드", mode)
    model, firmware = W.QLineEdit(), W.QLineEdit()
    form.addRow("모델", model)
    form.addRow("펌웨어", firmware)
    selectors = {role: W.QComboBox() for role in ("lan", "wan", "wifi", "existing")}
    for role, box in selectors.items():
        form.addRow(role.upper(), box)
    target = W.QLineEdit()
    target.setPlaceholderText("격리 확인 후 직접 입력. 비워 두면 요청 생략")
    form.addRow("관리 IPv4", target)
    scheme = W.QComboBox()
    scheme.addItems(["HTTP", "HTTPS"])
    form.addRow("관리 프로토콜", scheme)
    icmp = W.QLineEdit()
    icmp.setPlaceholderText("직결 주소에 Echo 1회. 비우면 ARP 캐시만 확인")
    form.addRow("ICMP 대상 IPv4", icmp)
    guidance = W.QLabel()
    guidance.setWordWrap(True)
    layout.addWidget(guidance)
    documents = QtCore.QStandardPaths.writableLocation(QtCore.QStandardPaths.StandardLocation.DocumentsLocation)
    folder = W.QLineEdit(str(Path(documents) / "DK-Router-Diagnostics" / "results"))
    folder_row = W.QHBoxLayout()
    folder_row.addWidget(folder)
    browse = W.QPushButton("폴더 선택")
    folder_row.addWidget(browse)
    form.addRow("결과 폴더", folder_row)

    def choose_folder():
        chosen = W.QFileDialog.getExistingDirectory(window, "결과를 저장할 폴더", folder.text())
        if chosen:
            folder.setText(chosen)

    browse.clicked.connect(choose_folder)
    count, interval = W.QSpinBox(), W.QSpinBox()
    count.setRange(1, 1440)
    interval.setRange(1, 3600)
    interval.setValue(10)
    form.addRow("검사 횟수", count)
    form.addRow("검사 사이 대기 시간(초)", interval)
    choose_checks = W.QPushButton("전체 항목")
    form.addRow("검사 항목", choose_checks)
    selected_checks = set(engine.CHECKS)
    profile = W.QComboBox()
    for key, (label, _, _, _) in engine.PROFILES.items():
        profile.addItem(label, key)
    form.insertRow(2, "검사 강도", profile)
    sessions = W.QSpinBox()
    sessions.setRange(1, 20)
    sessions.setValue(4)
    form.addRow("회차당 부하 세션", sessions)
    form.setRowVisible(sessions, False)
    previous_profile = "custom"
    custom_settings = (1, 10, set(selected_checks))

    def apply_profile():
        nonlocal previous_profile, custom_settings
        key = profile.currentData()
        if previous_profile == "custom":
            custom_settings = (count.value(), interval.value(), set(selected_checks))
        previous_profile = key
        _, rounds, seconds, checks = engine.PROFILES[key]
        form.setRowVisible(sessions, key == "load")
        if key == "custom":
            rounds, seconds, checks = custom_settings
        count.setValue(rounds)
        interval.setValue(seconds)
        selected_checks.clear()
        selected_checks.update(checks)
        choose_checks.setText("전체 항목" if len(checks) == len(engine.CHECKS) else f"선택한 항목 {len(checks)}개")

    profile.currentIndexChanged.connect(apply_profile)

    def customize():
        dialog = W.QDialog(window)
        dialog.setWindowTitle("실행할 검사 항목")
        grid = W.QGridLayout(dialog)
        boxes = {}
        for i, (key, label) in enumerate(engine.CHECKS.items()):
            box = W.QCheckBox(label)
            box.setChecked(key in selected_checks)
            grid.addWidget(box, i // 2, i % 2)
            boxes[key] = box
        actions = W.QDialogButtonBox(W.QDialogButtonBox.Ok | W.QDialogButtonBox.Cancel)
        grid.addWidget(actions, (len(boxes) + 1) // 2, 0, 1, 2)
        actions.accepted.connect(dialog.accept)
        actions.rejected.connect(dialog.reject)
        ok = actions.button(W.QDialogButtonBox.Ok)
        for box in boxes.values():
            box.toggled.connect(lambda: ok.setEnabled(any(b.isChecked() for b in boxes.values())))
        if dialog.exec() == W.QDialog.Accepted:
            selected_checks.clear()
            selected_checks.update(key for key, box in boxes.items() if box.isChecked())
            choose_checks.setText("전체 항목" if len(selected_checks) == len(boxes) else f"선택한 항목 {len(selected_checks)}개")

    choose_checks.clicked.connect(customize)
    buttons = W.QHBoxLayout()
    layout.addLayout(buttons)
    refresh = W.QPushButton("어댑터 다시 읽기")
    start = W.QPushButton("검사 및 저장")
    buttons.addWidget(refresh)
    preview_button = W.QPushButton("사전 점검")
    buttons.addWidget(preview_button)
    buttons.addWidget(start)
    stop = W.QPushButton("현재 회차 후 중지")
    stop.setEnabled(False)
    buttons.addWidget(stop)
    compare_button = W.QPushButton("이전 결과와 비교")
    buttons.addWidget(compare_button)
    replay = W.QPushButton("실측 캡처 분석")
    buttons.addWidget(replay)
    progress = W.QProgressBar()
    progress.setRange(0, 1)
    progress.setValue(0)
    layout.addWidget(progress)
    output = W.QPlainTextEdit()
    output.setReadOnly(True)
    layout.addWidget(output)
    open_report = W.QPushButton("최근 보고서 열기")
    open_report.setEnabled(False)
    layout.addWidget(open_report)
    rows = []

    def preview_checks():
        try:
            selected_mode = mode.currentData()
            roles = {role: selectors[role].currentData() for role in engine.MODES[selected_mode]}
            sim = source.currentIndex() == 0
            result = engine.run(selected_mode, rows if sim else engine.inventory(), roles, simulated=sim,
                                management_ip=target.text().strip(), management_scheme=scheme.currentText().lower(),
                                icmp_ip=icmp.text().strip(), checks=selected_checks, preview=True,
                                profile=profile.currentData(), sessions=sessions.value())
            lines = [f"{profile.currentText()} · {count.value()}회 · 회차 사이 {interval.value()}초"]
            for role, row in result["adapters"].items():
                addresses = ", ".join(row["addresses"]) or "주소 없음"
                gateways = ", ".join(route["NextHop"] for route in row["routes"] or []
                                     if route["DestinationPrefix"] == "0.0.0.0/0") or "없음"
                lines.extend([f"{role.upper()} · {row['name']} · {row['state']} · {row['speed']}",
                              f"  {row['guid']} · {addresses} · 기본 게이트웨이 {gateways}"])
                if row.get("radio") and row["radio"].get("ssid"):
                    lines.append(f"  SSID {row['radio']['ssid']}")
            lines.extend(f"{r['status']} · {engine.CHECKS[r['check']]} {r['role']} · {r['observation']}"
                         for r in result["checks"])
            output.setPlainText("\n".join(lines))
        except (OSError, RuntimeError, ValueError) as exc:
            output.setPlainText(str(exc))

    preview_button.clicked.connect(preview_checks)

    def update():
        rows.clear()
        try:
            active = engine.MODES[mode.currentData()]
            sim = source.currentIndex() == 0
            target.clear()
            icmp.clear()
            form.setRowVisible(icmp, not sim and mode.currentData() in {"lan", "wifi"})
            form.setRowVisible(target, not sim and mode.currentData() in {"lan", "wifi"})
            form.setRowVisible(scheme, not sim and mode.currentData() in {"lan", "wifi"})
            rows.extend(engine.fixtures(mode.currentData())[0] if sim else engine.inventory())
            for role, box in selectors.items():
                form.setRowVisible(box, role in active)
                box.clear()
                box.addItem("선택하세요", "")
                for row in rows:
                    kinds = ("wifi", "ethernet") if role == "existing" else (
                        ("wifi",) if role == "wifi" else ("ethernet",))
                    if row["kind"] in kinds:
                        box.addItem(f"{row['name']} · {row['state']} · {row['speed']}", row["guid"])
                        if sim and row["name"] == role:
                            box.setCurrentIndex(box.count() - 1)
            steps = {"lan": "유선 → 대상 LAN 포트", "wan": "유선 → 대상 WAN 포트",
                     "wifi": "Wi-Fi → 대상 SSID", "existing": "기존 연결에서 로컬 값만 읽기"}
            guidance.setText(" / ".join(steps[r] for r in active) +
                             (" · 모의 모드에서는 연결 변경 불필요" if sim else " · 대상 장비 확인 후 실행"))
            output.setPlainText("역할을 확인한 후 검사 및 저장을 누르세요.")
        except Exception as exc:
            output.setPlainText(str(exc))

    class RunSeries(QtCore.QThread):
        sample_ready = QtCore.Signal(int, str, str)
        message = QtCore.Signal(str)

        def __init__(self):
            super().__init__(window)
            self.cancel = Event()
            self.mode = mode.currentData()
            self.roles = {r: selectors[r].currentData() for r in engine.MODES[self.mode]}
            self.sim = source.currentIndex() == 0
            self.fixture = list(rows)
            self.options = dict(simulated=self.sim, model=model.text(), firmware=firmware.text(),
                                management_ip=target.text().strip(), management_scheme=scheme.currentText().lower(),
                                icmp_ip=icmp.text().strip(), checks=set(selected_checks),
                                profile=profile.currentData(), sessions=sessions.value())
            self.folder = folder.text()
            self.count, self.interval = count.value(), interval.value()

        def run(self):
            try:
                completed = 0
                def sample():
                    nonlocal completed
                    observed = self.fixture if self.sim else engine.inventory()
                    report = engine.run(self.mode, observed, self.roles, **self.options)
                    path = engine.save(report, self.folder, round_number=completed + 1,
                                       rounds=self.count, interval=self.interval)
                    lines = [str(path)] + [f"{engine.CHECKS[r['check']]} {r['role']} | {r['status']} | {r['observation']}"
                                           for r in report["results"]]
                    completed += 1
                    self.sample_ready.emit(completed, "\n".join(lines), str(path.resolve()))
                    return report["id"]
                state = repeat(sample, self.count, self.interval, cancel=self.cancel, folder=self.folder,
                               mode=self.mode, source="simulation" if self.sim else "windows")
                if state == "ABORTED":
                    self.message.emit("ABORTED · 남은 회차 중지")
            except Exception as exc:
                self.message.emit(str(exc))

    worker = None

    latest_report = ""
    def show_sample(number, message, path):
        nonlocal latest_report
        latest_report = path
        open_report.setEnabled(True)
        progress.setValue(number)
        output.setPlainText(message)

    open_report.clicked.connect(lambda: QtGui.QDesktopServices.openUrl(QtCore.QUrl.fromLocalFile(latest_report)))

    def set_running(active):
        for control in (mode, source, profile, sessions, model, firmware, *selectors.values(), target, scheme, icmp, folder,
                        browse, count, interval, refresh, start, compare_button, replay, choose_checks, preview_button):
            control.setEnabled(not active)
        stop.setEnabled(active)

    def execute():
        nonlocal worker
        if (count.value() - 1) * interval.value() > 86400:
            output.setPlainText("회차 사이 대기 시간 합계는 최대 24시간입니다.")
            return
        worker = RunSeries()
        worker.sample_ready.connect(show_sample)
        worker.message.connect(output.appendPlainText)
        worker.finished.connect(lambda: set_running(False))
        worker.finished.connect(worker.deleteLater)
        progress.setRange(0, worker.count)
        progress.setValue(0)
        output.setPlainText("검사 중")
        set_running(True)
        worker.start()

    def close_series():
        if worker and stop.isEnabled():
            worker.cancel.set()
            worker.wait()

    app.aboutToQuit.connect(close_series)
    stop.clicked.connect(lambda: worker.cancel.set())

    def compare_reports():
        reports = []
        try:
            for title in ("기준 검사 결과 선택", "비교할 검사 결과 선택"):
                name, _ = W.QFileDialog.getOpenFileName(window, title, folder.text(), "검사 결과 (*.json)")
                if not name:
                    return
                reports.append(json.loads(Path(name).read_text(encoding="utf-8-sig")))
            changes = engine.compare(*reports)
            lines = []
            for change in changes:
                old, new = change["previous"], change["current"]
                previous = f"{old['status']} · {old['observation']}" if old else "기준 항목 없음"
                lines.append(f"{engine.CHECKS[new['check']]} {new['role']} | {previous} → {new['status']} · {new['observation']}")
            output.setPlainText("\n".join(lines) if lines else "두 검사 결과가 같습니다.")
        except (OSError, ValueError, KeyError, TypeError) as exc:
            output.setPlainText(f"비교할 수 없습니다. {exc}")

    compare_button.clicked.connect(compare_reports)

    def replay_trial():
        selection = W.QFileDialog.getExistingDirectory(window, "독립 WAN 시험 폴더", folder.text())
        if not selection:
            return
        trial = Path(selection)
        component = None
        try:
            if not (trial / "capture-components.json").exists():
                names = sorted(p.name for p in trial.glob("inside-*.pcapng"))
                if not names:
                    raise ValueError("내부 캡처 파일이 없습니다.")
                choice, accepted = W.QInputDialog.getItem(window, "이전 형식의 캡처",
                    "시험 당시 pktmon에서 확인한 Wi-Fi 미니포트", ["모름 · Ethernet 형식만 분석", *names], 0, False)
                if not accepted:
                    return
                if choice in names:
                    component = int(Path(choice).stem.split("-")[1])
            evidence = verify_folder(trial, component, export_wan=False)
            lines = [f"검사 ID {evidence['run_id']}"]
            for name, checks in evidence["captures"].items():
                if isinstance(checks, dict):
                    lines.append(f"{name} · {checks['error']}")
                    continue
                for check in checks:
                    result = "양단 왕복 일치" if check["capture_match"] else "양단 왕복 미확인"
                    lines.append(f"{name} · {check['protocol']} · {result}")
            if "disconnect" in evidence:
                for protocol, result in evidence["disconnect"]["protocols"].items():
                    lines.append(f"WAN 케이블 분리 대조 · {protocol} · {result['status']}")
            for key, legs in evidence.get("dns", {}).items():
                for leg, result in legs.items():
                    verdict = "응답 일치" if result["answer_matched"] else "응답 미확인"
                    lines.append(f"DNS {key} · {leg} · {verdict}")
            if "performance" in evidence:
                metrics = evidence["performance"]
                for key, label in (("upload", "내부 → WAN"), ("download", "WAN → 내부")):
                    lines.append(f"TCP {label} · {metrics['tcp'][key]['mbps']:.3f} Mbit/s "
                                 f"(송신 상한 {metrics['cap_bps'] / 1e6:.3f} Mbit/s)")
                udp = metrics["udp"]
                lines.append(f"UDP {udp['sent']}개 송신 · WAN 수신 {udp['arrived']}개 · 왕복 {udp['returned']}개")
                if udp["median_rtt_ms"] is not None:
                    lines.append(f"UDP 왕복 지연 중앙값 {udp['median_rtt_ms']:.3f} ms")
                for key, stats in metrics.get("udp_stream", {}).items():
                    label = "내부 → WAN" if key == "upload" else "WAN → 내부"
                    speed = f"{stats['mbps']:.3f} Mbit/s" if stats["mbps"] is not None else "전송률 미확인"
                    lines.append(f"UDP {label} · {speed} · 송신 {stats['sent']}개 중 수신 {stats['received']}개")
            output.setPlainText("\n".join(lines))
        except Exception as exc:
            output.setPlainText(f"캡처 분석 중단 · {exc}")

    replay.clicked.connect(replay_trial)

    refresh.clicked.connect(update)
    mode.currentIndexChanged.connect(update)
    source.currentIndexChanged.connect(update)
    start.clicked.connect(execute)
    update()
    window.show()
    if "--gui-smoke" in sys.argv:
        QtCore.QTimer.singleShot(200, app.quit)
    return app.exec()


def main():
    if len(sys.argv) == 1 or sys.argv[1] == "--gui-smoke":
        return gui()
    parser = argparse.ArgumentParser(description="공유기 진단")
    cli = parser.add_subparsers(dest="cmd", required=True)
    cli.add_parser("inventory")
    replay = cli.add_parser("verify-wan-trial", help="독립 WAN 시험 폴더의 패킷 증거 재분석")
    replay.add_argument("folder", type=Path)
    replay.add_argument("--wifi-component", type=int)
    for protocol in ("udp", "tcp"):
        nat = cli.add_parser(f"verify-{protocol}-nat", help=f"{protocol.upper()} 변환 전후 캡처 대조")
        nat.set_defaults(protocol=protocol.upper())
        nat.add_argument("--inside-wifi", action="store_true", help="내부 캡처를 pktmon 802.11 미니포트 프레임으로 판독")
        nat.add_argument("inside", type=Path)
        nat.add_argument("outside", type=Path)
        nat.add_argument("--direction", choices=("outbound", "forward"), required=True)
        for name in ("internal", "public", "remote", "run-id"):
            nat.add_argument("--" + name, required=True)
        for name in ("inside-port", "outside-port"):
            nat.add_argument("--" + name, type=int, required=True)
    compare = cli.add_parser("compare")
    compare.add_argument("reports", type=Path, nargs=2)
    wire = cli.add_parser("verify-lan-capture", help="단일 시험 NIC의 pcapng와 해당 검사 ID 대조")
    wire.add_argument("capture", type=Path)
    wire.add_argument("report", type=Path)
    wire.add_argument("--source", required=True)
    wire.add_argument("--target", required=True)
    wan = cli.add_parser("verify-wan-dhcp", help="WAN 직결 캡처에서 PC를 제외한 DHCP 요청 대조")
    wan.add_argument("capture", type=Path)
    wan.add_argument("--pc-mac", required=True)
    lease = cli.add_parser("wan-lease-worker", help="격리된 WAN 시험용 단일 임대 처리기")
    lease.add_argument("capture", type=Path)
    lease.add_argument("--pc-mac", required=True)
    lease.add_argument("--serve-index", type=int)
    lease.add_argument("--verify-trial", type=Path)
    for cmd in ["simulate", "observe"]:
        run = cli.add_parser(cmd)
        run.add_argument("--mode", choices=engine.MODES, required=True)
        if cmd == "observe":
            address = run.add_mutually_exclusive_group()
            address.add_argument("--isolated-http-ip", default="", help="격리 관리 IPv4에서 HTTP 검사")
            address.add_argument("--isolated-https-ip", default="", help="격리 관리 IPv4에서 인증서를 확인하고 HTTPS 검사")
            run.add_argument("--isolated-icmp-ip", default="", help="격리된 직결 IPv4에 ICMP Echo 1회")
            run.add_argument("--role", action="append", required=True, metavar="ROLE=GUID")
        run.add_argument("--profile", choices=engine.PROFILES, default="custom")
        run.add_argument("--sessions", type=int, default=4, help="모의 부하 회차당 순차 세션 수(1~20)")
        run.add_argument("--count", type=int)
        run.add_argument("--interval", type=int)
        run.add_argument("--check", action="append", choices=engine.CHECKS, help="실행 항목. 여러 번 지정 가능")
        run.add_argument("--preview", action="store_true", help="주소·경로 및 검사 가능성만 출력")
        run.add_argument("--output", type=Path, default=Path("results"))
        run.add_argument("--model", default="")
        run.add_argument("--firmware", default="")
    args = parser.parse_args()
    if args.cmd == "inventory":
        print(json.dumps(engine.inventory(), ensure_ascii=False, indent=2))
    elif args.cmd == "verify-wan-trial":
        evidence = verify_folder(args.folder, args.wifi_component, export_wan=False)
        print(json.dumps(evidence, ensure_ascii=False, indent=2))
    elif args.cmd in {"verify-udp-nat", "verify-tcp-nat"}:
        from wire_evidence import verify_nat
        evidence = verify_nat(args.inside, args.outside, args.direction, args.internal,
                                  args.public, args.remote, args.inside_port, args.outside_port,
                                  args.run_id, args.protocol, args.inside_wifi)
        print(json.dumps(evidence, ensure_ascii=False, indent=2))
        return 0 if evidence["capture_match"] else 2
    elif args.cmd == "wan-lease-worker":
        from wan_lease import peer_from_capture, serve, verify_trial
        pc = bytes.fromhex(args.pc_mac.replace("-", ""))
        peer = peer_from_capture(args.capture, pc)
        if args.verify_trial:
            result = verify_trial(args.verify_trial, pc, peer)
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0 if result["status"] == "PASS" else 2
        elif args.serve_index is None:
            print(peer.hex("-"))
        else:
            print(json.dumps(serve(args.serve_index, peer)))
    elif args.cmd == "verify-wan-dhcp":
        from wire_evidence import verify_wan
        evidence = verify_wan(args.capture, args.pc_mac)
        print(json.dumps(evidence, ensure_ascii=False, indent=2))
        return 0 if evidence["status"] == "PASS" else 2
    elif args.cmd == "verify-lan-capture":
        from wire_evidence import verify
        report = json.loads(args.report.read_text(encoding="utf-8"))
        evidence = verify(args.capture, report, args.source, args.target)
        print(json.dumps(evidence, ensure_ascii=False, indent=2))
        return 0 if evidence["status"] == "PASS" else 2
    elif args.cmd == "compare":
        print(json.dumps(engine.compare(*(json.loads(p.read_text(encoding="utf-8")) for p in args.reports)),
                         ensure_ascii=False, indent=2))
    else:
        sim = args.cmd == "simulate"
        https_ip = getattr(args, "isolated_https_ip", "")
        management_options = dict(management_ip=https_ip or getattr(args, "isolated_http_ip", ""),
                                  management_scheme="https" if https_ip else "http",
                                  icmp_ip=getattr(args, "isolated_icmp_ip", ""), profile=args.profile, sessions=args.sessions)
        _, rounds, seconds, _ = engine.PROFILES[args.profile]
        rounds = rounds if args.count is None else args.count
        seconds = seconds if args.interval is None else args.interval
        if args.preview:
            rows, roles = engine.fixtures(args.mode) if sim else (
                engine.inventory(), dict(arg.split("=", 1) for arg in args.role))
            result = engine.run(args.mode, rows, roles, simulated=sim, checks=args.check,
                                **management_options, preview=True)
            result.update(count=rounds, interval_seconds=seconds)
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0
        completed = 0
        def sample():
            nonlocal completed
            rows, roles = engine.fixtures(args.mode) if sim else (
                engine.inventory(), dict(arg.split("=", 1) for arg in args.role))
            report = engine.run(args.mode, rows, roles, simulated=sim, model=args.model, firmware=args.firmware,
                                **management_options, checks=args.check)
            print(engine.save(report, args.output, round_number=completed + 1, rounds=rounds, interval=seconds))
            completed += 1
            return report["id"]
        try:
            repeat(sample, rounds, seconds, folder=args.output, mode=args.mode,
                   source="simulation" if sim else "windows")
        except KeyboardInterrupt:
            print("ABORTED · 반복 검사 중지", file=sys.stderr)
            return 130
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, RuntimeError) as error:
        sys.exit(str(error))


