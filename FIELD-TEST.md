# 격리 실장비 시험

GUI의 일반 로컬 관측은 현재 PC에서 실행할 수 있다. 아래 절차는 운영 인터넷과 분리할 수 있는 현장 시험용이다. 변경 전에 대상 공유기 설정과 어댑터 역할을 확인하고 복구 기준을 저장한다.

1. 시험 LAN을 운영 서브넷과 겹치지 않게 준비한다. 운영 인터넷은 별도 어댑터를 사용한다. 시험 DHCP·DNS가 운영망으로 나가지 않도록 시험 WAN은 독립 단말과 직결한다. 기존 운영선 대신 시험용 케이블만 이동한다.
2. 관리자 PowerShell에서 `recovery-check.ps1 Before`로 로컬 기준을 저장한다. `inventory`로 물리 NIC의 GUID·종류·링크·주소·경로를 대조한다. 기본 경로를 시험 NIC가 가져가면 진행을 중단하고 복구한다.
3. WAN DHCP 관측에는 `capture-wan.ps1`, 독립 WAN 단말 준비에는 `prepare_guest.py`를 사용한다. 검증 환경은 VMware Workstation의 전용 USB 패스스루와 별도로 준비한 Ubuntu 게스트다. VM 디스크·OS·커널 모듈과 VMware는 사용자가 별도로 준비한다. 옵션은 `python prepare_guest.py --help`와 각 PowerShell 스크립트의 매개변수를 참조한다.
4. 전용 USB를 WAN VM에 넘기고 Windows는 유선 LAN 또는 Wi-Fi 내부 단말을 맡는다. `nat-outbound-trial.ps1`의 `-WanAdapter`와 `-LanAdapter` 또는 `-WifiAdapter`를 명시한다. 회차별 새 게스트와 해당 시험의 직결 WAN 캡처가 필요하다.
5. 포워딩은 대상 장비의 기존 규칙을 기록하고, 승인된 임시 규칙만 현재 내부 단말의 DHCP 주소에 적용한다. 규칙이 없을 때, 적용했을 때, 삭제한 뒤의 TCP·UDP 결과를 대조한다. `verify-wan-trial <회차 폴더>`는 양측 캡처를 재분석한다.
6. 종료 시 시험 규칙·시험 전용 경로를 제거하고 시험 VM을 종료한다. 시험 Wi-Fi와 메트릭을 원래 상태로 복구하고 USB 반환과 운영 경로를 확인한다. `recovery-check.ps1 After`로 기준과 비교한다. 원본 캡처·복구 장부는 로컬에 보관한다.

개발 중 LAN 1↔WAN 및 5GHz↔WAN의 TCP·UDP NAT, 포워딩 규칙 적용·삭제, 속도 제한 양방향 전송을 실측했다. 이 결과로 다른 장비, 실제 ISP 경로, 최대 회선 성능을 판정할 수는 없다.
