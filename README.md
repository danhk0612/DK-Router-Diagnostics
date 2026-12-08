# DK Router Diagnostics

Windows에서 공유기의 유선·Wi-Fi 연결 상태를 살펴보고 검사 결과를 한국어 HTML 보고서로 저장하는 도구입니다. ipTIME BE9400QCA와 Windows 11 x64에서 실장비 검증했습니다.

## 다운로드 및 첫 실행

1. [최신 Windows 릴리스](https://github.com/danhk0612/DK-Router-Diagnostics/releases/latest)에서 이름이 **windows-x64.zip**으로 끝나는 파일을 받습니다.
2. ZIP을 **모두 압축 풀기** 한 뒤 `RouterDiagnostics.exe`를 실행합니다. 같은 폴더의 `_internal`은 실행에 필요합니다. Python 설치 없이 오프라인으로 사용할 수 있습니다.
3. 첫 실행은 **모의 시험**입니다. 기본 선택으로 **검사 및 저장**을 누른 뒤 **최근 보고서 열기**를 눌러 결과 예시를 확인합니다.
4. 내 PC를 확인하려면 **Windows 로컬 관측**으로 바꾸고 실제 연결에 맞는 **연결 모드**와 **어댑터**를 고릅니다. 평소 사용 중인 네트워크를 살펴볼 때는 **기존 네트워크**를 선택합니다. **사전 점검**에서 가능한 항목과 제외 사유를 확인한 뒤 실행합니다.

기본 결과 위치는 Windows 문서 폴더 아래 `DK-Router-Diagnostics/results`입니다. **폴더 선택**으로 변경할 수 있습니다. HTML은 읽기용 보고서, JSON은 재분석용 결과입니다. **이전 결과와 비교**에서는 같은 모드와 자료 유형의 JSON 두 개를 선택합니다.

## 무엇을 확인할 수 있나요?

- 일반 PC에서 링크 상태·속도, IP 등록 상태, 기존 DHCP 임대, Wi-Fi 신호 등을 확인합니다. 격리된 LAN 또는 Wi-Fi 단독 모드에서는 직접 지정한 관리 주소에 HTTP(S) 및 ICMP 응답 검사를 할 수 있습니다.
- 기본·정밀·부하·장시간·사용자 지정으로 항목과 반복 일정을 선택합니다. 장시간 기본값은 회차 사이 60초 대기, 총 61회입니다. 중지 버튼은 현재 회차를 마치고 남은 회차를 중단합니다.
- 외부 NAT와 포트포워딩의 실측에는 별도 WAN 단말, 내부 수신기, 격리 배선이 필요합니다. 모의 시험은 공유기 없이 실행됩니다. `INCONCLUSIVE`는 판정 근거 부족, `SKIP_UNSUPPORTED`는 현재 조건에서 검사 불가를 뜻합니다. [실장비 시험 안내](FIELD-TEST.md)
- 실행파일에는 디지털 서명이 없습니다. 파일 무결성은 릴리스의 SHA-256과 비교할 수 있습니다. 아래 PowerShell 명령은 다운로드 폴더에서 실행합니다.

```powershell
Get-FileHash .\DK-Router-Diagnostics-0.1.0-windows-x64.zip -Algorithm SHA256
```

## CLI와 개발

```powershell
.\RouterDiagnostics.exe --help
.\RouterDiagnostics.exe simulate --mode wan-lan --profile basic --output .\results
.\RouterDiagnostics.exe inventory
```

소스에서 실행하려면 Windows x64, Python 3.12 x64와 PowerShell을 사용합니다.

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe router.py
.\build.ps1
```

배포 ZIP은 `build.ps1 -Portable`로 만듭니다. Qt 라이브러리와 고지 문서, 해당 버전 소스 위치는 [배포 구성](THIRD-PARTY.md)에 있습니다. 문제를 제보할 때는 Windows 버전, 선택한 모드, 기대한 결과와 실제 결과를 적어 주세요. 원본 패킷 캡처·자격증명·네트워크 주소는 공개 이슈에 올리지 마세요.
