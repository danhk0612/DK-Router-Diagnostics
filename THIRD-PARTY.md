# 구성 요소 고지

이 Windows 패키지는 CPython 3.12.1, Qt 6.12.1, PySide6 및 shiboken6 6.12.1, dpkt 1.9.8과 PyInstaller 6.22.3 부트로더를 사용한다. Python과 함께 제공되는 표준 라이브러리 및 DLL의 고지는 licenses/Python.txt에 있다. dpkt의 BSD 라이선스 및 PyInstaller의 배포 예외 원문도 licenses 폴더에 포함했다.

Qt 및 Qt for Python 라이브러리는 LGPLv3 조건으로 제공한다. 저작권은 The Qt Company 및 각 기여자에게 있다. Qt의 GPLv3·LGPLv3 사본과 포함된 구성 요소의 고지는 licenses/qtbase-notices.txt 및 licenses/pyside-setup-notices.txt에 있다. 사용자는 이 라이브러리를 수정하고 호환되는 버전으로 교체할 수 있으며 그러한 수정을 디버깅하기 위한 역공학을 할 수 있다. ZIP에서 DLL과 바인딩은 _internal/PySide6 및 _internal/shiboken6에 개별 파일로 제공한다.

릴리스의 qtbase-6.12.1.tar.xz 및 pyside-setup-6.12.1.tar.xz는 해당 버전의 원본 소스다. [Qt 원본](https://download.qt.io/archive/qt/6.12/6.12.1/submodules/qtbase-everywhere-src-6.12.1.tar.xz) · [Qt for Python 원본](https://download.qt.io/official_releases/QtForPython/pyside6/PySide6-6.12.1-src/pyside-setup-everywhere-src-6.12.1.tar.xz)

Windows 시스템의 Packet Monitor는 현장 패킷 수집 시 호출한다. VMware와 게스트 OS는 별도로 준비한다.
