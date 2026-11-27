# 출처와 외부 구성요소

앱은 Python 원본으로 배포하지만 Python/Qt/WinDivert까지 모두 Python 소스만으로 동작하는 것은 아닙니다.
원본 검토 범위와 타사 네이티브 구성요소를 구분합니다.

| 구성요소 | 버전/출처 | 용도 | 라이선스 |
|---|---|---|---|
| PySide6-Essentials / shiboken6 | 6.11.1, 공식 PyPI 파일 | Qt Widgets 화면·트레이. WebEngine 없음 | LGPL-3.0 등 선택 라이선스 |
| psutil | 7.2.2, 공식 PyPI 파일 | 게임 프로세스·로컬 포트·비용 관측 | BSD-3-Clause |
| PyDivert | 3.1.3, 공식 PyPI 파일 | WinDivert Python 바인딩 | LGPL-3.0-or-later / GPL-2.0-or-later |
| WinDivert | 위 PyDivert wheel에 동봉된 DLL/SYS | 읽기 전용 로컬 패킷 복사 | 배포물의 WinDivert/바인딩 라이선스 참조 |
| PKWARE 해제 로직 | Mark Adler의 blast.c 기반 Python 포팅을 수정 | MPQ 압축 해제 | 아래 zlib 스타일 고지 |

PySide6에 Addons/WebEngine을 설치하지 않습니다.
PyPI wheel 파일 이름·URL·SHA-256은 `docs/dependency-wheels.json`에 있습니다.
소스와 네이티브 파일의 출처 확인은 해당 프로젝트의 공개 저장소/배포물을 함께 확인하세요.

- [Qt for Python](https://code.qt.io/cgit/pyside/pyside-setup.git/)
- [psutil](https://github.com/giampaolo/psutil)
- [PyDivert](https://pypi.org/project/pydivert/3.1.3/)
- [WinDivert](https://github.com/basil00/WinDivert)

## 검증 PC의 수신 드라이버

실제 시험에 사용한 PyDivert 3.1.3 동봉 파일:

```
WinDivert64.dll SHA256 c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2
WinDivert64.sys SHA256 8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2
```

SYS의 Windows Authenticode 상태는 Valid였으며 서명 주체는 `成都密思听科技有限公司`입니다.
이는 해당 PyDivert 배포물의 서명 정보 기록이며, Blizzard 서명 또는 안전성 인증이라는 뜻이 아닙니다.
이 프로젝트 ZIP은 해당 DLL/SYS를 임의로 복사해 재배포하지 않습니다. 고정된 wheel로 설치합니다.

## 폰트

폰트는 Windows에 설치된 맑은 고딕을 사용하며 웹 폰트를 내려받지 않습니다.

## PKWARE 포팅 고지

`map_alert/mpq_codec.py`의 PKWARE 부분은 Mark Adler의 blast 기반으로 작성된 기존 Python 포팅의 수정본입니다.
원래 C 구현으로 오인해서는 안 됩니다. 입력 종료·출력 길이·거리 검증을 추가했습니다.
원본: https://github.com/madler/zlib/tree/master/contrib/blast

Copyright (C) 2003, 2012, 2013 Mark Adler

This software is provided 'as-is', without any express or implied
warranty. In no event will the author be held liable for any damages
arising from the use of this software.

Permission is granted to anyone to use this software for any purpose,
including commercial applications, and to alter it and redistribute it
freely, subject to the following restrictions:

1. The origin of this software must not be misrepresented; you must not
   claim that you wrote the original software. If you use this software
   in a product, an acknowledgment in the product documentation would be
   appreciated but is not required.
2. Altered source versions must be plainly marked as such, and must not be
   misrepresented as being the original software.
3. This notice may not be removed or altered from any source distribution.

Mark Adler    madler@alumni.caltech.edu
