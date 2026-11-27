"""Run: py map.py. Normal-user UI; only the receiver requests UAC."""
import argparse
import multiprocessing
import os
from pathlib import Path
import sys

sys.dont_write_bytecode = True


def main():
    parser = argparse.ArgumentParser(description='SC:R 사기맵 알림 · 독립형 소스 배포')
    parser.add_argument('--demo', action='store_true', help='수신부 없이 UI와 시험 알림만 표시')
    parser.add_argument('--data-dir', type=Path, help='설정/캐시 저장 위치 (검증용)')
    args = parser.parse_args()
    if os.name != 'nt':
        raise SystemExit('Windows 10/11 전용입니다.')
    from map_alert.paths import is_admin
    if is_admin():
        print('이 창은 관리자 권한으로 실행하지 마세요. 일반 PowerShell에서 py map.py로 실행하세요.')
        return 2
    try:
        from map_alert.ui import run
    except ImportError as exc:
        print(f'필요한 패키지를 찾지 못했습니다: {exc.name}\n먼저 일반 권한으로 setup.cmd를 실행하세요.')
        return 1
    return run(args)


if __name__ == '__main__':
    multiprocessing.freeze_support()
    raise SystemExit(main())
