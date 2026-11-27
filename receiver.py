"""UAC entry point; only this process is elevated. Read SECURITY.md first."""
import argparse
import os
from pathlib import Path
import re
import sys

# The UI launches this exact file with -I -B. Add only its own reviewed package.
sys.path.insert(0, str(Path(__file__).resolve().parent))


def main():
    from map_alert.paths import is_admin
    if os.name != 'nt' or not is_admin():
        raise SystemExit('수신부만 관리자 권한으로 실행해야 합니다. map.py에서 시작하세요.')
    parser = argparse.ArgumentParser()
    parser.add_argument('--pipe', required=True)
    parser.add_argument('--key', required=True)
    args = parser.parse_args()
    if not re.fullmatch(r'\\\\\.\\pipe\\SCMapAlert-[0-9a-f]{32}', args.pipe) or not re.fullmatch('[0-9a-f]{64}', args.key):
        raise SystemExit('Invalid local pipe')
    from multiprocessing.connection import Client
    from map_alert.capture import receive_loop
    try:
        pipe = Client(args.pipe, family='AF_PIPE', authkey=bytes.fromhex(args.key))
        receive_loop(pipe)
    except (OSError, EOFError):
        raise SystemExit(2)


if __name__ == '__main__':
    main()
