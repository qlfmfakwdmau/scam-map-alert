"""Check release SHA-256s locally. No network and no elevation."""
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main():
    manifest=json.loads((ROOT/'SHA256SUMS.json').read_text(encoding='utf-8'))
    failed=[]
    for relative,expected in manifest.items():
        path=(ROOT/relative).resolve()
        if not path.is_relative_to(ROOT):
            failed.append(relative);continue
        try:actual=hashlib.sha256(path.read_bytes()).hexdigest()
        except OSError:actual=None
        if actual!=expected:failed.append(relative)
    print(f'Checked {len(manifest)} source/document files. Changed/missing: {len(failed)}')
    for path in failed:print(path)
    return bool(failed)


if __name__=='__main__':raise SystemExit(main())
