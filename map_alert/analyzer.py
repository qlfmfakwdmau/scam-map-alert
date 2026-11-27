"""Bounded local MPQ/CHK reader. No privilege, network or launcher imports.

Only exact known maps are called confirmed cheats. Resource geometry is an
explainable warning, not a claim about the host. Unknown/protected != clean.
"""
import bz2
import hashlib
import struct
import time
import zlib
from collections import Counter
from pathlib import Path

from .catalog import lookup
from .mpq_codec import decrypt, mpq_hash, pkware_explode

MAX_FILE = 32 * 1024 * 1024
MAX_CHK = 16 * 1024 * 1024
RULE = 'resource-overlap-v2'


def decompress(data, expected, implode=False):
    if not data or expected > MAX_CHK:
        raise ValueError('압축 영역 제한')
    if len(data) == expected:
        return data
    if len(data) > expected:
        raise ValueError('압축 크기 불일치')
    if implode:
        out = pkware_explode(data, expected)
    else:
        mask, payload = data[0], data[1:]
        if mask == 2:
            d = zlib.decompressobj()
            out = d.decompress(payload, expected + 1)
            if not d.eof or d.unused_data:
                raise ValueError('zlib 압축 경계 불일치')
        elif mask == 8:
            out = pkware_explode(payload, expected)
        elif mask == 16:
            d = bz2.BZ2Decompressor()
            out = d.decompress(payload, max_length=expected + 1)
            if not d.eof or d.unused_data:
                raise ValueError('bzip2 압축 경계 불일치')
        else:
            raise ValueError('지원하지 않는 압축 방식')
    if len(out) != expected:
        raise ValueError('압축 해제 크기 불일치')
    return out


def read_chk(data, deadline):
    base = data.find(b'MPQ\x1a')
    if base < 0 or len(data) - base < 32:
        raise ValueError('MPQ 헤더 없음')
    _, hs, archive, version, shift, ho, bo, hn, bn = struct.unpack_from('<4sIIHHIIII', data, base)
    if version != 0 or hs < 32 or shift > 10 or not 1 <= hn <= 65536 or hn & (hn-1) or not 1 <= bn <= 65536:
        raise ValueError('보호되었거나 지원하지 않는 MPQ 구조')

    def block(offset, size):
        if offset < 0 or size < 0 or base+offset+size > len(data):
            raise ValueError('MPQ 파일 경계 불일치')
        return data[base+offset:base+offset+size]

    hashes = decrypt(block(ho, hn*16), mpq_hash('(hash table)', 3))
    blocks = decrypt(block(bo, bn*16), mpq_hash('(block table)', 3))
    name = 'staredit\\scenario.chk'
    start, a, b = mpq_hash(name, 0) & (hn-1), mpq_hash(name, 1), mpq_hash(name, 2)
    index = None
    for i in range(hn):
        aa, bb, _, _, bi = struct.unpack_from('<IIHHI', hashes, ((start+i) & (hn-1))*16)
        if bi == 0xffffffff:
            break
        if aa == a and bb == b:
            index = bi
            break
    if index is None or index >= bn:
        raise ValueError('지도 데이터가 없거나 보호된 맵')
    offset, packed, size, flags = struct.unpack_from('<IIII', blocks, index*16)
    if not 1 <= size <= MAX_CHK or not flags & 0x80000000:
        raise ValueError('지도 데이터 크기 제한 또는 미지원 구조')
    raw = block(offset, packed)
    key = mpq_hash('scenario.chk', 3)
    if flags & 0x20000:
        key = ((key + offset) ^ size) & 0xffffffff
    encrypted = bool(flags & 0x10000)
    compressed = bool(flags & 0x300)
    implode = bool(flags & 0x100)
    if flags & 0x1000000:
        raw = decrypt(raw, key) if encrypted else raw
        out = decompress(raw, size, implode) if compressed else raw
    elif not compressed:
        if encrypted:
            sector = 512 << shift
            out = b''.join(decrypt(raw[i:i+sector], (key+i//sector) & 0xffffffff)
                           for i in range(0, len(raw), sector))
        else:
            out = raw
    else:
        sector = 512 << shift
        count = (size+sector-1)//sector
        if count > 4096 or len(raw) < (count+1)*4:
            raise ValueError('섹터 개수 제한')
        table = raw[:(count+1)*4]
        if encrypted:
            table = decrypt(table, (key-1) & 0xffffffff)
        offsets = struct.unpack('<%dI' % (count+1), table)
        if offsets[0] < len(table) or offsets[-1] > len(raw):
            raise ValueError('섹터 경계 불일치')
        parts = []
        for i in range(count):
            if time.monotonic() > deadline:
                raise TimeoutError('맵 분석 시간 제한')
            if offsets[i] > offsets[i+1]:
                raise ValueError('섹터 순서 불일치')
            part = raw[offsets[i]:offsets[i+1]]
            if encrypted:
                part = decrypt(part, (key+i) & 0xffffffff)
            parts.append(decompress(part, min(sector, size-i*sector), implode))
        out = b''.join(parts)
    if len(out) != size:
        raise ValueError('지도 데이터 일부만 확인됨')
    return out


def sections(chk):
    found, at = {}, 0
    while at < len(chk):
        if at+8 > len(chk):
            raise ValueError('CHK 헤더 일부 누락')
        tag, size = struct.unpack_from('<4sI', chk, at)
        at += 8
        if at+size > len(chk):
            raise ValueError('보호된 CHK 또는 섹션 범위 불일치')
        if tag in (b'UNIT', b'DIM '):
            if tag in found:
                raise ValueError('중복 섹션이 있는 보호맵')
            found[tag] = chk[at:at+size]
        at += size
    if len(found.get(b'DIM ', b'')) != 4 or b'UNIT' not in found or len(found[b'UNIT']) % 36:
        raise ValueError('DIM/UNIT 전체 확인 불가')
    return found


def clock(x, y, w, h):
    col = 0 if x < w/3 else (2 if x > 2*w/3 else 1)
    row = 0 if y < h/3 else (2 if y > 2*h/3 else 1)
    return (('11시', '12시', '1시'), ('9시', '중앙', '3시'), ('7시', '6시', '5시'))[row][col]


def geometry(chk):
    sec = sections(chk)
    w, h = struct.unpack('<HH', sec[b'DIM '])
    if not 1 <= w <= 256 or not 1 <= h <= 256:
        raise ValueError('지도 크기 확인 불가')
    positions = []
    for at in range(0, len(sec[b'UNIT']), 36):
        x, y, kind = struct.unpack_from('<HHH', sec[b'UNIT'], at+4)
        if kind in (176, 177, 178):
            if x >= w*32 or y >= h*32:
                raise ValueError('지도 밖 자원 좌표')
            positions.append((x//32, y//32))
    tiles = Counter(positions)
    areas = Counter()
    for (x, y), n in tiles.items():
        if n > 1:
            areas[clock(x, y, w, h)] += n
    concentrated = bool(areas) and (len(areas) <= 2 or max(areas.values())/sum(areas.values()) >= .6)
    balanced = len(areas) >= 4 and max(areas.values())/sum(areas.values()) <= .45
    suspect = bool(areas) and not balanced
    detail = ' · '.join(f'{c} {n}개 겹침' for c, n in areas.most_common(4))
    return dict(status='warning' if suspect else 'clear',
                title='겹미네랄 의심' if concentrated or suspect else '겹미네랄 이상 없음',
                reason=detail or '',
                basis='로컬 맵의 미네랄 배치 분석 · 모든 종류의 맵 변조를 검사하지는 않습니다.',
                overlap_tiles=sum(n > 1 for n in tiles.values()),
                mineral_count=len(positions), width=w, height=h)


def analyze(path, expected_hash=None):
    start = time.monotonic()
    try:
        path = Path(path)
        if path.suffix.lower() not in ('.scx', '.scm') or path.stat().st_size > MAX_FILE:
            raise ValueError('검사 가능한 맵 파일 크기는 32 MiB 이하입니다.')
        with path.open('rb') as f:
            data = f.read(MAX_FILE+1)
        if len(data) > MAX_FILE:
            raise ValueError('파일 크기 제한')
        digest = hashlib.md5(data).hexdigest()
        if expected_hash and digest != expected_hash:
            raise ValueError('방의 맵 해시와 로컬 파일이 일치하지 않습니다.')
        result = lookup(digest) or geometry(read_chk(data, start+2.5))
        result.update(digest=digest, file=path.name)
    except (OSError, ValueError, IndexError, struct.error, zlib.error, TimeoutError) as exc:
        result = dict(status='unknown', title='판정 불가',
                      reason=str(exc)[:180], basis='보호맵·부분 다운로드·미지원 구조를 정상으로 처리하지 않습니다.')
    result['analysis_ms'] = round((time.monotonic()-start)*1000, 2)
    return result
