"""MPQ crypt and bounded PKWARE decoder; see THIRD_PARTY.md."""
import struct

def _crypt_table():
    t = [0]*0x500
    seed = 0x00100001
    for i1 in range(0x100):
        i = i1
        for _ in range(5):
            seed = (seed*125 + 3) % 0x2AAAAB
            a = (seed & 0xFFFF) << 16
            seed = (seed*125 + 3) % 0x2AAAAB
            b = (seed & 0xFFFF)
            t[i] = (a | b)
            i += 0x100
    return t

CRYPT = _crypt_table()

def mpq_hash(s, htype):
    seed1 = 0x7FED7FED
    seed2 = 0xEEEEEEEE
    for c in s.upper():
        ch = ord(c)
        seed1 = (CRYPT[(htype << 8) + ch] ^ (seed1 + seed2)) & 0xFFFFFFFF
        seed2 = (ch + seed1 + seed2 + (seed2 << 5) + 3) & 0xFFFFFFFF
    return seed1

def decrypt(data, key):
    seed1 = key & 0xFFFFFFFF
    seed2 = 0xEEEEEEEE
    out = bytearray()
    n = len(data)//4
    for i in range(n):
        seed2 = (seed2 + CRYPT[0x400 + (seed1 & 0xFF)]) & 0xFFFFFFFF
        v = struct.unpack('<I', data[i*4:i*4+4])[0]
        v = (v ^ (seed1 + seed2)) & 0xFFFFFFFF
        seed1 = (((~seed1 << 0x15) & 0xFFFFFFFF) + 0x11111111 | (seed1 >> 0x0B)) & 0xFFFFFFFF
        seed2 = (v + seed2 + (seed2 << 5) + 3) & 0xFFFFFFFF
        out += struct.pack('<I', v)
    out += data[n*4:]
    return bytes(out)

_MAXBITS = 13
_LITLEN = [11,124,8,7,28,7,188,13,76,4,10,8,12,10,12,10,8,23,8,9,7,6,7,8,7,6,
           55,8,23,24,12,11,7,9,11,12,6,7,22,5,7,24,6,11,9,6,7,22,7,11,38,7,9,
           8,25,11,8,11,9,12,8,12,5,38,5,38,5,11,7,5,6,21,6,10,53,8,7,24,10,27,
           44,253,253,253,252,252,252,13,12,45,12,45,12,61,12,45,44,173]
_LENLEN = [2,35,36,53,38,23]
_DISTLEN = [2,20,53,230,247,151,248]
_BASE = [3,2,4,5,6,7,8,9,10,12,16,24,40,72,136,264]
_EXTRA = [0,0,0,0,0,0,0,0,1,2,3,4,5,6,7,8]

def _construct(rep):
    length = []
    for v in rep:
        length += [v & 0x0F] * ((v >> 4) + 1)
    n = len(length)
    count = [0] * (_MAXBITS + 1)
    for l in length:
        count[l] += 1
    offs = [0] * (_MAXBITS + 1)
    for l in range(1, _MAXBITS):
        offs[l + 1] = offs[l] + count[l]
    symbol = [0] * n
    for s in range(n):
        if length[s]:
            symbol[offs[length[s]]] = s
            offs[length[s]] += 1
    return count, symbol

_LITC = _construct(_LITLEN)
_LENC = _construct(_LENLEN)
_DISTC = _construct(_DISTLEN)

def pkware_explode(data, limit):
    pos = 0; bb = 0; bc = 0
    out = bytearray()
    dlen = len(data)

    def bits(need):
        nonlocal pos, bb, bc
        while bc < need:
            if pos >= dlen: raise ValueError("truncated implode data")
            bb |= data[pos] << bc
            pos += 1; bc += 8
        v = bb & ((1 << need) - 1)
        bb >>= need; bc -= need
        return v

    def decode(hc):
        nonlocal pos, bb, bc
        count, symbol = hc
        code = 0; first = 0; index = 0
        for length in range(1, _MAXBITS + 1):
            while bc < 1:
                if pos >= dlen: raise ValueError("truncated implode data")
                bb |= data[pos] << bc
                pos += 1; bc += 8
            code |= (bb & 1) ^ 1          # DCL 비트 반전
            bb >>= 1; bc -= 1
            c = count[length]
            if code < first + c:
                return symbol[index + code - first]
            index += c; first = (first + c) << 1; code <<= 1
        return -9

    lit = bits(8)
    dic = bits(8)
    if lit not in (0, 1):
        raise ValueError('bad literal mode')
    if not (4 <= dic <= 6):
        raise ValueError("bad dict %d" % dic)
    ap = out.append
    while True:
        if len(out) > limit: raise ValueError("implode output limit")
        if bits(1):
            sym = decode(_LENC)
            if not 0 <= sym < len(_BASE): raise ValueError("implode length")
            length = _BASE[sym] + bits(_EXTRA[sym])
            if length == 519:
                break
            sb = 2 if length == 2 else dic
            ds = decode(_DISTC)
            if ds < 0: raise ValueError("implode distance")
            dist = (ds << sb) + bits(sb) + 1
            if dist > len(out) or len(out)+length > limit: raise ValueError("implode bounds")
            start = len(out) - dist
            for k in range(length):
                ap(out[start + k])
        else:
            v = bits(8) if lit == 0 else decode(_LITC)
            if not 0 <= v <= 255: raise ValueError("implode literal")
            ap(v)
    return bytes(out)

