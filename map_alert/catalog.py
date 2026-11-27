"""Offline, exact full-file MD5 catalog. Never look up players or accounts."""
KNOWN = {
    '29947ed39bc54f0bb7d56384c23a8212': '1시 미네랄 90개 겹침',
    'ec285a02a7641cf1dd910f4c3ee061df': '1시 미네랄 90개 겹침',
    '13a9482f0d773319860ad6ab1b4ab7b8': '1시 미네랄 90개 · 12시 29개 겹침',
    '11604997d0bf99073f019cef1d95c5fe': '5시 미네랄 174개 겹침',
    '4a7e41e5f4d1f77640d2b6bf27de0f6b': '5시 미네랄 450개 겹침',
}
VERIFIED = {
    '3b3b3eae1925b787ccbd624eaad51edc': 'Odyssey RE 2.0',
    '4930ad3b70668ce6f29b3c9158837935': 'Odyssey RE 2.0 안개 버전',
    '0c71be2ed503c2982604ce1d4615bb58': 'Odyssey RE 2.0 관전 버전',
}


def lookup(digest):
    if digest in KNOWN:
        return dict(status='danger', title='사기맵입니다',
                    reason=KNOWN[digest], basis='동봉된 사기맵 목록과 파일 해시 일치',
                    digest=digest)
    if digest in VERIFIED:
        return dict(status='clear', title='정식 맵',
                    reason=VERIFIED[digest], basis='동봉된 정식 맵 해시와 일치', digest=digest)
    return None
