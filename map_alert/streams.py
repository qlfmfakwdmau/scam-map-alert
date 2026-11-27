"""Bounded, passive TCP/HTTP/WebSocket decoding. No I/O or game dependencies.

Key: (server address, server port, client address, client port). Sequence numbers
are raw TCP uint32 values. A loss poisons that connection until a new SYN (or
expiry); bytes are never searched for a plausible JSON/frame after a loss.
Midstream attach requires a complete ordinary JSON-object text frame or an HTTP
header at the first observed byte. A missing first TCP segment cannot be inferred.
"""
from dataclasses import dataclass, field
import base64
import hashlib
import json
import re

LIMIT = 512 * 1024
HISTORY = 64 * 1024
HEADER_LIMIT = 32 * 1024
GUID = b'258EAFA5-E914-47DA-95CA-C5AB0DC85B11'


class InvalidStream(ValueError):
    pass


@dataclass(frozen=True)
class StreamEvent:
    kind: str
    key: tuple
    generation: int
    direction: str = ''
    data: object = None
    reason: str = ''


@dataclass
class _Half:
    next: object = None
    syn: object = None
    fin_at: object = None
    pending: list = field(default_factory=list)
    history: bytes = b''
    gap_since: object = None
    buffer: bytes = b''
    mode: str = 'detect'
    body: int = 0
    chunked: bool = False
    chunk: object = None
    trailer: bool = False
    fragment: object = None
    parts: bytearray = field(default_factory=bytearray)
    part_size: int = 0
    partial_since: object = None

    def size(self):
        return len(self.buffer) + len(self.history) + self.part_size + sum(len(b) for _, b in self.pending)

    def unwrap(self, seq):
        return self.next + ((seq - (self.next & 0xffffffff) + 0x80000000) & 0xffffffff) - 0x80000000

    def tcp(self, seq, payload, now, limit):
        if self.next is None:
            self.next = seq
        # The half-window comparison also handles 0xffffffff -> 0 wrap.
        start = self.unwrap(seq)
        if start > self.next + limit:
            raise InvalidStream('tcp_gap_limit')
        if self.fin_at is not None and start + len(payload) > self.fin_at:
            raise InvalidStream('tcp_data_after_fin')
        old_end = min(start + len(payload), self.next)
        history_start = self.next - len(self.history)
        overlap = max(start, history_start)
        if overlap < old_end and payload[overlap-start:old_end-start] != self.history[overlap-history_start:old_end-history_start]:
            raise InvalidStream('tcp_conflicting_retransmission')
        if start < self.next:
            payload = payload[self.next-start:]
            start = self.next
        if payload:
            pieces = sorted(self.pending + [(start, payload)], key=lambda p: p[0])
            merged = []
            for at, raw in pieces:
                if merged and at <= merged[-1][0] + len(merged[-1][1]):
                    prev, value = merged[-1]
                    n = min(prev+len(value)-at, len(raw))
                    if value[at-prev:at-prev+n] != raw[:n]:
                        raise InvalidStream('tcp_conflicting_overlap')
                    merged[-1] = (prev, value + raw[n:])
                else:
                    merged.append((at, raw))
            if len(merged) > 128 or sum(len(raw) for _, raw in merged) > limit:
                raise InvalidStream('tcp_pending_limit')
            self.pending = merged
        ready = b''
        if self.pending and self.pending[0][0] == self.next:
            _, ready = self.pending.pop(0)
            self.next += len(ready)
            self.history = (self.history + ready)[-min(HISTORY, limit//4):]
        if self.pending or self.fin_at is not None and self.fin_at > self.next:
            if self.gap_since is None: self.gap_since = now
        else:
            self.gap_since = None
        return ready


@dataclass
class _Connection:
    key: tuple
    generation: int
    touched: float
    halves: dict = field(default_factory=lambda: {'client': _Half(), 'server': _Half()})
    upgraded: bool = False
    frame_seen: bool = False
    ws_key: object = None
    requests: list = field(default_factory=list)
    blocked: bool = False


class LobbyStreams:
    """Caller supplies a monotonic clock and serializes calls (no own threads).

    `opened.data` is None; reason is http_upgrade or midstream_frame. `http.data`
    contains a full header including CRLFCRLF. `text.data` is complete UTF-8 text.
    lost/closed clear both directions before returning. Call expire even when
    there is no traffic; defaults are 5s incomplete/gap and 300s unproven/HTTP
    idle, 64 flows. A complete, settled WebSocket does not expire just for silence.
    """
    def __init__(self, *, max_buffer=LIMIT, max_flows=64, stall_timeout=5.0, idle_timeout=300.0):
        if not 1024 <= max_buffer <= LIMIT or not 1 <= max_flows <= 256:
            raise ValueError('invalid stream bounds')
        if not 0 < stall_timeout <= idle_timeout:
            raise ValueError('invalid stream timeouts')
        self.limit, self.max_flows = max_buffer, max_flows
        self.stall_timeout, self.idle_timeout = stall_timeout, idle_timeout
        self.connections = {}
        self.serial = 0

    @staticmethod
    def _event(c, kind, direction='', data=None, reason=''):
        return StreamEvent(kind, c.key, c.generation, direction, data, reason)

    def _end(self, c, kind, reason, direction=''):
        if c.blocked: return []
        c.blocked = True
        c.halves = {'client': _Half(), 'server': _Half()}
        c.requests.clear()
        return [self._event(c, kind, direction, reason=reason)]

    def _new(self, key, now):
        self.serial += 1
        c = _Connection(key, self.serial, now)
        self.connections[key] = c
        return c

    def clear(self, reason='clear'):
        events = [e for c in self.connections.values() for e in self._end(c, 'lost', reason)]
        self.connections.clear()
        return events

    def expire(self, now):
        events = []
        for key, c in list(self.connections.items()):
            settled_ws = c.upgraded and c.frame_seen and not c.blocked and not any(
                h.pending or h.buffer or h.fragment is not None or h.body or h.chunked or h.gap_since is not None
                for h in c.halves.values())
            if not c.blocked and any(
                t is not None and now-t >= self.stall_timeout
                for h in c.halves.values() for t in (h.gap_since, h.partial_since)):
                events += self._end(c, 'lost', 'incomplete_timeout')
            elif now-c.touched >= self.idle_timeout and not settled_ws:
                events += self._end(c, 'lost', 'idle_timeout')
                del self.connections[key]
        return events

    def feed(self, key, direction, seq, payload=b'', *, now, syn=False, ack=False, fin=False, rst=False):
        if direction not in ('client', 'server') or type(seq) is not int or not 0 <= seq <= 0xffffffff:
            raise ValueError('direction and raw uint32 TCP sequence required')
        key = tuple(key)
        if len(key) != 4: raise ValueError('full server/client endpoint key required')
        if not isinstance(payload, bytes): raise TypeError('payload must be bytes')
        events = self.expire(now)
        c = self.connections.get(key)
        # Unrelated empty ACK/RST/FIN traffic must not allocate/evict a flow.
        if c is None and not syn and not payload: return events
        if c and syn:
            h = c.halves[direction]
            repeated = not c.blocked and h.syn == seq
            first_reply = ack and not c.blocked and h.next is None and c.halves['client'].syn is not None
            if not repeated and not first_reply:
                events += self._end(c, 'lost', 'new_syn', direction)
                c = self._new(key, now)
        if c is None:
            if len(self.connections) >= self.max_flows:
                oldest = min(self.connections.values(), key=lambda item: (
                    0 if item.blocked else 2 if item.upgraded else 1, item.touched))
                events += self._end(oldest, 'lost', 'connection_limit')
                del self.connections[oldest.key]
            c = self._new(key, now)
        c.touched = now
        if c.blocked: return events
        h = c.halves[direction]
        # A delayed RST from an older 4-tuple generation is not authoritative.
        # Without an observed sequence baseline it cannot be validated either.
        if rst:
            if h.next is None or h.unwrap(seq) != h.next: return events
            return events + self._end(c, 'closed', 'tcp_reset', direction)
        if syn:
            h.syn = seq
            if h.next is None: h.next = seq + 1
            seq = (seq + 1) & 0xffffffff
        try:
            if len(payload) > self.limit: raise InvalidStream('segment_limit')
            if fin:
                if h.next is None: h.next = seq
                fin_at = h.unwrap(seq) + len(payload)
                if fin_at < h.next: return events  # Delayed FIN from an older generation.
                if fin_at > h.next + self.limit or h.fin_at not in (None, fin_at):
                    raise InvalidStream('invalid_tcp_fin')
                h.fin_at = fin_at
                if fin_at > h.next and h.gap_since is None: h.gap_since = now
            ready = b''
            if payload:
                ready = h.tcp(seq, payload, now, self.limit)
                h.buffer += ready
                events += self._decode(c, direction)
                # The 101 can release client frames captured before its response.
                if c.upgraded and not c.blocked:
                    events += self._decode(c, 'client' if direction == 'server' else 'server')
            for half in c.halves.values():
                partial = bool(half.buffer or half.fragment is not None or half.body or half.chunked)
                if partial and (half.partial_since is None or half is h and ready): half.partial_since = now
                if not partial: half.partial_since = None
            # TCP overlap history is independently capped (HISTORY per half).
            # Do not charge those already-decoded bytes to the pending-message
            # budget: a valid near-limit frame otherwise dies before completing.
            if sum(half.size()-len(half.history) for half in c.halves.values()) + sum(map(len, c.requests)) > self.limit:
                raise InvalidStream('connection_buffer_limit')
            if h.fin_at is not None and h.next == h.fin_at and not c.blocked:
                partial = any(half.pending or half.buffer or half.fragment is not None or half.body or half.chunked
                              for half in c.halves.values())
                events += self._end(c, 'lost' if partial else 'closed', 'tcp_fin_incomplete' if partial else 'tcp_fin', direction)
        except InvalidStream as exc:
            # Withhold all data from this feed if later bytes prove it invalid.
            events = [event for event in events if event.key != key or event.kind in ('lost', 'closed')]
            events += self._end(c, 'lost', str(exc), direction)
        return events

    @staticmethod
    def _header(raw, direction):
        lines = raw[:-4].split(b'\r\n')
        first = lines[0]
        if any(b < 32 or b == 127 for b in first): raise InvalidStream('invalid_http_start')
        pattern = rb'HTTP/1\.[01] ([0-9]{3})(?: [^\r\n]*)?' if direction == 'server' else rb'[A-Z]+ [^\x00-\x20]+ HTTP/1\.[01]'
        match = re.fullmatch(pattern, first)
        if not match: raise InvalidStream('invalid_http_start')
        headers = {}
        for line in lines[1:]:
            name, separator, value = line.partition(b':')
            if not separator or not re.fullmatch(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+", name):
                raise InvalidStream('invalid_http_header')
            name, value = name.lower(), value.strip()
            if any(b < 32 and b != 9 for b in value) or 127 in value:
                raise InvalidStream('invalid_http_value')
            if name in headers:
                if name in (b'content-length', b'transfer-encoding', b'sec-websocket-key', b'sec-websocket-accept'):
                    raise InvalidStream('duplicate_http_framing')
                headers[name] += b', ' + value
            else: headers[name] = value
        return (int(match[1]) if direction == 'server' else first.split(b' ', 1)[0]), headers

    def _http(self, c, direction, raw):
        h = c.halves[direction]
        status, headers = self._header(raw, direction)
        method = c.requests[0] if c.requests and direction == 'server' else None
        if direction == 'server' and c.requests and (status == 101 or status >= 200): c.requests.pop(0)
        upgrade = headers.get(b'upgrade', b'').lower() == b'websocket'
        connection = [v.strip().lower() for v in headers.get(b'connection', b'').split(b',')]
        if direction == 'server' and status == 101:
            if not upgrade or b'upgrade' not in connection or headers.get(b'sec-websocket-extensions'):
                raise InvalidStream('unsupported_http_upgrade')
            if b'transfer-encoding' in headers or headers.get(b'content-length', b'0') != b'0':
                raise InvalidStream('invalid_upgrade_body')
            try: accepted = base64.b64decode(headers.get(b'sec-websocket-accept', b''), validate=True)
            except ValueError: raise InvalidStream('invalid_websocket_accept')
            if len(accepted) != 20 or c.ws_key is not None and accepted != hashlib.sha1(c.ws_key+GUID).digest():
                raise InvalidStream('invalid_websocket_accept')
            c.upgraded = True
            h.mode = 'ws'
            return [self._event(c, 'opened', direction, reason='http_upgrade')]
        if direction == 'client' and upgrade:
            if status != b'GET' or b'upgrade' not in connection or headers.get(b'sec-websocket-version') != b'13':
                raise InvalidStream('invalid_websocket_request')
            c.ws_key = headers.get(b'sec-websocket-key', b'')
            try: valid_key = len(base64.b64decode(c.ws_key, validate=True)) == 16
            except ValueError: valid_key = False
            if not valid_key: raise InvalidStream('invalid_websocket_key')
            if b'transfer-encoding' in headers or headers.get(b'content-length', b'0') != b'0':
                raise InvalidStream('invalid_upgrade_body')
            h.mode = 'waiting'
        else:
            h.mode = 'http'
            length = headers.get(b'content-length')
            transfer = headers.get(b'transfer-encoding')
            if transfer and length: raise InvalidStream('ambiguous_http_body')
            if direction == 'server' and (method == b'HEAD' or status in (204, 304) or 100 <= status < 200):
                pass
            elif direction == 'server' and method == b'CONNECT' and 200 <= status < 300:
                h.mode = 'opaque'
            elif transfer:
                if transfer.lower() != b'chunked': raise InvalidStream('unsupported_http_encoding')
                h.chunked, h.chunk = True, None
            elif length is not None:
                if not re.fullmatch(rb'[0-9]+', length) or len(length.lstrip(b'0')) > 6 or int(length.lstrip(b'0') or b'0') > self.limit:
                    raise InvalidStream('http_body_limit')
                h.body = int(length.lstrip(b'0') or b'0')
            elif direction == 'server' and status not in (204, 304) and not 100 <= status < 200:
                h.mode = 'opaque'  # Close-delimited HTTP body must never become WS.
        if direction == 'client':
            c.requests.append(status)
            if len(c.requests) > 128: raise InvalidStream('http_request_limit')
        return [self._event(c, 'http', direction, data=raw)]

    def _frame(self, raw, direction):
        if len(raw) < 2: return None
        a, b = raw[:2]; opcode, final, masked = a & 15, bool(a & 128), bool(b & 128)
        if a & 112 or opcode not in (0, 1, 2, 8, 9, 10) or masked != (direction == 'client'):
            raise InvalidStream('invalid_websocket_header')
        length, offset = b & 127, 2
        if opcode >= 8 and (not final or length > 125): raise InvalidStream('invalid_websocket_control')
        if length in (126, 127):
            width = 2 if length == 126 else 8
            if len(raw) < offset+width: return None
            value = int.from_bytes(raw[offset:offset+width], 'big'); offset += width
            if value < (126 if length == 126 else 65536) or value >= 1 << 63:
                raise InvalidStream('noncanonical_websocket_length')
            length = value
        if length > self.limit: raise InvalidStream('websocket_message_limit')
        if masked:
            if len(raw) < offset+4: return None
            mask = raw[offset:offset+4]; offset += 4
        if len(raw) < offset+length: return None
        body = raw[offset:offset+length]
        if masked: body = bytes(value ^ mask[i % 4] for i, value in enumerate(body))
        return offset+length, opcode, final, body

    @staticmethod
    def _text(body):
        try: return body.decode('utf-8')
        except UnicodeError: raise InvalidStream('invalid_websocket_utf8')

    def _decode(self, c, direction):
        h = c.halves[direction]
        events = []
        for _ in range(4096):
            if c.blocked or not h.buffer: return events
            if h.mode == 'opaque': h.buffer = b''; return events
            if h.body:
                n = min(h.body, len(h.buffer)); h.body -= n; h.buffer = h.buffer[n:]
                continue
            if h.chunked:
                if h.trailer:
                    end = 2 if h.buffer.startswith(b'\r\n') else h.buffer.find(b'\r\n\r\n')+4
                    if end < 4 and end != 2:
                        if len(h.buffer) > HEADER_LIMIT: raise InvalidStream('http_trailer_limit')
                        return events
                    if end != 2: self._header(b'GET / HTTP/1.1\r\n' + h.buffer[:end], 'client')
                    h.buffer = h.buffer[end:]; h.chunked = h.trailer = False; h.mode = 'http'
                elif h.chunk is None:
                    end = h.buffer.find(b'\r\n')
                    if end < 0:
                        if len(h.buffer) > 8192: raise InvalidStream('http_chunk_header_limit')
                        return events
                    size = h.buffer[:end].split(b';', 1)[0]
                    if any(b < 32 or b == 127 for b in h.buffer[:end]): raise InvalidStream('invalid_http_chunk')
                    if not re.fullmatch(rb'[0-9A-Fa-f]+', size) or int(size, 16) > self.limit:
                        raise InvalidStream('invalid_http_chunk')
                    h.chunk = int(size, 16); h.buffer = h.buffer[end+2:]
                    if not h.chunk: h.trailer = True; h.chunk = None
                else:
                    if len(h.buffer) < h.chunk+2: return events
                    if h.buffer[h.chunk:h.chunk+2] != b'\r\n': raise InvalidStream('invalid_http_chunk_end')
                    h.buffer = h.buffer[h.chunk+2:]; h.chunk = None
                continue
            if h.mode == 'waiting':
                if not c.upgraded: return events
                h.mode = 'ws'
            if h.mode in ('detect', 'http'):
                prefixes = (b'HTTP/',) if direction == 'server' else (b'GET ', b'POST ', b'HEAD ', b'PUT ', b'DELETE ', b'OPTIONS ', b'PATCH ', b'CONNECT ', b'TRACE ')
                http = h.mode == 'http' or any(h.buffer.startswith(p) or p.startswith(h.buffer) for p in prefixes)
                if http:
                    end = h.buffer.find(b'\r\n\r\n')
                    if end < 0:
                        if len(h.buffer) > HEADER_LIMIT: raise InvalidStream('http_header_limit')
                        return events
                    if end+4 > HEADER_LIMIT: raise InvalidStream('http_header_limit')
                    raw, h.buffer = h.buffer[:end+4], h.buffer[end+4:]
                    events += self._http(c, direction, raw)
                    continue
                if not c.upgraded and (direction != 'server' or h.buffer[0] != 0x81):
                    raise InvalidStream('uncertain_midstream_boundary')
                frame = self._frame(h.buffer, direction)
                if frame is None: return events
                if not c.upgraded:
                    _, op, final, body = frame
                    if direction != 'server' or op != 1 or not final: raise InvalidStream('uncertain_midstream_boundary')
                    try: valid = isinstance(json.loads(self._text(body)), dict)
                    except (ValueError, UnicodeError, RecursionError): valid = False
                    if not valid: raise InvalidStream('uncertain_midstream_boundary')
                    c.upgraded = True
                    events.append(self._event(c, 'opened', direction, reason='midstream_frame'))
                h.mode = 'ws'
            frame = self._frame(h.buffer, direction)
            if frame is None: return events
            size, opcode, final, body = frame
            c.frame_seen = True
            h.buffer = h.buffer[size:]
            if opcode >= 8:
                if opcode == 8:
                    if len(body) == 1: raise InvalidStream('invalid_websocket_close')
                    if body:
                        code = int.from_bytes(body[:2], 'big')
                        if code < 1000 or code in (1004, 1005, 1006, 1015) or 1016 <= code < 3000 or code >= 5000:
                            raise InvalidStream('invalid_websocket_close')
                        self._text(body[2:])
                    return events + self._end(c, 'closed', 'websocket_close', direction)
                continue
            if opcode == 0:
                if h.fragment is None: raise InvalidStream('unexpected_websocket_continuation')
            else:
                if h.fragment is not None: raise InvalidStream('interrupted_websocket_fragment')
                h.fragment = opcode
            h.parts.extend(body); h.part_size += len(body)
            if h.part_size > self.limit: raise InvalidStream('websocket_message_limit')
            if final:
                if h.fragment == 1: events.append(self._event(c, 'text', direction, self._text(h.parts)))
                h.fragment = None; h.parts = bytearray(); h.part_size = 0
        raise InvalidStream('decode_work_limit')
