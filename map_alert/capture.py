"""Elevated passive receiver. No file parsing, UI, injection or packet sending."""
import os
import queue
import threading
import time

from .events import MapEvents
from .streams import LobbyStreams


def discover_ports():
    import psutil
    verified = []
    for p in psutil.process_iter(['name', 'pid']):
        if (p.info.get('name') or '').lower() != 'starcraft.exe':
            continue
        try:
            ports = {c.laddr.port for c in p.net_connections(kind='tcp')
                     if c.status == psutil.CONN_LISTEN and c.laddr.ip in ('127.0.0.1', '::1')}
            if ports:
                verified.append((p.pid, p.create_time(), tuple(sorted(ports))))
        except (psutil.Error, OSError):
            continue
    # Never guess which of two game instances is the user's active game.
    return verified[0] if len(verified) == 1 else None


def capture_filter(ports):
    if not ports or any(type(p) is not int or not 1 <= p <= 65535 for p in ports) or len(ports) > 16:
        raise ValueError('Verified StarCraft listener ports required')
    clauses = ' or '.join(f'tcp.SrcPort == {p} or tcp.DstPort == {p}' for p in ports)
    return 'loopback and tcp and (' + clauses + ')'


class PassiveCapture:
    def __init__(self, ports):
        import pydivert
        self.ports = set(ports)
        self.handle = pydivert.WinDivert(capture_filter(ports), priority=-27000,
                                         flags=pydivert.Flag.SNIFF | pydivert.Flag.RECV_ONLY)
        self.events = queue.Queue(maxsize=128)
        self.stopping = threading.Event()
        self.failed = False
        self.packets = self.bytes = 0
        self.thread = None

    def emit(self, event):
        try:
            self.events.put_nowait(event)
        except queue.Full:
            self.failed = True  # Re-establish context; never silently miss a map.

    def start(self):
        self.handle.open()
        self.thread = threading.Thread(target=self.run, daemon=True, name='passive-sc-copy')
        self.thread.start()

    def run(self):
        streams, reducer = LobbyStreams(max_flows=32, max_buffer=256*1024), MapEvents()
        try:
            while not self.stopping.is_set() and not self.failed:
                packet = self.handle.recv()
                tcp = packet.tcp
                if not tcp:
                    continue
                self.packets += 1
                self.bytes += len(packet.payload)
                if packet.src_port in self.ports:
                    key = (packet.src_addr, packet.src_port, packet.dst_addr, packet.dst_port)
                    direction = 'server'
                elif packet.dst_port in self.ports:
                    key = (packet.dst_addr, packet.dst_port, packet.src_addr, packet.src_port)
                    direction = 'client'
                else:
                    continue
                for event in streams.feed(key, direction, tcp.seq_num, bytes(packet.payload),
                                          now=time.monotonic(), syn=bool(tcp.syn), ack=bool(tcp.ack),
                                          fin=bool(tcp.fin), rst=bool(tcp.rst)):
                    for message in reducer.consume(event):
                        self.emit(message)
        except (OSError, RuntimeError, ValueError, AttributeError):
            if not self.stopping.is_set():
                self.failed = True
        finally:
            self.stopping.set()

    def close(self):
        self.stopping.set()
        if self.handle.is_open:
            # Wake a blocked Recv before freeing its buffer/handle.
            from pydivert import windivert_dll
            try:
                windivert_dll.WinDivertShutdown(self.handle._handle, 1)
            except OSError:
                pass
            if self.thread:
                self.thread.join(2)
            self.handle.close()


def receive_loop(pipe):
    from .protocol import decode, encode, MAX_MESSAGE
    import psutil
    process = psutil.Process()
    capture = None
    current = None
    checked = reported = 0.0
    heartbeat = time.monotonic()
    failures, retry_at = 0, 0.0
    last_status = None

    def status(state, detail):
        nonlocal last_status
        if (state, detail) != last_status:
            pipe.send_bytes(encode(dict(kind='status', state=state, detail=detail)))
            last_status = (state, detail)

    try:
        status('waiting', 'SC:R 실행을 기다리고 있습니다')
        while time.monotonic()-heartbeat < 12:
            now = time.monotonic()
            if pipe.poll(.15):
                message = decode(pipe.recv_bytes(MAX_MESSAGE))
                if message == {'command': 'stop'}:
                    break
                if message != {'command': 'heartbeat'}:
                    raise ValueError('Only stop/heartbeat commands accepted')
                heartbeat = now
            if now-checked >= 2:
                checked = now
                context = discover_ports()
                if context != current or (capture and capture.failed):
                    if capture:
                        capture.close()
                        capture = None
                    pipe.send_bytes(encode({'kind': 'leave'}))
                    current = context
                if current and capture is None and now >= retry_at:
                    try:
                        capture = PassiveCapture(current[2])
                        capture.start()
                        status('listening', 'SC:R 연결됨 · 방에 입장하면 자동 검사합니다')
                        failures = 0
                    except (OSError, RuntimeError, ValueError) as exc:
                        if capture:
                            capture.close()
                        capture = None
                        failures += 1
                        retry_at = now+min(30, 5*failures)
                        status('error', f'수신 연결 실패 · 코드 {getattr(exc, "winerror", None) or type(exc).__name__}')
                elif not current:
                    status('waiting', 'SC:R 실행을 기다리고 있습니다')
            if capture:
                for _ in range(64):
                    try:
                        message = capture.events.get_nowait()
                    except queue.Empty:
                        break
                    pipe.send_bytes(encode(message))
            if now-reported >= 5:
                cpu = process.cpu_times()
                pipe.send_bytes(encode(dict(kind='metrics', packets=capture.packets if capture else 0,
                                           bytes=capture.bytes if capture else 0, pid=os.getpid(), admin=True,
                                           cpu_ms=round((cpu.user+cpu.system)*1000),
                                           rss_bytes=process.memory_info().rss)))
                reported = now
    except (OSError, EOFError, ValueError):
        pass
    finally:
        if capture:
            capture.close()
        pipe.close()
