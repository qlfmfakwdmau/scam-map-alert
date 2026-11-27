"""Normal-user controller: UAC launches only receiver.py, authenticated local IPC."""
import ctypes
from ctypes import wintypes
from multiprocessing.connection import Listener, PipeListener
from pathlib import Path
import secrets
import subprocess
import sys
import threading
import time

from .protocol import encode, decode, validate_event, MAX_MESSAGE


class LocalOnlyPipe(PipeListener):
    stop_event = None

    def _new_handle(self, first=False):
        import _winapi
        flags = _winapi.PIPE_ACCESS_DUPLEX | _winapi.FILE_FLAG_OVERLAPPED
        if first:
            flags |= _winapi.FILE_FLAG_FIRST_PIPE_INSTANCE
        return _winapi.CreateNamedPipe(self._address, flags,
            _winapi.PIPE_TYPE_MESSAGE | _winapi.PIPE_READMODE_MESSAGE | _winapi.PIPE_WAIT | 0x8,
            2, MAX_MESSAGE, MAX_MESSAGE, _winapi.NMPWAIT_WAIT_FOREVER, _winapi.NULL)

    def accept(self):
        import _winapi
        from multiprocessing.connection import PipeConnection
        handle = self._handle_queue.pop(0)
        ov = None
        try:
            try:
                ov = _winapi.ConnectNamedPipe(handle, overlapped=True)
            except OSError as exc:
                if exc.winerror != _winapi.ERROR_NO_DATA:
                    raise
            if ov:
                until = time.monotonic()+15
                while _winapi.WaitForSingleObject(ov.event, 200) != _winapi.WAIT_OBJECT_0:
                    if time.monotonic() >= until or self.stop_event and self.stop_event.is_set():
                        ov.cancel()
                        raise OSError('수신부가 연결되지 않았습니다. 다시 시작해 주세요.')
                ov.GetOverlappedResult(True)
            return PipeConnection(handle)
        except BaseException:
            if ov:
                ov.cancel()
            _winapi.CloseHandle(handle)
            raise


class SHELLEXECUTEINFO(ctypes.Structure):
    _fields_ = [('cbSize', wintypes.DWORD), ('fMask', wintypes.ULONG), ('hwnd', wintypes.HWND),
                ('lpVerb', wintypes.LPCWSTR), ('lpFile', wintypes.LPCWSTR), ('lpParameters', wintypes.LPCWSTR),
                ('lpDirectory', wintypes.LPCWSTR), ('nShow', ctypes.c_int), ('hInstApp', wintypes.HINSTANCE),
                ('lpIDList', ctypes.c_void_p), ('lpClass', wintypes.LPCWSTR), ('hkeyClass', wintypes.HKEY),
                ('dwHotKey', wintypes.DWORD), ('hIcon', wintypes.HANDLE), ('hProcess', wintypes.HANDLE)]


def launch_receiver(address, key):
    root = Path(__file__).resolve().parent.parent
    python = Path(sys.executable)
    windowless = python.with_name('pythonw.exe')
    if windowless.is_file():
        python = windowless
    info = SHELLEXECUTEINFO()
    info.cbSize = ctypes.sizeof(info)
    info.fMask = 0x40 | 0x100  # process handle + no asynchronous launch
    info.lpVerb = 'runas'
    info.lpFile = str(python)
    info.lpParameters = subprocess.list2cmdline(['-I', '-B', str(root/'receiver.py'), '--pipe', address, '--key', key.hex()])
    info.lpDirectory = str(root)
    info.nShow = 0
    call = ctypes.WinDLL('shell32', use_last_error=True).ShellExecuteExW
    call.argtypes, call.restype = [ctypes.POINTER(SHELLEXECUTEINFO)], wintypes.BOOL
    if not call(ctypes.byref(info)):
        raise ctypes.WinError(ctypes.get_last_error())
    return info.hProcess


class ReceiverBridge:
    def __init__(self, callback):
        self.callback = callback
        self.stop_event = threading.Event()
        self.pipe = self.listener = self.process = None
        self.thread = None
        self.alive = False

    def start(self):
        if self.alive:
            return
        self.stop_event.clear()
        self.alive = True
        self.thread = threading.Thread(target=self.run, daemon=True, name='receiver-controller')
        self.thread.start()

    def run(self):
        address = r'\\.\pipe\SCMapAlert-' + secrets.token_hex(16)
        key = secrets.token_bytes(32)
        try:
            listener = Listener.__new__(Listener)
            listener._listener = LocalOnlyPipe(address)
            listener._listener.stop_event = self.stop_event
            listener._authkey = key
            self.listener = listener
            self.callback(dict(kind='status', state='starting', detail='수신부의 Windows 권한 승인을 기다립니다'))
            self.process = launch_receiver(address, key)
            self.pipe = listener.accept()
            last_beat, last_rx = 0.0, time.monotonic()
            while not self.stop_event.is_set():
                now = time.monotonic()
                if now-last_beat >= 2:
                    self.pipe.send_bytes(encode({'command': 'heartbeat'}))
                    last_beat = now
                if self.pipe.poll(.2):
                    self.callback(validate_event(decode(self.pipe.recv_bytes(MAX_MESSAGE))))
                    last_rx = now
                if now-last_rx > 15:
                    raise OSError('수신부 응답이 없습니다. 감지를 다시 시작해 주세요.')
            self.pipe.send_bytes(encode({'command': 'stop'}))
        except OSError as exc:
            message = '권한 승인이 취소되었습니다' if getattr(exc, 'winerror', None) == 1223 else str(exc)[:180]
            if not self.stop_event.is_set():
                self.callback(dict(kind='status', state='error', detail=message))
        except (ValueError, EOFError):
            if not self.stop_event.is_set():
                self.callback(dict(kind='status', state='error', detail='수신부 연결이 종료되었습니다. 감지를 다시 시작해 주세요.'))
        finally:
            if self.pipe:
                self.pipe.close()
            if self.listener:
                self.listener.close()
            if self.process:
                ctypes.windll.kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
                ctypes.windll.kernel32.CloseHandle(self.process)
            self.alive = False
            self.pipe = self.listener = self.process = None

    def stop(self):
        self.stop_event.set()
