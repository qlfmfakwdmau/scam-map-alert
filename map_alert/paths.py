"""Only local map roots and this program's data folder. No launcher JSON."""
import ctypes
import os
import uuid
from pathlib import Path


def is_admin():
    return os.name == 'nt' and bool(ctypes.windll.shell32.IsUserAnAdmin())


def data_dir():
    return Path(os.environ.get('LOCALAPPDATA', str(Path.home()))) / 'SCMapAlert'


def local_path(path):
    """Reject UNC/mapped network drives before touching their filesystem."""
    value = str(path).replace('/', '\\')
    if value.startswith('\\\\'):
        return False
    if os.name == 'nt':
        drive = Path(path).absolute().anchor
        call = ctypes.windll.kernel32.GetDriveTypeW
        call.argtypes, call.restype = [ctypes.c_wchar_p], ctypes.c_uint
        if call(drive) == 4:  # DRIVE_REMOTE
            return False
    return True


def default_map_roots():
    roots = []
    if os.name == 'nt':
        from ctypes import wintypes
        folder_id = (ctypes.c_byte * 16).from_buffer_copy(uuid.UUID('FDD39AD0-238F-46AF-ADB4-6C85480369C7').bytes_le)
        ptr = ctypes.c_void_p()
        call = ctypes.windll.shell32.SHGetKnownFolderPath
        call.argtypes = [ctypes.c_void_p, wintypes.DWORD, wintypes.HANDLE, ctypes.POINTER(ctypes.c_void_p)]
        call.restype = ctypes.c_long
        if call(ctypes.byref(folder_id), 0, None, ctypes.byref(ptr)) == 0:
            try:
                roots.append(Path(ctypes.wstring_at(ptr)) / 'StarCraft' / 'Maps')
            finally:
                ctypes.windll.ole32.CoTaskMemFree.argtypes = [ctypes.c_void_p]
                ctypes.windll.ole32.CoTaskMemFree(ptr)
        # Blizzard's own install path, read only. Do not inspect account data.
        import winreg
        for access in (winreg.KEY_READ | winreg.KEY_WOW64_32KEY, winreg.KEY_READ | winreg.KEY_WOW64_64KEY):
            try:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r'SOFTWARE\Blizzard Entertainment\StarCraft', 0, access) as key:
                    roots.append(Path(winreg.QueryValueEx(key, 'InstallPath')[0]) / 'Maps')
            except OSError:
                pass
        for env in ('ProgramFiles(x86)', 'ProgramFiles'):
            if os.environ.get(env):
                roots.append(Path(os.environ[env]) / 'StarCraft' / 'Maps')
    roots.append(Path.home() / 'Documents' / 'StarCraft' / 'Maps')
    return list(dict.fromkeys(str(p) for p in roots if local_path(p) and p.is_dir()))
