@echo off
cd /d "%~dp0"
py -3 -c "import sys,ctypes; assert (3,12)<=sys.version_info[:2]<(3,15), 'Python 3.12-3.14 required'; assert sys.maxsize>2**32, '64-bit Python required'; assert not ctypes.windll.shell32.IsUserAnAdmin(), 'Run setup without Administrator'"
if errorlevel 1 goto failed
if not exist ".venv\Scripts\python.exe" py -3 -m venv .venv
if errorlevel 1 goto failed
echo Installing pinned dependencies from official PyPI. This is the only online installation step.
".venv\Scripts\python.exe" -m pip --isolated install --index-url https://pypi.org/simple --require-hashes --only-binary=:all: -r requirements.txt
if errorlevel 1 goto failed
echo Ready. Run start.cmd or .venv\Scripts\python.exe -B map.py
pause
exit /b 0
:failed
echo Setup failed. Please check the message above. Do not run as Administrator.
pause
exit /b 1
