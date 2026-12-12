@echo off
setlocal
cd /d "%~dp0"
if exist "runtime\python.exe" (
  "runtime\python.exe" serve.py --open
  if errorlevel 1 goto :failed
  exit /b 0
)
if not exist ".venv\Scripts\python.exe" (
  where py >nul 2>&1
  if errorlevel 1 (
    echo Use the Keyhaven Windows portable download, or install Python 3.12 or newer.
    goto :failed
  )
  py -3 -m venv ".venv"
  if errorlevel 1 goto :failed
)
".venv\Scripts\python.exe" -m pip install --disable-pip-version-check --require-hashes -q -r requirements.txt
if errorlevel 1 goto :failed
".venv\Scripts\python.exe" serve.py --open
if errorlevel 1 goto :failed
exit /b 0
:failed
echo Keyhaven could not start. The message above gives the reason.
pause
exit /b 1
