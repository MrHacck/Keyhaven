@echo off
setlocal
if /i "%KEYHAVEN_MODE%"=="production" (
  echo Production verification codes are delivered by email.
  pause
  exit /b 1
)
set "KEYHAVEN_MAIL_DIR=%LOCALAPPDATA%\Keyhaven\mail"
if defined KEYHAVEN_DATA_DIR set "KEYHAVEN_MAIL_DIR=%KEYHAVEN_DATA_DIR%\mail"
for /f "delims=" %%F in ('dir /b /a:-d /o:-d "%KEYHAVEN_MAIL_DIR%\*.log" 2^>nul') do (
  start "" notepad.exe "%KEYHAVEN_MAIL_DIR%\%%F"
  exit /b 0
)
echo Request an email code in Keyhaven, then open this file again.
pause
