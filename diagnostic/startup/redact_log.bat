@echo off
setlocal
cd /d "%~dp0"
if not exist "redact_log.ps1" goto missing
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0redact_log.ps1" %*
echo.
echo Done. Press any key to close.
pause >nul
exit /b 0

:missing
echo redact_log.ps1 was not found next to this file.
echo Put redact_log.bat and redact_log.ps1 in the same folder as Leeyes.exe.
echo.
echo Press any key to close.
pause >nul
exit /b 1
