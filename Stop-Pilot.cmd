@echo off
setlocal
cd /d "%~dp0"

set "PY_EXE=%~dp0.venv\Scripts\python.exe"
if not exist "%PY_EXE%" set "PY_EXE=python"

echo === SecureStamp Pilot Shutdown ===
echo   [1] Stop local station agent, UI, and pause Docker containers (keep pilot DB)
echo   [2] Full destructive cleanup (requires typing CLEANUP PILOT)
set /p CHOICE="Choose 1 or 2 [1]: "

if "%CHOICE%"=="2" (
  "%PY_EXE%" "%~dp0scripts\pilot_launcher.py" stop --cleanup
) else (
  "%PY_EXE%" "%~dp0scripts\pilot_launcher.py" stop
)
set "RC=%ERRORLEVEL%"
echo.
pause
exit /b %RC%
