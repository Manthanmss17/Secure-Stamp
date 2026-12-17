@echo off
setlocal
cd /d "%~dp0"

set "PY_EXE=%~dp0.venv\Scripts\python.exe"
if not exist "%PY_EXE%" set "PY_EXE=python"

"%PY_EXE%" "%~dp0scripts\pilot_launcher.py" start
set "RC=%ERRORLEVEL%"
if not "%RC%"=="0" (
  echo.
  echo [SecureStamp] Pilot startup exited with code %RC%. See messages above.
)
echo.
pause
exit /b %RC%
