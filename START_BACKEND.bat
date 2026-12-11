@echo off
REM ============================================================================
REM  NetSentinel Pro - start the backend (FastAPI on http://127.0.0.1:8000)
REM  - checks Python, creates backend\.venv if missing
REM  - installs requirements from the bundled wheels (offline) or from the internet
REM  - refuses to start a second copy if port 8000 is already in use
REM  - also serves the pre-built dashboard at http://127.0.0.1:8000
REM ============================================================================
setlocal EnableExtensions
title NetSentinel Pro - Backend
cd /d "%~dp0backend" || goto :no_backend_folder

echo.
echo  NetSentinel Pro - Backend
echo  -------------------------

REM --- 1. Already running? ----------------------------------------------------
netstat -ano | findstr /C:":8000 " | findstr /C:"LISTENING" >nul 2>&1
if not errorlevel 1 (
    echo [INFO] Port 8000 is already in use.
    echo        If NetSentinel Pro is already running, open http://127.0.0.1:8000 - or run STOP_PROJECT.bat to restart it.
    echo        If another program uses port 8000, close that program and run this script again.
    goto :end_pause
)

REM --- 2. Find Python 3.10+ (prefers 3.12) -------------------------------------
set "PY="
py -3.12 -c "import sys" >nul 2>&1 && set "PY=py -3.12"
if not defined PY py -3 -c "import sys" >nul 2>&1 && set "PY=py -3"
if not defined PY python -c "import sys" >nul 2>&1 && set "PY=python"
if not defined PY goto :no_python
%PY% -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>&1
if %errorlevel% neq 0 goto :old_python
for /f "delims=" %%v in ('%PY% -c "import platform; print(platform.python_version())"') do set "PYVER=%%v"
echo [OK]   Python %PYVER% found - %PY%

REM --- 3. Virtual environment --------------------------------------------------
if exist ".venv\Scripts\python.exe" goto :venv_ready
echo [SETUP] Creating virtual environment in backend\.venv ...
%PY% -m venv .venv
if %errorlevel% neq 0 goto :venv_failed
:venv_ready
set "VENV_PY=%CD%\.venv\Scripts\python.exe"

REM --- 4. Dependencies ---------------------------------------------------------
"%VENV_PY%" -c "import fastapi, uvicorn, sqlalchemy, scapy, pandas, reportlab, httpx" >nul 2>&1
if %errorlevel% equ 0 goto :deps_ready
if not exist "wheels\*.whl" goto :install_online
echo [SETUP] Installing backend dependencies from the bundled wheels - no internet needed ...
"%VENV_PY%" -m pip install --disable-pip-version-check --no-index --find-links wheels -r requirements.txt
if %errorlevel% equ 0 goto :check_deps
echo [INFO] The bundled wheels do not match this Python installation - trying the internet instead ...
:install_online
echo [SETUP] Installing backend dependencies from the internet - first run only ...
"%VENV_PY%" -m pip install --disable-pip-version-check -r requirements.txt
if %errorlevel% neq 0 goto :pip_failed
:check_deps
"%VENV_PY%" -c "import fastapi, uvicorn, sqlalchemy, scapy, pandas, reportlab, httpx" >nul 2>&1
if %errorlevel% neq 0 goto :pip_failed
:deps_ready
echo [OK]   Backend dependencies installed

REM --- 5. Start ----------------------------------------------------------------
set PYTHONUTF8=1
echo.
echo [START] NetSentinel Pro: http://127.0.0.1:8000      API docs: http://127.0.0.1:8000/docs
echo         Simulation mode works without administrator rights.
echo         Live capture needs Npcap - see INSTALLATION_GUIDE.md.
echo         Keep this window open. Press CTRL+C or run STOP_PROJECT.bat to stop.
echo.
"%VENV_PY%" run.py
echo.
echo [STOPPED] Backend exited with code %errorlevel%.
goto :end_pause

:no_backend_folder
echo [ERROR] The "backend" folder was not found next to this script.
goto :end_pause
:no_python
echo [ERROR] Python 3.12 was not found.
echo         Install it from https://www.python.org/downloads/ and tick "Add python.exe to PATH".
goto :end_pause
:old_python
echo [ERROR] Python 3.10 or newer is required - Python 3.12 is recommended.
goto :end_pause
:venv_failed
echo [ERROR] Could not create the virtual environment backend\.venv.
goto :end_pause
:pip_failed
echo [ERROR] Installing the backend dependencies failed. Read the pip messages above.
echo         Check your internet connection, then run this script again.
echo         Tip: delete the backend\.venv folder to start from a clean environment.
goto :end_pause

:end_pause
pause
endlocal
exit /b 1
:end_ok
endlocal
exit /b 0
