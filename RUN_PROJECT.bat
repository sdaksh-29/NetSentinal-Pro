@echo off
REM ============================================================================
REM  NetSentinel Pro - one-click launcher
REM
REM    RUN_PROJECT.bat        Starts the backend, which also serves the pre-built
REM                           dashboard, then opens http://127.0.0.1:8000
REM                           (only Python 3.12 is needed).
REM    RUN_PROJECT.bat dev    Also starts the Vite development server
REM                           (needs Node.js) and opens http://127.0.0.1:5173
REM ============================================================================
setlocal EnableExtensions
title NetSentinel Pro - Launcher
cd /d "%~dp0"

echo.
echo  ============================================================
echo    NetSentinel Pro
echo    Real-Time Network Intrusion Detection ^& 3D Visualization
echo  ============================================================
echo.

set "MODE=%~1"
if not exist "backend\run.py" (
    echo [ERROR] The project files were not found next to this script.
    echo         Extract the whole ZIP first - right-click it and choose "Extract All..." -
    echo         then run RUN_PROJECT.bat from the extracted NetSentinel-Pro folder.
    goto :fail
)
if /i not "%MODE%"=="dev" if not exist "frontend\dist\index.html" set "MODE=dev"

REM --- prerequisites ---------------------------------------------------------
set "HAVEPY="
py -3 -c "import sys" >nul 2>&1 && set "HAVEPY=1"
if not defined HAVEPY python -c "import sys" >nul 2>&1 && set "HAVEPY=1"
if not defined HAVEPY (
    echo [ERROR] Python was not found. Install Python 3.12 from https://www.python.org/downloads/
    echo         and tick "Add python.exe to PATH" during installation.
    goto :fail
)
echo [OK] Python found.
if /i "%MODE%"=="dev" (
    where node >nul 2>&1
    if errorlevel 1 (
        echo [ERROR] Development mode needs Node.js - install it from https://nodejs.org
        echo         or run RUN_PROJECT.bat without "dev" to use the pre-built dashboard.
        goto :fail
    )
    echo [OK] Node.js found - development mode.
)

REM --- backend ---------------------------------------------------------------
netstat -ano | findstr /C:":8000 " | findstr /C:"LISTENING" >nul 2>&1
if not errorlevel 1 goto :port_busy
echo [START] Opening the backend window ...
start "NetSentinel Pro - Backend" cmd /k call "%~dp0START_BACKEND.bat"
goto :wait_backend

:port_busy
REM Port 8000 is taken: is it NetSentinel Pro (already running) or another program?
powershell -NoProfile -ExecutionPolicy Bypass -Command "try { $r = Invoke-RestMethod -Uri 'http://127.0.0.1:8000/api/health' -TimeoutSec 5; if ($r.data.version) { exit 0 } } catch { }; exit 1"
if errorlevel 1 (
    echo [ERROR] Port 8000 is already used by another program, not by NetSentinel Pro.
    echo         Close that program - for example another local web server - and run RUN_PROJECT.bat again.
    goto :fail
)
echo [INFO] NetSentinel Pro is already running on port 8000 - not starting a second copy.

:wait_backend
echo [WAIT] Waiting for the backend - the first run sets up Python packages and can take a few minutes ...
powershell -NoProfile -ExecutionPolicy Bypass -Command "$ok=$false; for($i=0; $i -lt 600; $i++){ try { Invoke-RestMethod -Uri 'http://127.0.0.1:8000/api/health' -TimeoutSec 2 | Out-Null; $ok=$true; break } catch { Start-Sleep -Seconds 1 } }; if(-not $ok){ exit 1 }"
if errorlevel 1 (
    echo [ERROR] The backend did not become ready. Check the "NetSentinel Pro - Backend" window.
    goto :fail
)
echo [OK] Backend is ready.

if /i not "%MODE%"=="dev" (
    echo [OK] Opening the dashboard: http://127.0.0.1:8000
    start "" "http://127.0.0.1:8000"
    goto :done
)

REM --- frontend development server -------------------------------------------
netstat -ano | findstr /C:":5173 " | findstr /C:"LISTENING" >nul 2>&1
if errorlevel 1 (
    echo [START] Opening the frontend window ...
    start "NetSentinel Pro - Frontend" cmd /k call "%~dp0START_FRONTEND.bat"
) else (
    echo [INFO] Frontend already running on port 5173 - not starting a second copy.
)
echo [WAIT] Waiting for the development dashboard ...
powershell -NoProfile -ExecutionPolicy Bypass -Command "$ok=$false; for($i=0; $i -lt 600; $i++){ try { Invoke-WebRequest -Uri 'http://127.0.0.1:5173' -UseBasicParsing -TimeoutSec 2 | Out-Null; $ok=$true; break } catch { Start-Sleep -Seconds 1 } }; if(-not $ok){ exit 1 }"
if errorlevel 1 (
    echo [ERROR] The dashboard did not start. Check the "NetSentinel Pro - Frontend" window.
    goto :fail
)
echo [OK] Opening the dashboard: http://127.0.0.1:5173
start "" "http://127.0.0.1:5173"

:done
echo.
echo  NetSentinel Pro is running. Stop it with STOP_PROJECT.bat.
echo  Tip: the Simulation Lab works without administrator rights; live capture needs Npcap.
echo.
timeout /t 8 >nul
endlocal
exit /b 0

:fail
echo.
echo  See INSTALLATION_GUIDE.md - section "Troubleshooting".
pause
endlocal
exit /b 1
