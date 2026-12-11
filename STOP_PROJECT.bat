@echo off
REM ============================================================================
REM  NetSentinel Pro - stop the backend (port 8000) and the frontend (port 5173)
REM ============================================================================
setlocal EnableExtensions
title NetSentinel Pro - Stop
echo.
echo  Stopping NetSentinel Pro ...

REM Ask the backend to end any running capture / simulation session cleanly first.
where curl >nul 2>&1
if not errorlevel 1 (
    curl -s -m 5 -X POST http://127.0.0.1:8000/api/monitoring/stop >nul 2>&1
    curl -s -m 5 -X POST http://127.0.0.1:8000/api/simulation/stop >nul 2>&1
)

set "FOUND="
for %%P in (8000 5173) do (
    for /f "tokens=5" %%A in ('netstat -ano ^| findstr /C:":%%P " ^| findstr /C:"LISTENING"') do (
        echo   - stopping process %%A on port %%P
        taskkill /PID %%A /T /F >nul 2>&1
        set "FOUND=1"
    )
)
taskkill /FI "WINDOWTITLE eq NetSentinel Pro - Backend*" /T /F >nul 2>&1
taskkill /FI "WINDOWTITLE eq NetSentinel Pro - Frontend*" /T /F >nul 2>&1

if defined FOUND (
    echo  Done. NetSentinel Pro has been stopped.
) else (
    echo  Nothing was running on ports 8000 or 5173.
)
echo.
timeout /t 4 >nul
endlocal
exit /b 0
