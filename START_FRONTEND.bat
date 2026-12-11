@echo off
REM ============================================================================
REM  NetSentinel Pro - start the dashboard (Vite dev server on http://127.0.0.1:5173)
REM  - checks Node.js / npm, installs node_modules on first run
REM  - refuses to start a second copy if port 5173 is already in use
REM ============================================================================
setlocal EnableExtensions
title NetSentinel Pro - Frontend
cd /d "%~dp0frontend" || goto :no_frontend_folder

echo.
echo  NetSentinel Pro - Frontend
echo  --------------------------

netstat -ano | findstr /C:":5173 " | findstr /C:"LISTENING" >nul 2>&1
if not errorlevel 1 (
    echo [INFO] Port 5173 is already in use - the dashboard is probably running.
    echo        Opening http://127.0.0.1:5173 in your browser.
    start "" "http://127.0.0.1:5173"
    goto :end_ok
)

where node >nul 2>&1
if errorlevel 1 goto :no_node
where npm >nul 2>&1
if errorlevel 1 goto :no_node
for /f "delims=" %%v in ('node -p "process.versions.node"') do set "NODEVER=%%v"
if not defined NODEVER goto :no_node
for /f "tokens=1 delims=." %%m in ("%NODEVER%") do set "NODEMAJOR=%%m"
if not defined NODEMAJOR goto :no_node
if %NODEMAJOR% LSS 20 goto :old_node
echo [OK]   Node.js %NODEVER% found

if exist "node_modules\vite\package.json" goto :deps_ready
echo [SETUP] Installing frontend dependencies - first run only, needs internet ...
call npm install
if errorlevel 1 goto :npm_failed
:deps_ready
echo [OK]   Frontend dependencies installed

echo.
echo [START] Dashboard: http://127.0.0.1:5173   (backend expected on http://127.0.0.1:8000)
echo         Press CTRL+C to stop.
echo.
call npm run dev
echo.
echo [STOPPED] Frontend exited with code %errorlevel%.
goto :end_pause

:no_frontend_folder
echo [ERROR] The "frontend" folder was not found next to this script.
goto :end_pause
:no_node
echo [ERROR] Node.js / npm was not found. Install Node.js 22 LTS or newer from https://nodejs.org
goto :end_pause
:old_node
echo [ERROR] Node.js %NODEVER% is too old. Node.js 20.19+ is required - 22 LTS or 25 recommended.
goto :end_pause
:npm_failed
echo [ERROR] "npm install" failed. Read the messages above.
echo         Fix: delete the frontend\node_modules folder and run this script again.
echo         If an error mentions a missing "@rollup" or "lightningcss" binary, also delete
echo         frontend\package-lock.json and run "npm install" again.
goto :end_pause

:end_pause
pause
endlocal
exit /b 1
:end_ok
endlocal
exit /b 0
