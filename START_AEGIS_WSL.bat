@echo off
REM ============================================================================
REM AEGIS IDS - Windows WSL Launcher
REM ============================================================================
REM This script launches the Aegis IDS system through Windows Subsystem for Linux

echo ========================================
echo   AEGIS IDS - WSL Launcher
echo ========================================
echo.

REM Check if WSL is installed
where wsl >nul 2>nul
if errorlevel 1 (
    echo ERROR: WSL is not installed or not in PATH
    echo.
    echo To install WSL:
    echo 1. Open PowerShell as Administrator
    echo 2. Run: wsl --install
    echo 3. Restart your computer
    echo 4. Set up a Linux distribution from Microsoft Store
    echo.
    pause
    exit /b 1
)

echo Checking WSL installation...
wsl --list --verbose
echo.

REM Get the directory of this batch file
set "SCRIPT_DIR=%~dp0"
cd /d "%SCRIPT_DIR%"

REM Convert Windows path to WSL path
for /f "tokens=*" %%i in ('wsl wslpath -a "%SCRIPT_DIR%"') do set WSL_PATH=%%i

echo Starting Aegis IDS through WSL...
echo.
echo NOTE: If this is your first run:
echo   1. Ensure Node.js is installed in WSL: sudo apt update ^&^& sudo apt install nodejs npm
echo   2. Ensure Python 3 is installed: sudo apt install python3 python3-pip python3-venv
echo   3. Update backend_auth/.env.local with MongoDB credentials if needed
echo.
echo Press Ctrl+C to stop all services
echo.

REM Launch the WSL startup script
wsl bash -c "cd '%WSL_PATH%' && chmod +x start-aegis-wsl.sh && ./start-aegis-wsl.sh"

pause
