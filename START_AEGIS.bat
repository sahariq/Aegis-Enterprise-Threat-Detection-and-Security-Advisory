@echo off
setlocal
cd /d "%~dp0"

where npm >nul 2>nul || (echo Node.js 20 or newer is required: https://nodejs.org/ & pause & exit /b 1)

if not exist venv\Scripts\python.exe (
    where python >nul 2>nul || (echo Python 3.12 is required: https://www.python.org/ & pause & exit /b 1)
    echo Creating the Python environment. The first run downloads several GB...
    python -m venv venv || (pause & exit /b 1)
)
venv\Scripts\python.exe -m pip install -q -r requirements.txt || (echo Installing Python packages failed. & pause & exit /b 1)
call npm --prefix frontend_react install --no-audit --no-fund || (echo Installing frontend packages failed. & pause & exit /b 1)

start "Aegis backend" cmd /k venv\Scripts\python.exe -m uvicorn backend.ids.serve.app:app --host 127.0.0.1 --port 8000
start "Aegis frontend" cmd /k npm --prefix frontend_react run dev

echo.
echo Aegis is starting at http://localhost:5173
echo The backend needs up to a minute to load its models.
echo Close the two new windows to stop it.
timeout /t 5 /nobreak >nul
start http://localhost:5173
