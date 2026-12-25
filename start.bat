
@echo off
setlocal
cd /d "%~dp0"

title SentinelSOC Launcher

if not exist "backend\.venv\Scripts\python.exe" (
    echo Run setup.bat first.
    pause
    exit /b 1
)

if not exist ".env" (
    echo Configuration missing. Run setup.bat first.
    pause
    exit /b 1
)

if not exist "frontend\node_modules" (
    echo Frontend dependencies missing.
    echo Run setup.bat first.
    pause
    exit /b 1
)

echo Checking Ollama...

ollama list >nul 2>&1

if errorlevel 1 (
    start "SentinelSOC Ollama" ollama serve
    timeout /t 5 /nobreak >nul
)

echo Starting backend...

start "SentinelSOC Backend" /D "%CD%\backend" cmd /k ".venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --workers 1"

echo Starting frontend...

start "SentinelSOC Frontend" /D "%CD%\frontend" cmd /k "npm run dev -- --host 127.0.0.1 --port 5173 --strictPort"

timeout /t 5 /nobreak >nul

start "" "http://127.0.0.1:5173"

echo.
echo SentinelSOC launched.
echo Dashboard: http://127.0.0.1:5173
echo Close the backend and frontend windows to stop.
