
@echo off
setlocal
cd /d "%~dp0"

title SentinelSOC Installer

echo ========================================
echo       SentinelSOC Windows Installer
echo ========================================

echo [1/7] Checking prerequisites...

py -3.12 --version
if errorlevel 1 goto missing_python

where node >nul 2>&1
if errorlevel 1 goto missing_node

where npm >nul 2>&1
if errorlevel 1 goto missing_node

where ollama >nul 2>&1
if errorlevel 1 goto missing_ollama

echo [2/7] Preparing Python environment...

if not exist "backend\.venv\Scripts\python.exe" (
    py -3.12 -m venv backend\.venv
    if errorlevel 1 goto failed
)

set "PYTHON=%CD%\backend\.venv\Scripts\python.exe"

"%PYTHON%" -m pip install -r backend\requirements.txt
if errorlevel 1 goto failed

echo [3/7] Installing frontend dependencies...

pushd frontend

call npm ci
if errorlevel 1 (
    popd
    goto failed
)

call npm run build
if errorlevel 1 (
    popd
    goto failed
)

popd

echo [4/7] Preparing configuration...

if not exist ".env" (
    copy ".env.example" ".env" >nul
    if errorlevel 1 goto failed
)

findstr /R /C:"^SENTINEL_ANALYST_PASSWORD_HASH=pbkdf2_sha256" ".env" >nul

if errorlevel 1 (
    "%PYTHON%" scripts\setup_auth.py
    if errorlevel 1 goto failed
)

echo [5/7] Preparing local AI model...

ollama pull qwen2.5:3b
if errorlevel 1 goto failed

echo [6/7] Preparing sample data...

if not exist "data\samples\ground_truth.json" (
    "%PYTHON%" scripts\generate_events.py
    if errorlevel 1 goto failed
)

if not exist "data\sentinel.db" (
    "%PYTHON%" scripts\load_sample_data.py
    if errorlevel 1 goto failed
) else (
    echo Existing database preserved.
)

echo [7/7] Running automated tests...

pushd backend
"%PYTHON%" -m pytest -q

if errorlevel 1 (
    popd
    goto failed
)

popd

echo.
echo ========================================
echo Installation completed successfully.
echo Run start.bat to launch SentinelSOC.
echo ========================================

pause
exit /b 0

:missing_python
echo ERROR: Python 3.12 is required.
goto failed

:missing_node
echo ERROR: Node.js and npm are required.
goto failed

:missing_ollama
echo ERROR: Ollama must be installed.
goto failed

:failed
echo.
echo Installation failed. Review the error above.
pause
exit /b 1
