
@echo off
setlocal
cd /d "%~dp0"

title SentinelSOC Docker Installer

docker compose version
if errorlevel 1 goto failed

docker info >nul 2>&1
if errorlevel 1 goto failed

if not exist ".env" (
    echo Missing .env configuration.
    echo Configure analyst credentials before continuing.
    goto failed
)

findstr /R /C:"^SENTINEL_ANALYST_PASSWORD_HASH=pbkdf2_sha256" ".env" >nul
if errorlevel 1 goto failed

findstr /R /C:"^SENTINEL_SESSION_SECRET=.." ".env" >nul
if errorlevel 1 goto failed

docker compose config --quiet
if errorlevel 1 goto failed

docker compose up -d --build
if errorlevel 1 goto failed

docker compose exec -T ollama ollama pull qwen2.5:3b
if errorlevel 1 goto failed

docker compose exec -T backend python /app/scripts/generate_events.py
if errorlevel 1 goto failed

docker compose exec -T backend python /app/scripts/load_sample_data.py
if errorlevel 1 goto failed

echo.
echo Docker installation completed.
echo Dashboard: http://127.0.0.1:8080

start "" "http://127.0.0.1:8080"

pause
exit /b 0

:failed
echo Docker installation failed.
echo Check Docker Desktop, configuration and service logs.
pause
exit /b 1
