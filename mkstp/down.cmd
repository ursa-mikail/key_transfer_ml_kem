@echo off
cd /d "%~dp0"
docker compose down >nul 2>&1
echo Stopped. Your data is kept. Run up to resume.
