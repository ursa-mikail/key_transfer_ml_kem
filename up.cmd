@echo off
cd /d "%~dp0"
docker info >nul 2>&1 || (echo Docker is not running. Start Docker Desktop, then run up again. & exit /b 1)
docker compose up -d --build --wait >.up.log 2>&1
if errorlevel 1 (type .up.log & echo FAILED. If the port is busy: set PORT=9090 and run up again. & exit /b 1)
del .up.log
for /f "tokens=2 delims=:" %%a in ('docker compose port web 80') do set P=%%a
echo MK-STP Vault is live:  http://localhost:%P%
for /f %%a in ('docker compose exec -T api cat /data/admin_password') do echo Admin password:        %%a
