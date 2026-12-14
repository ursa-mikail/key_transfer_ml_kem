@echo off
cd /d "%~dp0"
docker compose down -v --rmi local --remove-orphans >nul 2>&1
del .up.log >nul 2>&1
echo Cleaned: containers, volumes (all data and secrets) and built images are gone.
