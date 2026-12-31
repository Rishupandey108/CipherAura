@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (echo Run INSTALL_REQUIREMENTS.bat first.&pause&exit /b 1)
set DB_ENGINE=sqlite
set STORAGE_MODE=local
set DEMO_AUTH=true
set RESET_DELIVERY=local
set BIND_ADDRESS=127.0.0.1
set APP_ORIGIN=http://localhost:5000
set APP_RP_ID=localhost
set ADMIN_PASSWORD=Admin@12345!
echo Offline demonstration: Open http://localhost:5000
echo First-start demo admin: admin / Admin@12345!
echo Demo recovery links: data\reset_outbox (private server files, not external email)
.venv\Scripts\python.exe app.py
pause
