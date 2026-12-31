@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (echo Run INSTALL_REQUIREMENTS.bat first.&pause&exit /b 1)
if not exist ".env" (echo Run CONFIGURE_MYSQL.bat first, or copy .env.example to .env and configure it.&pause&exit /b 1)
set DB_ENGINE=mysql
echo Open http://localhost:5000 in Chrome or Edge.
.venv\Scripts\python.exe app.py
pause
