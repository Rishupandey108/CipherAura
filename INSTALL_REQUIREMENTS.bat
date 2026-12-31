@echo off
setlocal
cd /d "%~dp0"
where python >nul 2>&1
if errorlevel 1 (echo Install Python 3.10.11 and select Add Python to PATH.&pause&exit /b 1)
python -m venv .venv
if errorlevel 1 (pause&exit /b 1)
call .venv\Scripts\activate.bat
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
if errorlevel 1 (pause&exit /b 1)
echo Installation completed.
pause
