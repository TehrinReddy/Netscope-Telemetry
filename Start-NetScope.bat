@echo off
setlocal
cd /d "%~dp0"
if exist "dist\NetScope\NetScope.exe" (
    start "NetScope" "%~dp0dist\NetScope\NetScope.exe"
    exit /b 0
)
if exist "NetScope\NetScope.exe" (
    start "NetScope" "%~dp0NetScope\NetScope.exe"
    exit /b 0
)
where py >nul 2>&1
if errorlevel 1 (
    echo Portable app not found. Expected dist\NetScope\NetScope.exe.
    echo Run Build-Portable.bat on a Windows PC with Python, or install Python 3 to run from source.
    pause
    exit /b 1
)
py -3 app.py
if errorlevel 1 pause
