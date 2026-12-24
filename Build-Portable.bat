@echo off
setlocal
cd /d "%~dp0"
where py >nul 2>&1
if errorlevel 1 (
    echo Python 3 is required to build NetScope.
    pause
    exit /b 1
)
py -3 -m pip install --upgrade pyinstaller
if errorlevel 1 goto :failed
py -3 -m PyInstaller --noconfirm --clean --onedir --windowed --name NetScope --add-data "static;static" app.py
if errorlevel 1 goto :failed
echo.
echo Portable build created in dist\NetScope\
echo Run dist\NetScope\NetScope.exe. Copy the whole NetScope folder to move it.
pause
exit /b 0
:failed
echo Build failed. See the error above.
pause
exit /b 1
