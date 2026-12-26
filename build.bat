@echo off
setlocal
cd /d "%~dp0"

where python >nul 2>nul
if errorlevel 1 (
    echo [ERROR] Python was not found in PATH. Please install Python 3.12 and retry.
    exit /b 1
)

echo [1/3] Installing build dependencies...
python -m pip install --disable-pip-version-check -r requirements.txt
if errorlevel 1 (
    echo [ERROR] Failed to install build dependencies.
    exit /b 1
)

echo [2/3] Cleaning previous build output...
if exist build rmdir /s /q build
if exist "dist\ssh-uploader.exe" del /f /q "dist\ssh-uploader.exe"

echo [3/3] Building dist\ssh-uploader.exe...
python -m PyInstaller --noconfirm --clean --onefile --windowed --name ssh-uploader ^
  --icon assets/icon.ico ^
  --add-data "assets/icon.ico;assets" ^
  --collect-all paramiko ^
  uploader.py
if errorlevel 1 (
    echo [ERROR] PyInstaller build failed.
    exit /b 1
)

if not exist "dist\ssh-uploader.exe" (
    echo [ERROR] Build finished but dist\ssh-uploader.exe was not found.
    exit /b 1
)

echo Build succeeded: %CD%\dist\ssh-uploader.exe
endlocal
