@echo off
title  SHADOWTECT WAV SCANNER
color 0A
cd /d "%~dp0"

:: Set console window size
mode con: cols=80 lines=30

echo ========================================
echo        SHADOWTECT W.A.V SCANNER
echo ========================================
echo.
echo 📁 Base Directory: %CD%
echo.

:: Check if Python is installed
python --version >nul 2>&1
if errorlevel 1 (
    echo ❌ Python is not installed or not in PATH
    echo    Please install Python 3.8 or higher
    pause
    exit /b 1
) else (
    echo ✅ Python found
)

:: Activate virtual environment if it exists
if exist .venv\Scripts\activate.bat (
    echo 🚀 Activating virtual environment...
    call .venv\Scripts\activate.bat
    echo ✅ Virtual environment activated
) else (
    echo ⚠️  No virtual environment found, using system Python
)

echo.

echo.
echo 🚀 Starting ShadowTect...
echo.

python -m shadowtect_gui.main

set "EXIT_CODE=%errorlevel%"
if not "%EXIT_CODE%"=="0" (
    echo.
    echo Failed to start ShadowTect. Check the error messages above.
)

echo.
pause
exit /b %EXIT_CODE%