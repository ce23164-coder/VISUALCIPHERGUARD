@echo off
REM VisualCipherGuard - Quick Launch Script
REM This script launches the VisualCipherGuard application

title VisualCipherGuard - Network Encryption & Threat Analysis

echo.
echo ========================================
echo   VisualCipherGuard
echo   Network Encryption ^& Threat Analysis
echo ========================================
echo.
echo Starting application...
echo.

REM Check if Python is installed
python --version >nul 2>&1
if errorlevel 1 (
    echo ERROR: Python is not installed or not in PATH!
    echo Please install Python 3.8+ from https://www.python.org
    pause
    exit /b 1
)

REM Change to script directory
cd /d "%~dp0"

REM Check if the main script exists
if not exist "visual_cipher_guard_tkinter.py" (
    echo ERROR: visual_cipher_guard_tkinter.py not found!
    echo Please make sure you are in the correct directory.
    pause
    exit /b 1
)

REM Run the application
python visual_cipher_guard_tkinter.py

REM If there was an error, pause to see the message
if errorlevel 1 (
    echo.
    echo ERROR: Application failed to start!
    echo.
    pause
)

