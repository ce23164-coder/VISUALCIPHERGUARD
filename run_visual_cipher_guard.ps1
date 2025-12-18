# VisualCipherGuard - PowerShell Launch Script
# This script launches the VisualCipherGuard application

Write-Host ""
Write-Host "========================================" -ForegroundColor Cyan
Write-Host "  VisualCipherGuard" -ForegroundColor Green
Write-Host "  Network Encryption & Threat Analysis" -ForegroundColor Green
Write-Host "========================================" -ForegroundColor Cyan
Write-Host ""

# Check if Python is installed
try {
    $pythonVersion = python --version 2>&1
    Write-Host "Python found: $pythonVersion" -ForegroundColor Green
} catch {
    Write-Host "ERROR: Python is not installed or not in PATH!" -ForegroundColor Red
    Write-Host "Please install Python 3.8+ from https://www.python.org" -ForegroundColor Yellow
    Read-Host "Press Enter to exit"
    exit 1
}

# Change to script directory
Set-Location $PSScriptRoot

# Check if the main script exists
if (-not (Test-Path "visual_cipher_guard_tkinter.py")) {
    Write-Host "ERROR: visual_cipher_guard_tkinter.py not found!" -ForegroundColor Red
    Write-Host "Please make sure you are in the correct directory." -ForegroundColor Yellow
    Read-Host "Press Enter to exit"
    exit 1
}

Write-Host "Starting application..." -ForegroundColor Yellow
Write-Host ""

# Run the application
try {
    python visual_cipher_guard_tkinter.py
} catch {
    Write-Host ""
    Write-Host "ERROR: Application failed to start!" -ForegroundColor Red
    Write-Host $_.Exception.Message -ForegroundColor Red
    Write-Host ""
    Read-Host "Press Enter to exit"
}

