@echo off
REM SFTM Automated Environment Setup Script (Windows)
echo [+] Initializing Secure File Transfer Monitor environment...

REM 1. Virtual environment
if not exist "venv" (
    echo [+] Creating Python virtual environment...
    python -m venv venv
)

call venv\Scripts\activate.bat

REM 2. Dependencies
echo [+] Installing production dependencies...
pip install --upgrade pip
pip install -r requirements.txt

REM 3. Environment configuration
if not exist ".env" (
    echo [+] Initializing default .env from .env.example...
    copy .env.example .env
)

REM 4. Directories
if not exist "data" mkdir data
if not exist "logs\reports" mkdir logs\reports

echo [+] Running SFTM Health Check...
python scripts\health_check.py

echo [+] SFTM Setup Complete! Start monitoring with: python main.py start
