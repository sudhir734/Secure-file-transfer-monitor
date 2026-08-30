#!/usr/bin/env bash
# SFTM Automated Environment Setup Script (Linux / macOS)
set -e

echo "[+] Initializing Secure File Transfer Monitor environment..."

# 1. Virtual environment
if [ ! -d "venv" ]; then
    echo "[+] Creating Python 3 virtual environment..."
    python3 -m venv venv
fi

source venv/bin/activate

# 2. Dependencies
echo "[+] Installing production dependencies..."
pip install --upgrade pip
pip install -r requirements.txt

# 3. Environment configuration
if [ ! -f ".env" ]; then
    echo "[+] Initializing default .env from .env.example..."
    cp .env.example .env
fi

# 4. Directories
mkdir -p data logs/reports

echo "[+] Running SFTM Health Check..."
python scripts/health_check.py

echo "[+] SFTM Setup Complete! Start monitoring with: python main.py start"
