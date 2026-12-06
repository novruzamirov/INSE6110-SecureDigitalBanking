@echo off
title Bank (backend)
cd /d "%~dp0backend"
if not exist .venv\Scripts\activate.bat (
  echo First run: setting up the bank. This takes a minute.
  py -3.12 -m venv .venv
  call .venv\Scripts\activate.bat
  pip install -r requirements.txt
) else (
  call .venv\Scripts\activate.bat
)
set BANK_KEY_PASSPHRASE=long-bank-passphrase-demo-2026
uvicorn app.main:app
pause
