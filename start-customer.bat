@echo off
title Customer (frontend, port 3000)
cd /d "%~dp0frontend"
if not exist .venv\Scripts\activate.bat (
  echo First run: setting up the customer app. This takes a minute.
  py -3.12 -m venv .venv
  call .venv\Scripts\activate.bat
  pip install -r requirements.txt
) else (
  call .venv\Scripts\activate.bat
)
set FRONTEND_PORT=3000
python run.py
pause
