@echo off
cd /d "%~dp0"
start "" http://localhost:8000
py app.py || python app.py
pause
