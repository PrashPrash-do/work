@echo off
cd /d "%~dp0"
if "%~1"=="" (set "LOG=sample_auth.log") else (set "LOG=%~1")
py triage.py "%LOG%" || python triage.py "%LOG%"
pause
