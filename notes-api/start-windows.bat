@echo off
cd /d "%~dp0"
call npm install
echo.
echo When it says it is running, open http://localhost:3000
node server.js
pause
