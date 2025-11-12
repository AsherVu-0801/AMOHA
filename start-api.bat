@echo off
cd /d %~dp0
set PORT=8787
set ALLOWED_ORIGINS=http://127.0.0.1:5500,http://localhost:5500
echo Starting Amoha API on port %PORT% ...
node index.js
pause
