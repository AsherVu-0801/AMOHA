@echo off
cd /d %~dp0
echo Installing Amoha API dependencies...
call "C:\Program Files\nodejs\npm.cmd" init -y
call "C:\Program Files\nodejs\npm.cmd" install express cors morgan express-rate-limit
call "C:\Program Files\nodejs\npm.cmd" install openai dotenv
echo Done. You can now run start-api.bat
pause
