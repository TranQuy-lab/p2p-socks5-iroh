@echo off
taskkill /F /IM ProxyMay2.exe >nul 2>&1
set "SHORTCUT=%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\ProxyMay2.lnk"
if exist "%SHORTCUT%" del /q "%SHORTCUT%"
echo Da tat Proxy May 2 va go che do tu khoi dong.
pause
