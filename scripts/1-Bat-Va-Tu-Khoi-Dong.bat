@echo off
set "EXE_PATH=%~dp0ProxyMay2.exe"
set "WORK_DIR=%~dp0"
set "SHORTCUT=%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\ProxyMay2.lnk"

taskkill /F /IM ProxyMay2.exe >nul 2>&1
powershell -NoProfile -Command "$ws=New-Object -ComObject WScript.Shell; $s=$ws.CreateShortcut($env:SHORTCUT); $s.TargetPath=$env:EXE_PATH; $s.WorkingDirectory=$env:WORK_DIR; $s.Save()"
start "" "%EXE_PATH%"

echo Da bat Proxy May 2 chay ngam va cai tu dong khoi dong cung Windows.
pause
