@echo off
chcp 65001 >nul
setlocal
set "SCRIPT_DIR=%~dp0"
if not exist "%SCRIPT_DIR%FareverNetCheck.ps1" (
    echo Error: FareverNetCheck.ps1 not found in "%SCRIPT_DIR%"
    pause
    exit /b 1
)
start "" powershell.exe -NoProfile -ExecutionPolicy Bypass -STA -WindowStyle Hidden -File "%SCRIPT_DIR%FareverNetCheck.ps1"
exit /b 0
