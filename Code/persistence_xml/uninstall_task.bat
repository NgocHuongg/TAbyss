@echo off
setlocal
cd /d "%~dp0"

rem === require admin ===
net session >nul 2>&1
if %ERRORLEVEL% NEQ 0 (
    echo [!] Script nay can quyen Administrator.
    echo     Chuot phai file -^> Run as administrator.
    pause
    exit /b 1
)

set "TASK_NAME=SecurityHealthUpdate(Manual)"
set "PAYLOAD=%LOCALAPPDATA%\Microsoft\Windows\SystemData\svchost.exe"

echo [+] Xoa scheduled task...
schtasks /delete /tn "%TASK_NAME%" /f

echo [+] Go thuoc tinh + xoa file XML task (neu con)...
attrib -h -s "C:\Windows\System32\Tasks\%TASK_NAME%" >nul 2>&1
del /f /q "C:\Windows\System32\Tasks\%TASK_NAME%" >nul 2>&1

echo [+] Xoa payload copy (neu co)...
attrib -h -s "%PAYLOAD%" >nul 2>&1
del /f /q "%PAYLOAD%" >nul 2>&1

echo.
echo [+] HOAN TAT GO BO. Xac nhan:
echo     schtasks /query /tn "%TASK_NAME%"  -> phai bao "ERROR: The system cannot find the file specified."
pause
