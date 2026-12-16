@echo off
setlocal EnableDelayedExpansion
cd /d "%~dp0"

rem === tim mt.exe (Microsoft Manifest Tool, thuoc Windows SDK) ===
set "MT=%ProgramFiles(x86)%\Windows Kits\10\bin\10.0.26100.0\x64\mt.exe"
if not exist "!MT!" (
    for /f "delims=" %%i in ('dir /b /s "%ProgramFiles(x86)%\Windows Kits\10\bin\*\x64\mt.exe" 2^>nul') do set "MT=%%i"
)
if not exist "!MT!" (
    echo [!] Khong tim thay mt.exe - cai Windows 10/11 SDK de lay Manifest Tool.
    pause
    exit /b 1
)
echo [+] mt.exe: !MT!

if "%~1"=="" (
    echo Cach dung: embed_manifest.bat client.exe [client_lab.exe ...]
    echo   Nhap : app.manifest ^(requireAdministrator - hien UAC khi chay^)
    echo   Xem lai: mt.exe -inputresource:^<exe^>;#1 -out:^<file.xml^>
    pause
    exit /b 1
)

:loop
if "%~1"=="" goto done
echo [+] Embed manifest vao "%~1" ...
"!MT!" -nologo -manifest "%~dp0app.manifest" -outputresource:"%~1";#1
if errorlevel 1 (
    echo [!] THAT BAI: "%~1"
) else (
    echo [+] OK: "%~1" - chay se hien UAC xin quyen Administrator.
)
shift
goto loop
:done
pause
