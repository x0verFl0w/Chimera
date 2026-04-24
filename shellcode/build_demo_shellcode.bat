@echo off
REM build_demo_shellcode.bat
REM
REM Assembles the .asm demo files into raw .bin shellcode using MASM.
REM Run from an "x64 Native Tools Command Prompt for VS 2022".
REM
REM Output files (usable directly with Chimera commands):
REM   calc_x64.bin    — spawns calc.exe
REM   msgbox_x64.bin  — pops a MessageBox

setlocal

where ml64.exe >nul 2>&1
if errorlevel 1 (
    echo [!] ml64.exe not found.
    echo     Open "x64 Native Tools Command Prompt for VS 2022" and re-run.
    exit /b 1
)

set HERE=%~dp0
set TMPDIR=%HERE%..\build\shellcode_demo
if not exist "%TMPDIR%" mkdir "%TMPDIR%"

echo [*] Assembling demo_calc_x64.asm ...
ml64 /c "%HERE%demo_calc_x64.asm" /Fo "%TMPDIR%\demo_calc_x64.obj"
if errorlevel 1 goto fail

link /nodefaultlib /subsystem:console /entry:main ^
     /out:"%TMPDIR%\calc_demo.exe" ^
     "%TMPDIR%\demo_calc_x64.obj"
if errorlevel 1 goto fail

REM Extract .text section as raw shellcode using objcopy (if available)
where objcopy >nul 2>&1
if not errorlevel 1 (
    objcopy --only-section=.text --output-target binary ^
            "%TMPDIR%\calc_demo.exe" "%HERE%calc_x64.bin"
    echo [+] calc_x64.bin written (%HERE%calc_x64.bin)
) else (
    echo [~] objcopy not found -- copy .text manually or use msfvenom/donut.
    echo     msfvenom -p windows/x64/exec CMD=calc.exe -f raw -o shellcode\calc_x64.bin
)

echo.
echo [*] Assembling demo_msgbox_x64.asm ...
ml64 /c "%HERE%demo_msgbox_x64.asm" /Fo "%TMPDIR%\demo_msgbox_x64.obj"
if errorlevel 1 goto fail

link /nodefaultlib /subsystem:console /entry:shellcode_entry ^
     /out:"%TMPDIR%\msgbox_demo.exe" ^
     "%TMPDIR%\demo_msgbox_x64.obj"
if errorlevel 1 goto fail

where objcopy >nul 2>&1
if not errorlevel 1 (
    objcopy --only-section=.text --output-target binary ^
            "%TMPDIR%\msgbox_demo.exe" "%HERE%msgbox_x64.bin"
    echo [+] msgbox_x64.bin written (%HERE%msgbox_x64.bin)
)

echo.
echo [*] Done. Use payloads with:
echo     chimera stomp  --module amsi.dll    --payload shellcode\calc_x64.bin
echo     chimera stomp  --module amsi.dll    --payload shellcode\msgbox_x64.bin
echo     chimera hollow --target notepad.exe --payload shellcode\calc_x64.bin
goto end

:fail
echo [!] Build failed. Check error output above.
exit /b 1

:end
endlocal
