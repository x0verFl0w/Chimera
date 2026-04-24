@echo off
REM Chimera build script for Windows
REM Requires: Visual Studio 2022 (MSVC v143+) and CMake 3.20+

setlocal enabledelayedexpansion

set BUILD_DIR=build
set CONFIG=Release

if "%1"=="debug" (
    set CONFIG=Debug
    set BUILD_DIR=build-debug
)
if "%1"=="clean" (
    echo Cleaning build directories...
    rmdir /s /q build 2>nul
    rmdir /s /q build-debug 2>nul
    echo Done.
    exit /b 0
)

echo.
echo ============================================
echo   Chimera Build  ^|  Configuration: %CONFIG%
echo ============================================
echo.

if not exist %BUILD_DIR% (
    echo [*] Configuring CMake...
    cmake -B %BUILD_DIR% -A x64 -DCMAKE_BUILD_TYPE=%CONFIG%
    if !ERRORLEVEL! neq 0 exit /b 1
)

echo.
echo [*] Building...
cmake --build %BUILD_DIR% --config %CONFIG% --parallel
if %ERRORLEVEL% neq 0 exit /b 1

echo.
echo [+] Build succeeded.
echo [+] Output: %BUILD_DIR%\bin\%CONFIG%\chimera.exe
echo.
echo    Run with:  %BUILD_DIR%\bin\%CONFIG%\chimera.exe --help
echo.
