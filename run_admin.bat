@echo off
setlocal
cd /d "%~dp0"
title RAMForge Admin Launcher - by dbarya

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [UAC] Meminta izin Administrator untuk akses penuh Kernel Memory Purge...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b 0
)

if not exist "RAMForge.exe" (
    echo [INFO] Building RAMForge.exe release binary...
    cargo build --release --offline
    if errorlevel 1 (
        cargo build --release
        if errorlevel 1 (
            echo [ERROR] Gagal build RAMForge.exe.
            pause
            exit /b 1
        )
    )
    copy /Y "target\release\ramforge.exe" "RAMForge.exe" >nul
)

start "" "RAMForge.exe"
endlocal
