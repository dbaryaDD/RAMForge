@echo off
setlocal
cd /d "%~dp0"
title RAMForge Launcher - by dbarya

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
