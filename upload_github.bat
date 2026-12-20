@echo off
setlocal enabledelayedexpansion
cd /d "%~dp0"
title RAMForge - Auto Upload to GitHub (by dbarya)

echo ========================================================
echo   RAMForge - Auto GitHub Uploader (by dbarya)
echo ========================================================
echo.

where git >nul 2>nul
if errorlevel 1 (
    echo [ERROR] Git tidak ditemukan di PATH. Install Git for Windows dulu.
    pause
    exit /b 1
)

:: 1. Init git repo if needed
if not exist ".git" (
    echo [1/5] Inisialisasi repository Git (branch: main)...
    git init -b main
)

:: 2. Ensure git user.name and user.email exist
for /f "delims=" %%i in ('git config user.name 2^>nul') do set "GIT_NAME=%%i"
if "%GIT_NAME%"=="" (
    set /p "GIT_NAME=Masukkan Git Name (contoh: dbarya): "
    git config user.name "!GIT_NAME!"
)
for /f "delims=" %%i in ('git config user.email 2^>nul') do set "GIT_EMAIL=%%i"
if "%GIT_EMAIL%"=="" (
    set /p "GIT_EMAIL=Masukkan Git Email GitHub lo: "
    git config user.email "!GIT_EMAIL!"
)

:: 3. Ensure remote origin is configured
for /f "delims=" %%i in ('git remote get-url origin 2^>nul') do set "REMOTE_URL=%%i"
if "%REMOTE_URL%"=="" (
    echo.
    echo Remote GitHub belum diset.
    echo Buat repo kosong dulu di https://github.com/new lalu paste URL-nya di bawah.
    echo Contoh: https://github.com/username/RAMForge.git
    echo.
    set /p "REMOTE_URL=URL GitHub Repo: "
    if "!REMOTE_URL!"=="" (
        echo [BATAL] URL kosong.
        pause
        exit /b 1
    )
    git remote add origin "!REMOTE_URL!"
    echo [OK] Remote origin diset ke: !REMOTE_URL!
) else (
    echo [OK] Remote origin: %REMOTE_URL%
)

:: 4. Stage all tracked/new files (respecting .gitignore)
echo.
echo [2/5] Staging perubahan...
git add -A
git status -s

:: 5. Commit with custom or auto timestamp message
echo.
set "COMMIT_MSG=%~1"
if "%COMMIT_MSG%"=="" (
    set /p "COMMIT_MSG=Pesan commit (kosongkan = auto timestamp): "
)
if "!COMMIT_MSG!"=="" (
    for /f "tokens=1-3 delims=/ " %%a in ('date /t') do set "CUR_DATE=%%c-%%a-%%b"
    set "COMMIT_MSG=Update RAMForge (!CUR_DATE!)"
)

echo [3/5] Commit: !COMMIT_MSG!
git commit -m "!COMMIT_MSG!"
if errorlevel 1 (
    echo [INFO] Tidak ada perubahan baru untuk di-commit, lanjut cek push...
)

:: 6. Push to GitHub main branch
echo.
echo [4/5] Pushing ke GitHub (origin main)...
git branch -M main
git push -u origin main
if errorlevel 1 (
    echo.
    echo [GAGAL] Push gagal. Pastikan:
    echo   1. Lo sudah login GitHub di Git Credential Manager (jendela browser).
    echo   2. URL remote benar: %REMOTE_URL%
    echo   3. Jika repo GitHub tidak kosong, jalankan: git pull origin main --rebase
    pause
    exit /b 1
)

:: 7. Optional Release Tag (e.g. upload_github.bat "Release v1.0" v1.0.0)
set "REL_TAG=%~2"
if not "%REL_TAG%"=="" (
    echo.
    echo [5/5] Membuat & push tag release %REL_TAG% (auto-build GitHub Actions)...
    git tag -f "%REL_TAG%"
    git push -f origin "%REL_TAG%"
)

echo.
echo ========================================================
echo   [SUKSES] RAMForge berhasil di-upload ke GitHub!
echo ========================================================
pause
