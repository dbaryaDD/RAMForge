@echo off
setlocal enabledelayedexpansion
cd /d "%~dp0"
title RAMForge - Auto Upload to GitHub (by dbarya)
color 0B

echo.
echo ============================================================
echo   RAMForge - Auto GitHub Uploader (by dbarya)
echo   Folder: %CD%
echo ============================================================
echo.

echo [1/6] Mengecek instalasi Git...
where git >nul 2>nul
if errorlevel 1 goto :ERR_NO_GIT
for /f "delims=" %%v in ('git --version') do echo       OK - %%v

echo.
echo [2/6] Mengecek repository dan remote GitHub...
if not exist ".git" (
    echo       Inisialisasi Git repository baru [branch: main]...
    git init -b main
)

set "GIT_NAME="
for /f "delims=" %%i in ('git config user.name 2^>nul') do set "GIT_NAME=%%i"
if not defined GIT_NAME (
    set /p "GIT_NAME=      Masukkan Git Name [contoh: dbarya]: "
    git config user.name "!GIT_NAME!"
)

set "GIT_EMAIL="
for /f "delims=" %%i in ('git config user.email 2^>nul') do set "GIT_EMAIL=%%i"
if not defined GIT_EMAIL (
    set /p "GIT_EMAIL=      Masukkan Git Email GitHub: "
    git config user.email "!GIT_EMAIL!"
)

set "REMOTE_URL="
for /f "delims=" %%i in ('git remote get-url origin 2^>nul') do set "REMOTE_URL=%%i"
if not defined REMOTE_URL goto :ASK_REMOTE
echo       Remote origin: !REMOTE_URL!
goto :SHOW_STATUS

:ASK_REMOTE
echo.
echo       Remote GitHub belum diset.
echo       Contoh: https://github.com/dbaryaDD/RAMForge.git
set /p "REMOTE_URL=      Paste URL GitHub Repo: "
if not defined REMOTE_URL goto :ERR_NO_REMOTE
git remote add origin "!REMOTE_URL!"
echo       OK - Remote origin diset ke !REMOTE_URL!

:SHOW_STATUS
echo.
echo [3/6] Memindai perubahan file [git add -A]...
git add -A
set "HAS_CHANGES="
for /f "delims=" %%s in ('git status --porcelain') do set "HAS_CHANGES=1"

if defined HAS_CHANGES (
    echo       Daftar file yang akan di-upload:
    echo       ------------------------------------------------------
    git status -s
    echo       ------------------------------------------------------
) else (
    echo       Tidak ada file baru/berubah di working tree.
)

echo.
echo [4/6] Menyiapkan commit...
set "COMMIT_MSG=%~1"
if defined HAS_CHANGES (
    if not defined COMMIT_MSG (
        set /p "COMMIT_MSG=      Pesan commit [kosongkan = auto timestamp]: "
    )
    if not defined COMMIT_MSG (
        for /f "delims=" %%t in ('powershell -NoProfile -Command "Get-Date -Format 'yyyy-MM-dd HH:mm'"') do set "NOW_TS=%%t"
        set "COMMIT_MSG=Update RAMForge !NOW_TS!"
    )
    echo       Menjalankan commit: !COMMIT_MSG!
    git commit -m "!COMMIT_MSG!"
    if errorlevel 1 echo       [INFO] Tidak ada perubahan tersimpan untuk di-commit.
) else (
    echo       Skip commit [sudah bersih], lanjut sinkronisasi push...
)

echo.
echo [5/6] Uploading ke GitHub [origin main] dengan live progress...
echo       ------------------------------------------------------
git branch -M main
git push -u origin main --progress
if errorlevel 1 goto :ERR_PUSH
echo       ------------------------------------------------------

echo.
echo [6/6] Opsi GitHub Release Tag...
set "REL_TAG=%~2"
if not defined REL_TAG (
    set /p "REL_TAG=      Buat tag Release baru? [contoh: v1.0.1, atau Enter untuk skip]: "
)
if defined REL_TAG (
    echo       Membuat dan upload tag !REL_TAG! [memicu auto-build GitHub Actions]...
    git tag -f "!REL_TAG!"
    git push -f origin "!REL_TAG!" --progress
    if errorlevel 1 goto :ERR_PUSH
    echo       OK - Tag !REL_TAG! ter-upload!
)

echo.
echo ============================================================
echo   [SUKSES] RAMForge berhasil di-upload ke GitHub!
echo   Repo: !REMOTE_URL!
echo ============================================================
echo.
pause
exit /b 0

:ERR_NO_GIT
color 0C
echo.
echo [ERROR] Git tidak ditemukan di PATH. Install Git for Windows dulu.
echo.
pause
exit /b 1

:ERR_NO_REMOTE
color 0C
echo.
echo [BATAL] URL remote GitHub kosong.
echo.
pause
exit /b 1

:ERR_PUSH
color 0C
echo.
echo [GAGAL] Proses push ke GitHub gagal!
echo Kemungkinan penyebab:
echo   1. Belum login GitHub di Git Credential Manager.
echo   2. Koneksi internet putus atau repo remote berbeda.
echo   3. Jika remote punya commit baru, jalankan: git pull origin main --rebase
echo.
pause
exit /b 1
