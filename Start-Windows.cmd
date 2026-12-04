@echo off
setlocal
cd /d "%~dp0"
where py >nul 2>nul
if not errorlevel 1 (
    py -3 cis_audit.py windows
) else (
    python --version >nul 2>nul
    if errorlevel 1 (
        echo Install Python 3.9 or newer from https://www.python.org/downloads/windows/
        echo Then reopen this launcher.
    ) else (
        python cis_audit.py windows
    )
)
pause
