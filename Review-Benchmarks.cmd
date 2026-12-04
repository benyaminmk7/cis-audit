@echo off
setlocal
cd /d "%~dp0"
where py >nul 2>nul
if errorlevel 1 (
    python benchmark_review.py
) else (
    py -3 benchmark_review.py
)
pause
