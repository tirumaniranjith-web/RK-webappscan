@echo off
title Ranjith.rk AutoScan Web UI
cd /d "%~dp0"
echo Starting Ranjith.rk AutoScan Web UI on http://127.0.0.1:8787 ...
start "" http://127.0.0.1:8787
python ui\app.py
pause
