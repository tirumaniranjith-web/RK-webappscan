@echo off
title RK-webscans Security Dashboard
cd /d "%~dp0"
echo Starting RK-webscans Web UI on http://127.0.0.1:8787 ...
start "" http://127.0.0.1:8787
python ui\app.py
pause
