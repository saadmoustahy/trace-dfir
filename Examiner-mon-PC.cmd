@echo off
cd /d "%~dp0"
python -B mon_pc.py
if errorlevel 1 pause
