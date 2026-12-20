@echo off
if /i not "%~1"=="mon" exit /b 2
if /i not "%~2"=="pc" exit /b 2
if not "%~3"=="" exit /b 2
call "%~dp0Examiner-mon-PC.cmd"
