@echo off
rem Opens the local password page (this PC only).
python "%~dp0ce.py" web
if errorlevel 1 pause
