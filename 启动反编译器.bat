@echo off
cd /d "%~dp0"
set "APP=%~dp0plugins\decompile_gui.py"
if not exist "%APP%" (
  echo Missing: %APP%
  pause
  exit /b 1
)

set "PYW="
for /f "delims=" %%P in ('where pythonw.exe 2^>nul') do if not defined PYW set "PYW=%%P"
if not defined PYW set "PYW=C:\Users\37900\AppData\Local\Programs\Python\Python312\pythonw.exe"

if not exist "%PYW%" (
  echo Python not found.
  echo Run: python "%~dp0plugins\decompile_gui.py"
  pause
  exit /b 1
)

start "" "%PYW%" "%APP%"
