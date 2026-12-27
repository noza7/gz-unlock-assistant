@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"

set "PY="
for %%P in (
  "%LOCALAPPDATA%\Programs\Python\Python314\python.exe"
  "C:\Python312\python.exe"
  "C:\Python311\python.exe"
  "C:\Python\python.exe"
) do (
  if not defined PY if exist %%P (
    %%P -c "import tkinter" >nul 2>nul && set "PY=%%~P"
  )
)
if not defined PY (
  for /f "delims=" %%P in ('py -3 -c "import sys;print(sys.executable)" 2^>nul') do (
    if not defined PY (
      "%%P" -c "import tkinter" >nul 2>nul && set "PY=%%P"
    )
  )
)
if not defined PY (
  echo [ERROR] Python with tkinter not found. Please install Python 3.12+.
  pause
  exit /b 1
)

echo Using: %PY%
"%PY%" -c "import py7zr" >nul 2>nul || "%PY%" -m pip install py7zr -q
"%PY%" "%~dp0desktop_ui.py"
if errorlevel 1 pause
