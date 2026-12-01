@echo off
chcp 65001 >nul
setlocal
set "SCAN_EXE=%~dp0build\bin\claude-env-check.exe"
if not exist "%SCAN_EXE%" set "SCAN_EXE=%~dp0claude-env-check.exe"
if not exist "%SCAN_EXE%" (
  echo Не найден claude-env-check.exe. Сначала полностью распакуйте архив.
  pause
  exit /b 1
)
if /i "%~1"=="--no-open" (
  "%SCAN_EXE%" serve-ui --no-open
) else (
  "%SCAN_EXE%" serve-ui
)
if errorlevel 1 (
  echo Не удалось запустить локальную веб-страницу. См. сообщение об ошибке выше.
  pause
)
