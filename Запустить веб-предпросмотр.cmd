@echo off
chcp 65001 >nul
setlocal
if not defined CEC_WEB_PORT set "CEC_WEB_PORT=4175"
where node.exe >nul 2>&1
if errorlevel 1 (
  echo ОШИБКА: Node.js не найден в PATH.
  echo Установите Node.js и повторите попытку.
  pause
  exit /b 1
)
if not exist "%~dp0web\node_modules\vite\bin\vite.js" (
  echo ОШИБКА: Зависимости Vite отсутствуют в папке web.
  echo Выполните npm ci в папке web и повторите попытку.
  pause
  exit /b 1
)
if not exist "%~dp0web\dist\index.html" (
  echo ОШИБКА: Собранная веб-страница не найдена.
  echo Выполните npm run build в папке web и повторите попытку.
  pause
  exit /b 1
)
pushd "%~dp0web"
if errorlevel 1 (
  echo ОШИБКА: Не удалось открыть папку web.
  pause
  exit /b 1
)
echo Локальный предпросмотр: http://127.0.0.1:%CEC_WEB_PORT%/
echo Закройте это окно, чтобы остановить предпросмотр.
node "node_modules\vite\bin\vite.js" preview --host 127.0.0.1 --port "%CEC_WEB_PORT%" --strictPort
if errorlevel 1 (
  echo ОШИБКА: Не удалось запустить предпросмотр. Проверьте Node.js, зависимости и доступность порта.
  pause
  popd
  exit /b 1
)
popd
