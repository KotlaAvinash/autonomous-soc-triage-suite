@echo off
setlocal
set "SOC_DIR=%~dp0"
if "%SOC_DIR:~-1%"=="\" set "SOC_DIR=%SOC_DIR:~0,-1%"
echo ============================================================================
echo  Autonomous Agentic SOC Platform (CrowdStrike Multi-Agent Engine)
echo  Path : %SOC_DIR%
echo ============================================================================
set "PY_EXE=python"
if exist "%LOCALAPPDATA%\Programs\Python\Python312\python.exe" set "PY_EXE=%LOCALAPPDATA%\Programs\Python\Python312\python.exe"
if not exist "%SOC_DIR%\.venv\Scripts\python.exe" (
  echo [1/3] Creating virtual environment...
  "%PY_EXE%" -m venv "%SOC_DIR%\.venv"
)
if not exist "%SOC_DIR%\.venv\.soc_ready" (
  echo [2/3] Installing dependencies...
  "%SOC_DIR%\.venv\Scripts\pip.exe" install -e "%SOC_DIR%" -q
  echo ok > "%SOC_DIR%\.venv\.soc_ready"
)
echo [3/3] Starting Agentic SOC API & Dashboard on http://127.0.0.1:8800/ ...
"%SOC_DIR%\.venv\Scripts\soc-agent.exe" serve --port 8800 --data-dir "%SOC_DIR%\data"
