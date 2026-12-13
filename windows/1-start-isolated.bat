@echo off
setlocal DisableDelayedExpansion
chcp 65001 >nul
pushd "%~dp0.." || exit /b 1
py -3 -I -c "import sys; sys.exit(sys.version_info < (3,9))" >nul 2>&1
if not errorlevel 1 (
  set "pycmd=py -3"
  goto ready
)
python -I -c "import sys; sys.exit(sys.version_info < (3,9))" >nul 2>&1
if not errorlevel 1 (
  set "pycmd=python"
  goto ready
)
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -Command "Add-Type -AssemblyName System.Windows.Forms; [void][System.Windows.Forms.MessageBox]::Show('Python 3.9 or newer is required. Install it from python.org and reopen the dashboard.', '万象格 Claude Care OSS')"
exit /b 1
:ready
if "%~1"=="" goto dashboard
if /i "%~1"=="--dry-run" goto preview
exit /b 2
:dashboard
%pycmd% -I -B -X utf8 core\runtime.py --dashboard-launch protection
exit /b %errorlevel%
:preview
%pycmd% -I -B -X utf8 core\runner.py prepare --dry-run
exit /b %errorlevel%
