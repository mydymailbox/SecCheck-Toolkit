@echo off
chcp 65001 >nul
setlocal
REM SecCheck-Toolkit 資安漏洞唯讀檢查離線啟動批次檔
REM 使用方式：以系統管理員身分執行檢查本機，或帶入遠端主機參數執行

REM 優先使用系統完整路徑檢查系統管理員權限
set "NET_EXE=%SystemRoot%\System32\net.exe"
if not exist "%NET_EXE%" set "NET_EXE=net"

"%NET_EXE%" session >nul 2>&1
if %errorlevel% neq 0 (
  echo [錯誤] 請按右鍵選擇「以系統管理員身分執行」。
  pause
  exit /b 1
)

REM 依序尋找系統內建 64 位元 PowerShell 引擎，避免目標主機環境變數遺漏或被 WOW64 重導向
set "PS_EXE="
set "PS_IS_32BIT=0"
if exist "%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe" (
  set "PS_EXE=%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
) else if exist "%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" (
  set "PS_EXE=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
) else if exist "%ProgramFiles%\PowerShell\7\pwsh.exe" (
  set "PS_EXE=%ProgramFiles%\PowerShell\7\pwsh.exe"
) else if exist "%SystemRoot%\SysWOW64\WindowsPowerShell\v1.0\powershell.exe" (
  set "PS_EXE=%SystemRoot%\SysWOW64\WindowsPowerShell\v1.0\powershell.exe"
  set "PS_IS_32BIT=1"
)

REM 若皆找不到預設完整路徑，最後退回由系統環境變數搜尋
if not defined PS_EXE (
  for %%I in (powershell.exe pwsh.exe) do (
    if not defined PS_EXE (
      if not "%%~$PATH:I"=="" set "PS_EXE=%%~$PATH:I"
    )
  )
)

if not defined PS_EXE (
  echo [錯誤] 本機找不到 powershell.exe 或 pwsh.exe。
  echo 已檢查：%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe
  echo 已檢查：%SystemRoot%\SysWOW64\WindowsPowerShell\v1.0\powershell.exe
  pause
  exit /b 1
)

if "%PS_IS_32BIT%"=="1" (
  echo [警告] 找不到 System32 下的 64 位元 PowerShell，已退回 32 位元版本。
  echo [警告] 部分 64 位元系統路徑可能會受到 WOW64 重導向影響。
  echo.
)

"%PS_EXE%" -NoProfile -ExecutionPolicy Bypass -File "%~dp0Invoke-SecCheck.ps1" %*
echo.
pause
endlocal
