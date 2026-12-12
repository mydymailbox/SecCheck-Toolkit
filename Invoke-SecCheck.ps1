<#
腳本名稱：SecCheck-Toolkit 資安漏洞唯讀檢查主入口腳本
功能說明：
  支援「線上 GitHub 一鍵執行」與「離線本機資料夾執行」雙模式，
  自動載入 rules/manifest.json 定義的所有漏洞檢查模組，
  支援本機與 WinRM 遠端多機掃描，並產出 CSV 與互動式 HTML 報告。

使用範例：
  1. 線上最簡執行（於管理員 PowerShell 執行）：
     [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; (irm https://raw.githubusercontent.com/mydymailbox/SecCheck-Toolkit/main/Invoke-SecCheck.ps1).TrimStart([char]0xFEFF) | iex

  2. 線上帶參數執行：
     [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; & ([scriptblock]::Create((irm https://raw.githubusercontent.com/mydymailbox/SecCheck-Toolkit/main/Invoke-SecCheck.ps1).TrimStart([char]0xFEFF))) -OutputDir C:\Reports

  3. 離線本機執行：
     .\Invoke-SecCheck.ps1
     .\Invoke-SecCheck.ps1 -ComputerName WEB01,WEB02 -RequiredKB KB5099999
#>
[CmdletBinding()]
param(
    [string[]]$ComputerName,
    [string]$ComputerListFile,
    [string]$OutputDir = '',
    [Nullable[datetime]]$PatchDate = $null,
    [Nullable[datetime]]$Since = $null,
    [Nullable[int]]$LogDays = $null,
    [string[]]$RequiredKB = @(),
    [string]$RepoBaseUrl = 'https://raw.githubusercontent.com/mydymailbox/SecCheck-Toolkit/main',
    [ValidateSet('zh', 'en')]
    [string]$Lang = 'zh',
    [switch]$ForceOnline,
    [switch]$NoOpenReport
)

$ErrorActionPreference = 'Stop'

# 強制啟用 TLS 1.2，確保舊版 Windows Server 2012 R2 / 2016 可正常連線至 GitHub
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
} catch {}

# 判斷目前腳本是否具有實體本機路徑（以 irm | iex 記憶體執行時兩者皆為空）
$localRoot = if ($PSScriptRoot) {
    $PSScriptRoot
} elseif ($MyInvocation.MyCommand.Path) {
    Split-Path -Parent $MyInvocation.MyCommand.Path
} else {
    ''
}

$useLocal = (-not $ForceOnline) -and (-not [string]::IsNullOrWhiteSpace($localRoot)) -and (Test-Path (Join-Path $localRoot 'rules\manifest.json'))
$runMode  = if ($useLocal) { '離線本機模式' } else { '線上 GitHub 模式' }

Write-Host "=== SecCheck-Toolkit 資安漏洞檢查工具 ($runMode) ===" -ForegroundColor Cyan

# 統一內容讀取函式：依據執行模式決定從本機檔案或 GitHub Raw 網址載入 UTF-8 文字
function Get-AssetText {
    param([string]$RelativePath)
    if ($useLocal) {
        $fullPath = Join-Path $localRoot ($RelativePath -replace '/', '\')
        if (-not (Test-Path -LiteralPath $fullPath)) {
            throw "找不到本機檔案：$fullPath"
        }
        return [System.IO.File]::ReadAllText($fullPath, [System.Text.Encoding]::UTF8)
    } else {
        $base = $RepoBaseUrl.TrimEnd('/')
        $rel  = $RelativePath.TrimStart('/')
        $url  = "$base/$rel"
        # 使用 WebClient 並明確指定 UTF-8 編碼，避免 PowerShell 5.1 下載中文時發生亂碼
        $wc = New-Object System.Net.WebClient
        $wc.Encoding = [System.Text.Encoding]::UTF8
        $wc.Headers.Add('User-Agent', 'SecCheck-Toolkit/2.4.0')
        try {
            return $wc.DownloadString($url)
        } finally {
            $wc.Dispose()
        }
    }
}

# 1. 載入專案清單 (manifest.json)
try {
    $manifestRaw = Get-AssetText 'rules/manifest.json'
    $manifest    = $manifestRaw | ConvertFrom-Json
} catch {
    Write-Error "無法載入模組清單 (rules/manifest.json)：$($_.Exception.Message)"
    return
}

$toolVersion = if ($manifest.version) { $manifest.version } else { '2.4.0' }

# 套用預設基準日期與紀錄天數（使用者若未手動指定參數則採用清單預設值）
$effPatchDate = if ($null -ne $PatchDate) { [datetime]$PatchDate } else { [datetime]$manifest.defaults.patchDate }
$effSince     = if ($null -ne $Since)     { [datetime]$Since }     else { [datetime]$manifest.defaults.since }
$effLogDays   = if ($null -ne $LogDays)   { [int]$LogDays }         else { [int]$manifest.defaults.logDays }

# 2. 載入共用函式庫（例如報告產生器）
foreach ($libPath in $manifest.libraries) {
    $libCode = Get-AssetText $libPath
    Invoke-Expression $libCode
}

# 3. 載入所有已啟用的漏洞檢查模組程式碼（打包後可同時支援本機與遠端 WinRM 執行）
$modulePayloads = @()
$loadedModuleMeta = @()
foreach ($m in $manifest.modules) {
    if ($m.enabled -eq $false) { continue }
    Write-Host "  載入模組：$($m.name) ($($m.file))" -ForegroundColor DarkGray
    $code = Get-AssetText $m.file
    $modulePayloads += [pscustomobject]@{
        Id   = $m.id
        Name = $m.name
        File = $m.file
        Code = $code
    }
    $loadedModuleMeta += $m
}

if ($modulePayloads.Count -eq 0) {
    Write-Warning '清單中沒有任何已啟用的檢查模組，作業結束。'
    return
}

# 4. 定義在目標主機執行的核心檢查區塊（遠端主機不需連外網即可執行所有模組）
$RunnerBlock = {
    param(
        [object[]]$Modules,
        [datetime]$PatchDate,
        [datetime]$Since,
        [int]$LogDays,
        [string[]]$RequiredKB
    )

    $ErrorActionPreference = 'Continue'
    $results = New-Object System.Collections.Generic.List[object]

    $addResult = {
        param($Cat, $Item, $Value, $Status, $Note = '')
        $results.Add([pscustomobject]@{
            Computer = $env:COMPUTERNAME
            Category = $Cat
            Item     = $Item
            Value    = [string]$Value
            Status   = $Status
            Note     = $Note
        })
    }

    $readSharedLines = {
        param([string]$Path)
        # IIS 正在寫入的紀錄檔需以 ReadWrite 共用模式開啟，避免檔案鎖定錯誤
        $fs = New-Object System.IO.FileStream($Path, 'Open', 'Read', 'ReadWrite')
        $sr = New-Object System.IO.StreamReader($fs)
        try {
            while ($null -ne ($line = $sr.ReadLine())) { $line }
        } finally {
            $sr.Close()
            $fs.Close()
        }
    }

    $context = @{
        PatchDate       = $PatchDate
        Since           = $Since
        LogDays         = $LogDays
        RequiredKB      = $RequiredKB
        AddResult       = $addResult
        ReadSharedLines = $readSharedLines
        Shared          = @{}
    }

    foreach ($mod in $Modules) {
        try {
            $sb = [scriptblock]::Create($mod.Code)
            & $sb -Context $context
        } catch {
            & $addResult 'ModuleError' $mod.Name '模組執行發生例外' 'WARN' $_.Exception.Message
        }
    }

    return $results
}

# 5. 解析掃描目標清單與指定 KB（相容批次檔 -File 模式傳入逗號或分號分隔字串）
$RequiredKB = @($RequiredKB | ForEach-Object { $_ -split '[,;]' } | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -Unique)
$targets = @()
if ($ComputerListFile) {
    $targets += Get-Content $ComputerListFile | Where-Object { $_.Trim() -and -not $_.StartsWith('#') } | ForEach-Object { $_.Trim() }
}
if ($ComputerName) {
    $targets += ($ComputerName | ForEach-Object { $_ -split '[,;]' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
}
$targets = @($targets | Select-Object -Unique)

$all = @()
if ($targets.Count -eq 0) {
    $id = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $id.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Write-Warning '請以「系統管理員」身分執行，否則部分項目（Security 事件、IIS 設定）會讀取失敗。'
    }
    Write-Host "開始檢查本機 $env:COMPUTERNAME（共 $($modulePayloads.Count) 個模組）..." -ForegroundColor Cyan
    $all = @(& $RunnerBlock $modulePayloads $effPatchDate $effSince $effLogDays $RequiredKB)
} else {
    Write-Host "透過 WinRM 檢查 $($targets.Count) 台主機：$($targets -join ', ')" -ForegroundColor Cyan
    $all = @(Invoke-Command -ComputerName $targets -ScriptBlock $RunnerBlock -ArgumentList (,$modulePayloads), $effPatchDate, $effSince, $effLogDays, $RequiredKB -ErrorAction Continue -ErrorVariable remErr)
    foreach ($e in $remErr) {
        $all += [pscustomobject]@{
            Computer = $e.TargetObject
            Category = 'Remote'
            Item     = 'WinRM 連線'
            Value    = '失敗'
            Status   = 'FAIL'
            Note     = $e.Exception.Message
        }
    }
}

$all = @($all | Select-Object Computer, Category, Item, Value, Status, Note)

# 6. 計算每台主機綜合判定並輸出至主控台
$summaries = @()
foreach ($grp in ($all | Group-Object Computer)) {
    $summaries += Get-HostSummary -HostName $grp.Name -Rows $grp.Group
}
Write-ConsoleReport -Results $all -Summaries $summaries

# 7. 決定報告輸出目錄（避免線上模式誤將報告寫入 C:\Windows\System32）
if ([string]::IsNullOrWhiteSpace($OutputDir)) {
    if ($useLocal) {
        $OutputDir = Join-Path $localRoot 'SecCheck_Report'
    } else {
        $cwd = (Get-Location).Path
        $winDir = $env:windir
        if ($cwd -and $winDir -and $cwd.StartsWith($winDir, [System.StringComparison]::OrdinalIgnoreCase)) {
            $desktop = [Environment]::GetFolderPath('Desktop')
            if ($desktop -and (Test-Path $desktop)) {
                $OutputDir = Join-Path $desktop 'SecCheck_Report'
            } else {
                $OutputDir = 'C:\SecCheck_Report'
            }
        } else {
            $OutputDir = Join-Path $cwd 'SecCheck_Report'
        }
    }
}

# 8. 匯出 CSV 與 HTML 互動式報告（帶入完整模組與 CVE 情報供分頁 2 展示）
$reportInfo = Export-SecurityReport -Results $all -Summaries $summaries -OutputDir $OutputDir -PatchDate $effPatchDate -Since $effSince -LogDays $effLogDays -ToolVersion $toolVersion -RunMode $runMode -LoadedModules $loadedModuleMeta -DefaultLang $Lang

# 9. 檢查完成後自動以預設瀏覽器開啟 HTML 報告（排程或非互動環境自動略過）
if (-not $NoOpenReport -and $reportInfo -and $reportInfo.HtmlPath -and (Test-Path -LiteralPath $reportInfo.HtmlPath)) {
    if ([Environment]::UserInteractive) {
        try {
            Write-Host '正在自動開啟 HTML 檢查報告...' -ForegroundColor Green
            Start-Process -FilePath $reportInfo.HtmlPath
        } catch {
            Write-Warning "無法自動開啟瀏覽器，請手動開啟：$($reportInfo.HtmlPath)"
        }
    }
}
