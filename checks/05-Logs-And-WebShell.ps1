<#
模組名稱：IIS / HTTPERR 日誌與疑似 Web Shell 檢查
功能說明：分析近期 IIS 存取紀錄（404 子狀態、HTTP 500、異常編碼請求）、HTTPERR 系統紀錄，以及站台目錄近期新增或修改的可執行網頁檔案。
#>
param(
    [Parameter(Mandatory = $true)]
    [hashtable]$Context
)

$AddR            = $Context.AddResult
$ReadSharedLines = $Context.ReadSharedLines
$Shared          = $Context.Shared
$LogDays         = $Context.LogDays
$Since           = $Context.Since

# 若本機未安裝 IIS 或無法取得管理介面，則略過 IIS 專屬日誌與站台掃描
if (-not $Shared.HasIIS -or -not $Shared.ServerManager) {
    return
}

$sm        = $Shared.ServerManager
$sitePaths = if ($Shared.SitePaths) { $Shared.SitePaths } else { @() }

# 1. IIS 存取紀錄與 HTTPERR 日誌分析
Write-Host "  [$env:COMPUTERNAME] 正在檢查 IIS 與 HTTPERR 日誌..." -ForegroundColor DarkCyan
$cut              = (Get-Date).AddDays(-$LogDays)
$logDirs          = New-Object System.Collections.Generic.List[string]
$logDisabledSites = New-Object System.Collections.Generic.List[string]
$latestLogTime    = $null

foreach ($s in $sm.Sites) {
    if ($s.State -eq 'Started' -and $s.LogFile.Enabled -eq $false) {
        $logDisabledSites.Add($s.Name)
    }
    $d = $s.LogFile.Directory
    if ([string]::IsNullOrEmpty($d)) { $d = $sm.SiteDefaults.LogFile.Directory }
    if ([string]::IsNullOrWhiteSpace($d)) { continue }
    # 使用 .NET 路徑合併避免遇到不存在的磁碟代號時拋出例外
    $expDir = [Environment]::ExpandEnvironmentVariables($d)
    $d = [System.IO.Path]::Combine($expDir, "W3SVC$($s.Id)")
    if (-not [string]::IsNullOrWhiteSpace($d) -and -not $logDirs.Contains($d)) { $logDirs.Add($d) }
}

if ($logDisabledSites.Count -gt 0) {
    & $AddR 'Log' 'IIS 日誌未啟用之啟動站台' ($logDisabledSites -join ', ') 'WARN' '未開啟 IIS 存取紀錄，無法回溯攻擊請求'
}

$sub = [ordered]@{ '404.5' = 0; '404.11' = 0; '404.12' = 0; '404.14' = 0; '404.15' = 0 }
$c500 = 0; $total = 0; $suspUriCount = 0
$suspUriSamples = New-Object System.Collections.Generic.List[string]
# 比對異常編碼字元（如換行、引號、雙重編碼）及通報指標關鍵字
$suspUriPattern = '(?i)(%0d|%0a|%22|%27|%5c|%25[0-9a-f]{2}|IISEND|kem_)'
$subDesc = @{
    '404.5'  = '不允許的 URL 序列'
    '404.11' = '雙重編碼'
    '404.12' = '高位元字元'
    '404.14' = 'URL 過長'
    '404.15' = '查詢字串過長'
}

foreach ($d in $logDirs) {
    if ([string]::IsNullOrWhiteSpace($d) -or -not (Test-Path -LiteralPath $d -ErrorAction SilentlyContinue)) { continue }
    $allDirLogs = @(Get-ChildItem $d -Filter *.log -File -ErrorAction SilentlyContinue)
    foreach ($lf in $allDirLogs) {
        if ($null -eq $latestLogTime -or $lf.LastWriteTime -gt $latestLogTime) { $latestLogTime = $lf.LastWriteTime }
    }
    foreach ($f in ($allDirLogs | Where-Object { $_.LastWriteTime -ge $cut })) {
        $iS = -1; $iSub = -1; $iUri = -1; $iQry = -1; $iIp = -1
        try {
            foreach ($line in (& $ReadSharedLines $f.FullName)) {
                if ($line.Length -eq 0) { continue }
                if ($line.StartsWith('#Fields:')) {
                    $fl   = $line.Substring(8).Trim() -split '\s+'
                    $iS   = [array]::IndexOf($fl, 'sc-status')
                    $iSub = [array]::IndexOf($fl, 'sc-substatus')
                    $iUri = [array]::IndexOf($fl, 'cs-uri-stem')
                    $iQry = [array]::IndexOf($fl, 'cs-uri-query')
                    $iIp  = [array]::IndexOf($fl, 'c-ip')
                    continue
                }
                if ($line[0] -eq '#' -or $iS -lt 0) { continue }
                $p = $line.Split(' ')
                if ($p.Count -le $iS) { continue }
                $total++
                $stCode = $p[$iS]
                if ($stCode -eq '500') { $c500++ }
                if ($iSub -ge 0 -and $p.Count -gt $iSub) {
                    $k = "$stCode.$($p[$iSub])"
                    if ($sub.Contains($k)) { $sub[$k]++ }
                }
                if ($iUri -ge 0 -and $p.Count -gt $iUri) {
                    $uri = $p[$iUri]
                    $qry = if ($iQry -ge 0 -and $p.Count -gt $iQry -and $p[$iQry] -ne '-') { "?$($p[$iQry])" } else { '' }
                    $fullUri = "$uri$qry"
                    if ($fullUri -match $suspUriPattern) {
                        $suspUriCount++
                        if ($suspUriSamples.Count -lt 10) {
                            $cip = if ($iIp -ge 0 -and $p.Count -gt $iIp) { $p[$iIp] } else { '-' }
                            $suspUriSamples.Add("[$cip][$stCode] $fullUri")
                        }
                    }
                }
            }
        } catch {
            & $AddR 'Log' $f.FullName '讀取失敗' 'WARN' $_.Exception.Message
        }
    }
}

$hasStartedSite = (@($sm.Sites | Where-Object { $_.State -eq 'Started' }).Count -gt 0)
$logTotalNote = if ($total -eq 0) {
    if (-not $hasStartedSite) { '本機所有 IIS 站台目前皆為停止狀態，無日誌屬正常' }
    elseif ($latestLogTime) { "近 $LogDays 天無日誌，目錄內最新檔案時間為 $($latestLogTime.ToString('yyyy-MM-dd HH:mm'))，請確認日誌是否被搬移或停用" }
    else { '預設 IIS 日誌目錄中找不到任何 .log 檔，請確認是否已啟用日誌或改存其他路徑' }
} else { '' }

$logTotalSt = if ($total -eq 0 -and $hasStartedSite) { 'WARN' } else { 'INFO' }
& $AddR 'Log' "IIS 請求總數 (近 $LogDays 天)" $total $logTotalSt $logTotalNote
& $AddR 'Log' "HTTP 500 數量 (近 $LogDays 天)" $c500 ($(if ($c500 -gt 0) { 'INFO' } else { 'OK' })) '大量 500 可能為攻擊嘗試，請人工檢視'
foreach ($k in $sub.Keys) {
    & $AddR 'Log' "$k $($subDesc[$k])" $sub[$k] ($(if ($sub[$k] -gt 0) { 'INFO' } else { 'OK' })) 'Request Filtering 已攔截之紀錄（代表防禦規則正常生效，若數量突增請檢視來源 IP）'
}
if ($suspUriCount -gt 0) {
    & $AddR 'Log' "異常編碼 URI 筆數 (近 $LogDays 天)" "$suspUriCount 筆（範例：$($suspUriSamples -join ' ; ')）" 'WARN' '偵測到疑似編碼逃逸或通報關鍵字，請人工檢視原始紀錄檔'
} else {
    & $AddR 'Log' "異常編碼 URI 筆數 (近 $LogDays 天)" '0' 'OK' ''
}

$herr = "$env:windir\System32\LogFiles\HTTPERR"
if (Test-Path $herr) {
    $reasons = @{}; $hcount = 0
    foreach ($f in (Get-ChildItem $herr -Filter *.log -File -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $cut })) {
        $iR = -1
        try {
            foreach ($line in (& $ReadSharedLines $f.FullName)) {
                if ($line.Length -eq 0) { continue }
                if ($line.StartsWith('#Fields:')) { $iR = [array]::IndexOf(($line.Substring(8).Trim() -split '\s+'), 's-reason'); continue }
                if ($line[0] -eq '#' -or $iR -lt 0) { continue }
                $hcount++
                $p = $line.Split(' ')
                if ($p.Count -gt $iR) { $reasons[$p[$iR]] = 1 + [int]$reasons[$p[$iR]] }
            }
        } catch {}
    }
    $top = ($reasons.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 5 | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join ', '
    & $AddR 'Log' "HTTPERR 筆數 (近 $LogDays 天)" "$hcount  [Top: $top]" 'INFO' 'HTTP.sys 層錯誤，iis2bleed 嘗試可能出現在此'
}

# 2. 站台近期異動檔案（疑似 Web Shell）掃描
Write-Host "  [$env:COMPUTERNAME] 正在掃描站台近期異動檔案（檔案較多時可能需要數十秒）..." -ForegroundColor DarkCyan
$exts = '.aspx', '.ashx', '.asmx', '.asp', '.asa', '.cer', '.cdx', '.cshtml', '.vbhtml', '.svc', '.soap', '.rem', '.config', '.dll'
$scan = @($sitePaths) + @("$env:SystemDrive\inetpub\wwwroot")
$hit  = 0

foreach ($p in ($scan | Select-Object -Unique)) {
    if ([string]::IsNullOrWhiteSpace($p) -or -not (Test-Path -LiteralPath $p -ErrorAction SilentlyContinue)) { continue }
    $files = Get-ChildItem -LiteralPath $p -Recurse -File -ErrorAction SilentlyContinue |
        Where-Object { $exts -contains $_.Extension.ToLower() -and ($_.LastWriteTime -ge $Since -or $_.CreationTime -ge $Since) } |
        Sort-Object LastWriteTime -Descending | Select-Object -First 50
    foreach ($f in $files) {
        $hit++
        & $AddR 'WebShell' '近期新增/修改檔案' "$($f.FullName)  (建立 $($f.CreationTime.ToString('yyyy-MM-dd HH:mm')) / 修改 $($f.LastWriteTime.ToString('yyyy-MM-dd HH:mm')))" 'WARN' "自 $($Since.ToString('yyyy-MM-dd')) 起變動，請比對是否為正常部署"
    }
}
if ($hit -eq 0) {
    & $AddR 'WebShell' '近期新增/修改檔案' "自 $($Since.ToString('yyyy-MM-dd')) 起無" 'OK' ''
}
