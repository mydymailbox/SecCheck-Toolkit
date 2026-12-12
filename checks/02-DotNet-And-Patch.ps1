<#
模組名稱：.NET Framework 與 Windows 安全更新檢查
功能說明：檢查 Windows Update 歷史紀錄、HotFix、指定 KB、待重新開機狀態，
         並聯動修補結果判定 .NET Framework 3.5 / 4.x 與 System.Web.dll 之安全狀態，
         同時將修補狀態寫入共用上下文供後續模組聯動以避免誤報。
#>
param(
    [Parameter(Mandatory = $true)]
    [hashtable]$Context
)

$AddR       = $Context.AddResult
$Shared     = $Context.Shared
$PatchDate  = $Context.PatchDate
$RequiredKB = $Context.RequiredKB

# 輔助函式：從更新標題擷取年月數值 (Year * 12 + Month)，支援 2026-12 與 2026 年 12 月格式
function Get-TitleYearMonth {
    param([string]$Title)
    if ($Title -match '(20\d{2})-(\d{2})') {
        return ([int]$Matches[1] * 12 + [int]$Matches[2])
    }
    if ($Title -match '(20\d{2})\s*年\s*(\d{1,2})\s*月') {
        return ([int]$Matches[1] * 12 + [int]$Matches[2])
    }
    return 0
}

$targetYmVal = $PatchDate.Year * 12 + $PatchDate.Month
$patchYm     = $PatchDate.ToString('yyyy-MM')

# 1. 先收集系統更新紀錄（WUA 與 HotFix），供 .NET 版本與後續模組聯動使用
$hist  = @()
$wuaOk = $false
try {
    $sess = New-Object -ComObject Microsoft.Update.Session
    $srch = $sess.CreateUpdateSearcher()
    $cnt  = $srch.GetTotalHistoryCount()
    if ($cnt -gt 0) { $hist = @($srch.QueryHistory(0, [math]::Min($cnt, 400))) }
    $wuaOk = $true
} catch {
    & $AddR 'Patch' 'Windows Update 歷史 (WUA)' '無法讀取，改以 HotFix 備援' 'WARN' $_.Exception.Message
}

$hfAll    = @(Get-HotFix -ErrorAction SilentlyContinue)
$hfRecent = @($hfAll | Where-Object { $_.InstalledOn -and $_.InstalledOn -ge $PatchDate })

$netUpd     = @()
$cuUpd      = @()
$netPatched = $false
$cuPatched  = $false
$latestCuYm = 0

if ($wuaOk) {
    # 轉換為本機時間後再與基準日比對，並排除防毒定義檔與驅動程式避免雜訊
    $recentOk = @($hist | Where-Object { $_.Title -and $_.ResultCode -eq 2 -and $_.Date.ToLocalTime() -ge $PatchDate })
    $netUpd   = @($recentOk | Where-Object { $_.Title -match '\.NET Framework' })
    $cuUpd    = @($recentOk | Where-Object {
        $_.Title -notmatch '\.NET' -and
        $_.Title -notmatch 'Defender|Intelligence|Malicious Software|惡意軟體|Driver|驅動' -and
        $_.Title -match 'Cumulative|累積|累积|Monthly Rollup|每月彙總|Security Only|僅安全性|Security Update|安全性更新|安全更新'
    })
    foreach ($u in $netUpd) {
        if ((Get-TitleYearMonth $u.Title) -ge $targetYmVal) { $netPatched = $true }
    }
    foreach ($u in $cuUpd) {
        $ym = Get-TitleYearMonth $u.Title
        if ($ym -ge $targetYmVal) {
            $cuPatched = $true
            if ($ym -gt $latestCuYm) { $latestCuYm = $ym }
        }
    }
}

# 檢查核心組件 System.Web.dll（同時涵蓋 64/32 位元）修改時間，作為離線修補之佐證
$swPaths = @(
    @{ Path = "$env:windir\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll"; Tag = 'System.Web.dll (4.x x64)'; Ver = '4' },
    @{ Path = "$env:windir\Microsoft.NET\Framework\v4.0.30319\System.Web.dll";   Tag = 'System.Web.dll (4.x x86)'; Ver = '4' },
    @{ Path = "$env:windir\Microsoft.NET\Framework64\v2.0.50727\System.Web.dll"; Tag = 'System.Web.dll (2.0/3.5 x64)'; Ver = '2' },
    @{ Path = "$env:windir\Microsoft.NET\Framework\v2.0.50727\System.Web.dll";   Tag = 'System.Web.dll (2.0/3.5 x86)'; Ver = '2' }
)
$swResults = @()
foreach ($sw in $swPaths) {
    if (Test-Path $sw.Path) {
        $fi = Get-Item $sw.Path -ErrorAction SilentlyContinue
        if ($fi) {
            $updated = ($fi.LastWriteTime -ge $PatchDate)
            if ($updated) { $netPatched = $true }
            $swResults += [pscustomobject]@{
                Tag     = $sw.Tag
                Val     = "版本=$($fi.VersionInfo.FileVersion) / 修改時間=$($fi.LastWriteTime.ToString('yyyy-MM-dd HH:mm'))"
                Status  = if ($updated) { 'OK' } else { 'INFO' }
            }
        }
    }
}

# 寫入共用上下文供後續模組（IIS / CVE-2026-105519 等）聯動判斷，避免已修補主機重複誤報
$Shared.NetPatched = $netPatched
$Shared.CuPatched  = $cuPatched
$Shared.LatestCuYm = $latestCuYm

# 2. .NET Framework 版本檢查（聯動 $netPatched，已修補即顯示 OK）
$ndp = 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP'
$n35 = (Get-ItemProperty "$ndp\v3.5" -ErrorAction SilentlyContinue).Install
if ($n35 -eq 1) {
    if ($netPatched) {
        & $AddR '.NET' '.NET Framework 3.5' '已安裝' 'OK' "屬受影響版本範圍，但已偵測到 $patchYm 或更新之 .NET 安全修補"
    } else {
        & $AddR '.NET' '.NET Framework 3.5' '已安裝' 'WARN' "受影響版本，尚未確認安裝 $patchYm .NET 安全更新"
    }
} else {
    & $AddR '.NET' '.NET Framework 3.5' '未安裝' 'OK' ''
}

$rel = (Get-ItemProperty "$ndp\v4\Full" -ErrorAction SilentlyContinue).Release
if ($rel) {
    $v4 = if     ($rel -ge 533320) { '4.8.1' }
          elseif ($rel -ge 528040) { '4.8' }
          elseif ($rel -ge 461808) { '4.7.2' }
          elseif ($rel -ge 461308) { '4.7.1' }
          elseif ($rel -ge 460798) { '4.7' }
          elseif ($rel -ge 394802) { '4.6.2' }
          else                     { '<4.6.2' }
    if ($v4 -eq '<4.6.2') {
        & $AddR '.NET' '.NET Framework 4.x' "$v4 (Release $rel)" 'FAIL' '版本過舊、已無支援，請升級至 4.8 / 4.8.1 並更新'
    } elseif ($netPatched) {
        & $AddR '.NET' '.NET Framework 4.x' "$v4 (Release $rel)" 'OK' "屬受影響版本範圍，但已偵測到 $patchYm 或更新之 .NET 安全修補"
    } else {
        & $AddR '.NET' '.NET Framework 4.x' "$v4 (Release $rel)" 'WARN' "4.6.2~4.8.1 皆受影響，尚未確認安裝 $patchYm .NET 安全更新"
    }
} else {
    & $AddR '.NET' '.NET Framework 4.x' '未安裝' 'OK' ''
}

foreach ($sr in $swResults) {
    & $AddR '.NET' $sr.Tag $sr.Val $sr.Status 'NemesIIS 核心修補檔案；重開機後若修改時間於基準日後即代表檔案已更新'
}

# 3. 輸出系統更新比對結果（允許較新月份之取代性更新直接判 OK）
if ($wuaOk) {
    if ($netUpd.Count -gt 0) {
        foreach ($u in $netUpd) {
            $dStr = $u.Date.ToLocalTime().ToString('yyyy-MM-dd')
            $ym   = Get-TitleYearMonth $u.Title
            if ($ym -ge $targetYmVal) {
                & $AddR 'Patch' ".NET 更新 (>= $patchYm)" "$dStr $($u.Title)" 'OK' ''
            } elseif ($ym -gt 0) {
                & $AddR 'Patch' '.NET 更新 (舊月份)' "$dStr $($u.Title)" 'WARN' "安裝日期雖在基準日後，但標題月份早於 $patchYm，請確認是否已安裝目標月份修補"
            } else {
                & $AddR 'Patch' ".NET 更新 (自 $($PatchDate.ToString('yyyy-MM-dd')))" "$dStr $($u.Title)" 'WARN' '無法從標題辨識月份，請依 MSRC 清單核對 KB'
            }
        }
    } elseif ($hfRecent.Count -gt 0) {
        $kbs = ($hfRecent | ForEach-Object { "$($_.HotFixID)($($_.InstalledOn.ToString('yyyy-MM-dd')))" }) -join ' ; '
        & $AddR 'Patch' ".NET Framework 更新 ($patchYm)" "WUA 無紀錄，但近期有手動安裝 HotFix：$kbs" 'WARN' '若為手動安裝 .msu，請比對 MSRC 清單確認是否含目標 .NET 修補'
    } else {
        & $AddR 'Patch' ".NET Framework 更新 ($patchYm)" "未找到 $($PatchDate.ToString('yyyy-MM-dd')) 之後成功安裝的 .NET 更新" 'FAIL' 'NemesIIS 主要修補，請安裝後重開機'
    }

    if ($cuUpd.Count -gt 0) {
        foreach ($u in $cuUpd) {
            $dStr = $u.Date.ToLocalTime().ToString('yyyy-MM-dd')
            $ym   = Get-TitleYearMonth $u.Title
            if ($ym -ge $targetYmVal) {
                & $AddR 'Patch' "Windows 安全/累積更新 (>= $patchYm)" "$dStr $($u.Title)" 'OK' ''
            } elseif ($ym -gt 0) {
                & $AddR 'Patch' 'Windows 安全/累積更新 (舊月份)' "$dStr $($u.Title)" 'WARN' "安裝日期雖在基準日後，但標題月份早於 $patchYm，請確認是否已安裝目標月份累積更新"
            } else {
                & $AddR 'Patch' 'Windows 安全/累積更新' "$dStr $($u.Title)" 'WARN' '無法從標題辨識月份，請依 MSRC 清單核對 KB'
            }
        }
    } elseif ($hfRecent.Count -gt 0) {
        $kbs = ($hfRecent | ForEach-Object { "$($_.HotFixID)($($_.InstalledOn.ToString('yyyy-MM-dd')))" }) -join ' ; '
        & $AddR 'Patch' "Windows 累積更新 ($patchYm)" "WUA 無紀錄，但近期有手動安裝 HotFix：$kbs" 'WARN' '若為手動安裝 .msu，請比對 MSRC 清單確認是否含目標累積更新'
    } else {
        & $AddR 'Patch' "Windows 累積更新 ($patchYm)" "未找到 $($PatchDate.ToString('yyyy-MM-dd')) 之後成功安裝的累積更新" 'FAIL' 'iis2bleed (HTTP.sys) 修補，請安裝後重開機'
    }
} else {
    # 遠端 WinRM 無法存取 WUA 時的備援邏輯
    if ($hfRecent.Count -gt 0) {
        $kbs = ($hfRecent | ForEach-Object { "$($_.HotFixID)($($_.InstalledOn.ToString('yyyy-MM-dd')))" }) -join ' ; '
        & $AddR 'Patch' "HotFix 備援 (自 $($PatchDate.ToString('yyyy-MM-dd')))" $kbs 'WARN' '遠端無法讀取 WUA，請搭配 -RequiredKB 或人工核對 MSRC KB 清單'
    } else {
        & $AddR 'Patch' "HotFix 備援 (自 $($PatchDate.ToString('yyyy-MM-dd')))" '未發現近期 HotFix' 'FAIL' '未偵測到基準日後安裝的更新，請確認是否已修補'
    }
}

# 4. 指定 KB 核對（僅比對 HotFix 與安裝成功 ResultCode=2 之 WUA 紀錄，避免失敗紀錄誤判）
if ($RequiredKB -and $RequiredKB.Count -gt 0) {
    $hf = @($hfAll | Select-Object -ExpandProperty HotFixID)
    $okHistTitles = ($hist | Where-Object { $_.ResultCode -eq 2 } | ForEach-Object { $_.Title }) -join "`n"
    foreach ($kb in $RequiredKB) {
        $k = $kb.ToUpper()
        if ($k -notmatch '^KB') { $k = "KB$k" }
        if ($hf -contains $k -or $okHistTitles -match ("\b" + [regex]::Escape($k) + "\b")) {
            & $AddR 'Patch' "指定 KB $k" '已安裝' 'OK' ''
        } else {
            & $AddR 'Patch' "指定 KB $k" '未安裝' 'FAIL' ''
        }
    }
}

# 5. 待重新開機狀態檢查（僅於近期確實安裝安全/累積更新或 HotFix 時才升級為 FAIL，排除 Defender 病毒碼更新雜訊）
$pending = @()
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $pending += 'CBS' }
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $pending += 'WindowsUpdate' }
$recentSecInstalled = ($netUpd.Count -gt 0) -or ($cuUpd.Count -gt 0) -or ($hfRecent.Count -gt 0)
if ($pending.Count -gt 0) {
    $rbStatus = if ($recentSecInstalled) { 'FAIL' } else { 'WARN' }
    $rbNote   = if ($recentSecInstalled) { '已安裝近期安全更新但尚未重新開機，修補目前尚未生效！請儘速安排重開機' } else { '系統有待重新開機旗標，建議擇時重開機確保變更生效' }
    & $AddR 'Patch' '待重新開機' ($pending -join ',') $rbStatus $rbNote
} else {
    & $AddR 'Patch' '待重新開機' '否' 'OK' ''
}
