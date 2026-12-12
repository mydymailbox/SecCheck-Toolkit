<#
模組名稱：.NET Framework 與 Windows 安全更新檢查
功能說明：檢查 Windows Update 歷史紀錄、HotFix、指定 KB、待重新開機狀態，
         並聯動修補結果判定 .NET Framework 3.5 / 4.x 與 System.Web.dll 之安全狀態。
#>
param(
    [Parameter(Mandatory = $true)]
    [hashtable]$Context
)

$AddR       = $Context.AddResult
$PatchDate  = $Context.PatchDate
$RequiredKB = $Context.RequiredKB

# 1. 先收集系統更新紀錄（WUA 與 HotFix），供 .NET 版本判定聯動使用
$hist         = @()
$wuaOk        = $false
$patchYm      = $PatchDate.ToString('yyyy-MM')
$patchZhYm    = "$($PatchDate.Year)\s*年\s*$($PatchDate.Month)\s*月"
$ymPattern    = "$([regex]::Escape($patchYm))|$patchZhYm"
$anyYmPattern = '20\d{2}-\d{2}|20\d{2}\s*年\s*\d{1,2}\s*月'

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

$recent     = @()
$netUpd     = @()
$cuUpd      = @()
$netPatched = $false

if ($wuaOk) {
    # 轉換為本機時間後再與基準日比對，避免時區誤差
    $recent = @($hist | Where-Object { $_.Title -and $_.ResultCode -eq 2 -and $_.Date.ToLocalTime() -ge $PatchDate })
    $netUpd = @($recent | Where-Object { $_.Title -match '\.NET Framework' })
    $cuUpd  = @($recent | Where-Object { $_.Title -notmatch '\.NET' -and $_.Title -match 'Cumulative|累積|Monthly Rollup|每月彙總|Security Only|僅安全性' })
    if (@($netUpd | Where-Object { $_.Title -match $ymPattern }).Count -gt 0) {
        $netPatched = $true
    }
}

# 2. .NET Framework 與核心檔案版本檢查（聯動 $netPatched，已修補則顯示 OK 不再誤亮 WARN）
$ndp = 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP'
$n35 = (Get-ItemProperty "$ndp\v3.5" -ErrorAction SilentlyContinue).Install
if ($n35 -eq 1) {
    if ($netPatched) {
        & $AddR '.NET' '.NET Framework 3.5' '已安裝' 'OK' "屬受影響版本範圍，但已偵測到 $patchYm .NET 安全更新"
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
        & $AddR '.NET' '.NET Framework 4.x' "$v4 (Release $rel)" 'OK' "屬受影響版本範圍，但已偵測到 $patchYm .NET 安全更新"
    } else {
        & $AddR '.NET' '.NET Framework 4.x' "$v4 (Release $rel)" 'WARN' "4.6.2~4.8.1 皆受影響，尚未確認安裝 $patchYm .NET 安全更新"
    }
} else {
    & $AddR '.NET' '.NET Framework 4.x' '未安裝' 'OK' ''
}

# 檢查核心組件檔案實際版本與修改時間（同時涵蓋 64 位元與 32 位元架構），作為修補是否已落地的佐證
$swPaths = @(
    @{ Path = "$env:windir\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll"; Tag = 'System.Web.dll (4.x x64)' },
    @{ Path = "$env:windir\Microsoft.NET\Framework\v4.0.30319\System.Web.dll";   Tag = 'System.Web.dll (4.x x86)' },
    @{ Path = "$env:windir\Microsoft.NET\Framework64\v2.0.50727\System.Web.dll"; Tag = 'System.Web.dll (2.0/3.5 x64)' },
    @{ Path = "$env:windir\Microsoft.NET\Framework\v2.0.50727\System.Web.dll";   Tag = 'System.Web.dll (2.0/3.5 x86)' }
)
foreach ($sw in $swPaths) {
    if (Test-Path $sw.Path) {
        $fi = Get-Item $sw.Path -ErrorAction SilentlyContinue
        if ($fi) {
            $st = if ($fi.LastWriteTime -ge $PatchDate) { 'OK' } else { 'INFO' }
            & $AddR '.NET' $sw.Tag "版本=$($fi.VersionInfo.FileVersion) / 修改時間=$($fi.LastWriteTime.ToString('yyyy-MM-dd HH:mm'))" $st 'NemesIIS 核心修補檔案；重開機後若修改時間於基準日後即代表檔案已更新'
        }
    }
}

# 3. 輸出系統更新比對結果
if ($wuaOk) {
    if ($netUpd.Count -gt 0) {
        foreach ($u in $netUpd) {
            $dStr = $u.Date.ToLocalTime().ToString('yyyy-MM-dd')
            # 確認標題是否屬於基準月份更新，避免把補裝的舊版更新誤判為已修補
            if ($u.Title -match $ymPattern) {
                & $AddR 'Patch' ".NET 更新 ($patchYm)" "$dStr $($u.Title)" 'OK' ''
            } elseif ($u.Title -match $anyYmPattern) {
                & $AddR 'Patch' '.NET 更新 (疑為舊月份)' "$dStr $($u.Title)" 'WARN' "安裝日期雖在基準日後，但標題非 $patchYm，請確認是否已安裝目標月份修補"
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
            if ($u.Title -match $ymPattern) {
                & $AddR 'Patch' "Windows 累積更新 ($patchYm)" "$dStr $($u.Title)" 'OK' ''
            } elseif ($u.Title -match $anyYmPattern) {
                & $AddR 'Patch' 'Windows 累積更新 (疑為舊月份)' "$dStr $($u.Title)" 'WARN' "安裝日期雖在基準日後，但標題非 $patchYm，請確認是否已安裝目標月份累積更新"
            } else {
                & $AddR 'Patch' 'Windows 累積更新' "$dStr $($u.Title)" 'WARN' '無法從標題辨識月份，請依 MSRC 清單核對 KB'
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

# 5. 待重新開機狀態檢查
$pending = @()
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $pending += 'CBS' }
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $pending += 'WindowsUpdate' }
$recentInstalled = ($hfRecent.Count -gt 0) -or ($wuaOk -and $recent -and $recent.Count -gt 0)
if ($pending.Count -gt 0) {
    # 若近期剛安裝更新但尚未重新開機，標示為 FAIL 以強調修補尚未生效
    $rbStatus = if ($recentInstalled) { 'FAIL' } else { 'WARN' }
    $rbNote   = if ($recentInstalled) { '已安裝近期更新但尚未重新開機，修補目前尚未生效！請儘速安排重開機' } else { '更新需重開機後才生效' }
    & $AddR 'Patch' '待重新開機' ($pending -join ',') $rbStatus $rbNote
} else {
    & $AddR 'Patch' '待重新開機' '否' 'OK' ''
}
