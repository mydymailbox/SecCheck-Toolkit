<#
函式庫名稱：資安檢查報告產生器
功能說明：提供每台主機的綜合風險判定、主控台彩色輸出，以及 CSV 與互動式儀表板 HTML 報告匯出功能。
#>

function Get-HostSummary {
    <#
    說明：依據單一主機的所有檢查結果，自動計算最高風險等級並產生具體行動建議清單。
    #>
    param(
        [string]$HostName,
        [object[]]$Rows
    )

    $actions  = New-Object System.Collections.Generic.List[string]
    $level    = 'OK'
    $headline = '已修補且未發現異常 — 維持定期監控即可'

    $iocFail    = @($Rows | Where-Object { $_.Category -in 'IOC', 'w3wp 子程序' -and $_.Status -eq 'FAIL' })
    $osFail     = @($Rows | Where-Object { $_.Category -eq 'OS' -and $_.Status -eq 'FAIL' })
    $rebootFail = @($Rows | Where-Object { $_.Category -eq 'Patch' -and $_.Item -eq '待重新開機' -and $_.Status -eq 'FAIL' })
    $rebootWarn = @($Rows | Where-Object { $_.Category -eq 'Patch' -and $_.Item -eq '待重新開機' -and $_.Status -eq 'WARN' })
    $patchFail  = @($Rows | Where-Object { $_.Category -eq 'Patch' -and $_.Item -ne '待重新開機' -and $_.Status -eq 'FAIL' })
    $patchWarn  = @($Rows | Where-Object { $_.Category -eq 'Patch' -and $_.Item -ne '待重新開機' -and $_.Status -eq 'WARN' })
    $rfFail     = @($Rows | Where-Object { $_.Category -eq 'RequestFiltering' -and $_.Status -eq 'FAIL' })
    $wsWarn     = @($Rows | Where-Object { $_.Category -eq 'WebShell' -and $_.Status -eq 'WARN' })
    $mkWarn     = @($Rows | Where-Object { $_.Category -eq 'machineKey' -and $_.Status -eq 'WARN' })
    $no4688     = @($Rows | Where-Object { $_.Category -eq 'w3wp 子程序' -and $_.Item -eq 'Security 4688 歷史' -and $_.Status -eq 'WARN' })
    $noIisLog   = @($Rows | Where-Object { $_.Category -eq 'Log' -and $_.Item -like 'IIS 請求總數*' -and $_.Value -eq '0' })
    $remoteFail = @($Rows | Where-Object { $_.Category -eq 'Remote' -and $_.Status -eq 'FAIL' })

    # 捕捉未來新增模組所產出的其他未分類高風險失敗與警告項目
    $knownFailCats = @('IOC', 'w3wp 子程序', 'OS', 'Patch', 'RequestFiltering', 'Remote')
    $otherFail     = @($Rows | Where-Object { $_.Status -eq 'FAIL' -and $_.Category -notin $knownFailCats })
    $knownWarnCats = @('Patch', 'WebShell', 'machineKey', 'w3wp 子程序', 'Log', '.NET', 'ASP.NET 元件', 'URL Rewrite', 'Firewall', 'Hardening')
    $otherWarn     = @($Rows | Where-Object { $_.Status -eq 'WARN' -and $_.Category -notin $knownWarnCats })

    if ($remoteFail.Count -gt 0) {
        $level    = 'CRIT'
        $headline = '無法連線至目標主機 — 請改於本機執行或確認 WinRM 權限'
        $actions.Add("WinRM 連線失敗：$($remoteFail[0].Note)")
    } elseif ($iocFail.Count -gt 0) {
        $level    = 'CRIT'
        $headline = '緊急：疑似已遭入侵！切勿重開機，請立即隔離並保全證據'
        $actions.Add('【最高優先】切勿重開機或刪除檔案！立即斷網隔離主機（或封鎖 80/443），保全 IIS 日誌、C:\Windows\Temp\kem_*.txt、Security 事件與記憶體。')
    }

    if ($osFail.Count -gt 0) {
        if ($level -ne 'CRIT') { $level = 'CRIT'; $headline = '極高風險：作業系統已無官方修補，請立即隔離或移入內網' }
        $actions.Add('作業系統為 Server 2012/2012R2 或更舊版本（無官方安全修補），請立即隔離對外存取、前端套用 WAF 規則並規劃升級。')
    }

    if ($rebootFail.Count -gt 0) {
        if ($level -eq 'OK') { $level = 'HIGH'; $headline = '高風險：更新已安裝但尚未重新開機，修補目前尚未生效！' }
        $actions.Add('【立即執行】已偵測到近期安裝更新，但系統處於「待重新開機」狀態。確認 EDR / WAF 無異常告警後，請儘速安排重開機讓修補生效。')
    } elseif ($patchFail.Count -gt 0) {
        if ($level -eq 'OK') { $level = 'HIGH'; $headline = '高風險：尚未安裝目標安全更新，請儘速修補並重開機' }
        $missItems = ($patchFail | ForEach-Object { $_.Item }) -join '、'
        $actions.Add("【立即執行】尚未偵測到修補（$missItems）。請依本機 OS 版本安裝對應 .NET Framework 安全更新與 Windows 累積更新，完成後重新開機。")
    } elseif ($patchWarn.Count -gt 0) {
        if ($level -eq 'OK') { $level = 'WARN'; $headline = '需人工確認：偵測到手動更新或舊月份更新，請核對目標 KB' }
        $actions.Add('請核對已安裝 HotFix 是否同時包含本機 OS 對應的 .NET 安全更新與 Windows 累積更新，確認後重跑腳本複查。')
    } elseif ($rebootWarn.Count -gt 0) {
        if ($level -eq 'OK') { $level = 'WARN'; $headline = '提醒：系統有待重新開機旗標，請確認更新已生效' }
        $actions.Add('系統處於「待重新開機」狀態，建議擇時重新開機以確保所有系統更新生效。')
    }

    if ($otherFail.Count -gt 0) {
        if ($level -in 'OK', 'WARN') { $level = 'HIGH'; $headline = "高風險：偵測到 $($otherFail.Count) 項其他漏洞或設定高風險異常" }
        $otherNames = ($otherFail | ForEach-Object { "[$($_.Category)] $($_.Item)" } | Select-Object -First 5) -join '、'
        $actions.Add("【立即處理】其他檢查模組回報高風險項目：$otherNames，請參閱下方明細表並依建議修補。")
    }

    if ($rfFail.Count -gt 0) {
        if ($level -eq 'OK') { $level = 'WARN'; $headline = '中度風險：線上站台設定較寬鬆，建議調整 IIS 過濾設定' }
        $sites = ($rfFail | ForEach-Object { $_.Item -replace '\s*allowDoubleEscaping$', '' }) -join '、'
        $actions.Add("【建議調整】線上站台 $sites 開啟了 allowDoubleEscaping=True（允許雙重編碼穿透），請與開發團隊評估於測試環境改為 False。")
    }

    if ($wsWarn.Count -gt 0) {
        $actions.Add("【人工複查】站台目錄近來有 $($wsWarn.Count) 個新增／修改的可執行網頁檔，請核對是否為正常部署作業。")
    }

    if ($no4688.Count -gt 0 -or $noIisLog.Count -gt 0) {
        $gaps = @()
        if ($no4688.Count -gt 0) { $gaps += '未啟用 Security 4688 程序建立稽核' }
        if ($noIisLog.Count -gt 0) { $gaps += '近期間 IIS 存取日誌為 0' }
        $actions.Add("【回溯提醒】本機缺少歷史證據（$($gaps -join '、')），請同步向 EDR 中控台與前端 WAF 確認近期是否有異常告警。")
    }

    if ($mkWarn.Count -gt 0) {
        $actions.Add('【善後強化】偵測到 web.config 明確寫死 machineKey，完成修補並確認無入侵後建議更換新金鑰（多節點須同步）。')
    }

    if ($otherWarn.Count -gt 0) {
        if ($level -eq 'OK') { $level = 'WARN'; $headline = "需人工複查：偵測到 $($otherWarn.Count) 項安全提醒或建議強化項目" }
        $owNames = ($otherWarn | ForEach-Object { "[$($_.Category)] $($_.Item)" } | Select-Object -First 5) -join '、'
        $actions.Add("【安全提醒】其他檢查模組回報提醒項目：$owNames，請參閱明細表評估修補或強化。")
    }

    if ($actions.Count -eq 0) {
        $actions.Add('本機安全修補與關鍵安全項目皆正常，未發現入侵跡象，維持例行監控即可。')
    }

    return [pscustomobject]@{
        Computer = $HostName
        Level    = $level
        Headline = $headline
        Actions  = $actions
    }
}

function Write-ConsoleReport {
    <#
    說明：將檢查結果與每台主機的綜合判定彩色輸出至主控台。
    #>
    param(
        [object[]]$Results,
        [object[]]$Summaries
    )

    $color = @{ OK = 'Green'; INFO = 'Gray'; WARN = 'Yellow'; FAIL = 'Red' }
    foreach ($grp in ($Results | Group-Object Computer)) {
        Write-Host ''
        Write-Host ('=' * 70) -ForegroundColor Cyan
        Write-Host " $($grp.Name)" -ForegroundColor Cyan
        Write-Host ('=' * 70) -ForegroundColor Cyan
        foreach ($r in $grp.Group) {
            $c = $color[$r.Status]
            if (-not $c) { $c = 'White' }
            Write-Host ("[{0,-4}] {1,-16} {2} = {3}" -f $r.Status, $r.Category, $r.Item, $r.Value) -ForegroundColor $c
            if ($r.Note -and $r.Status -in 'WARN', 'FAIL') {
                Write-Host ("        -> {0}" -f $r.Note) -ForegroundColor DarkGray
            }
        }
        $f = @($grp.Group | Where-Object Status -eq 'FAIL').Count
        $w = @($grp.Group | Where-Object Status -eq 'WARN').Count
        Write-Host ("  小計：FAIL {0} / WARN {1}" -f $f, $w) -ForegroundColor $(if ($f) { 'Red' } elseif ($w) { 'Yellow' } else { 'Green' })

        $hs = $Summaries | Where-Object { $_.Computer -eq $grp.Name } | Select-Object -First 1
        if ($hs) {
            $hc = if ($hs.Level -eq 'CRIT') { 'Red' } elseif ($hs.Level -in 'HIGH', 'WARN') { 'Yellow' } else { 'Green' }
            Write-Host ("  綜合判定：{0}" -f $hs.Headline) -ForegroundColor $hc
            $idx = 1
            foreach ($act in $hs.Actions) {
                Write-Host ("    {0}. {1}" -f $idx, $act) -ForegroundColor White
                $idx++
            }
        }
    }
}

function Export-SecurityReport {
    <#
    說明：將檢查結果匯出為 UTF-8 編碼的 CSV 與現代化儀表板互動式 HTML 報告檔案。
    #>
    param(
        [object[]]$Results,
        [object[]]$Summaries,
        [string]$OutputDir,
        [datetime]$PatchDate,
        [datetime]$Since,
        [int]$LogDays,
        [string]$ToolVersion = '2.3.0',
        [string]$RunMode = '未知',
        [string[]]$LoadedModules = @(),
        [string]$DefaultLang = 'zh'
    )

    if (-not (Test-Path $OutputDir)) {
        New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
    }

    $stamp = Get-Date -Format 'yyyyMMdd_HHmm'
    $nowStr = Get-Date -Format 'yyyy-MM-dd HH:mm'

    # 依掃描到的主機名稱自動組合檔名前綴，方便資料夾內排序整理
    $hostNames = @($Results | Select-Object -ExpandProperty Computer -Unique | Where-Object { $_ })
    if ($hostNames.Count -eq 0) {
        $hostTag = $env:COMPUTERNAME
    } elseif ($hostNames.Count -le 3) {
        $hostTag = ($hostNames -join '_')
    } else {
        $hostTag = "$($hostNames[0])_等$($hostNames.Count)台"
    }
    $hostTag = $hostTag -replace '[\\/:*?"<>|\s]+', '_'

    $csv  = Join-Path $OutputDir "${hostTag}_SecCheck_$stamp.csv"
    $html = Join-Path $OutputDir "${hostTag}_SecCheck_$stamp.html"

    $Results | Export-Csv -Path $csv -NoTypeInformation -Encoding UTF8

    # 計算整體 KPI 數據與安全健康分數（0~100）
    $totalCnt = $Results.Count
    $failCnt  = @($Results | Where-Object Status -eq 'FAIL').Count
    $warnCnt  = @($Results | Where-Object Status -eq 'WARN').Count
    $okCnt    = @($Results | Where-Object Status -eq 'OK').Count
    $fwCnt    = $failCnt + $warnCnt
    $score    = [math]::Max(0, [math]::Min(100, 100 - ($failCnt * 20) - ($warnCnt * 5)))
    $scoreCls = if ($failCnt -gt 0 -or $score -lt 60) { 'crit' } elseif ($warnCnt -gt 0 -or $score -lt 85) { 'warn' } else { 'ok' }
    $scoreLbl   = if ($failCnt -gt 0) { '高風險' } elseif ($warnCnt -gt 0) { '需複查' } else { '良好' }
    $scoreLblEn = if ($failCnt -gt 0) { 'High Risk' } elseif ($warnCnt -gt 0) { 'Review Needed' } else { 'Good' }

    # 組合繁體中文與英文兩份純文字回報摘要（依目前語系切換自動複製對應語言）
    $clipLines = New-Object System.Collections.Generic.List[string]
    $clipLines.Add("【SecCheck-Toolkit 資安檢查摘要】(v$ToolVersion)")
    $clipLines.Add("掃描時間：$nowStr | 模式：$RunMode")
    $clipLines.Add("整體統計：健康評分 $score 分（$scoreLbl）｜FAIL $failCnt / WARN $warnCnt / OK $okCnt / 總計 $totalCnt 項")
    foreach ($s in $Summaries) {
        $clipLines.Add("")
        $clipLines.Add("■ 主機：$($s.Computer) — $($s.Headline)")
        $i = 1
        foreach ($a in $s.Actions) {
            $clipLines.Add("  $i. $a")
            $i++
        }
    }
    $clipTextEnc = [System.Net.WebUtility]::HtmlEncode(($clipLines -join "`n"))

    $clipEnLines = New-Object System.Collections.Generic.List[string]
    $clipEnLines.Add("[SecCheck-Toolkit Security Audit Summary] (v$ToolVersion)")
    $clipEnLines.Add("Scan Time: $nowStr | Mode: $RunMode")
    $clipEnLines.Add("Summary: Health Score $score/100 ($scoreLblEn) | FAIL $failCnt / WARN $warnCnt / OK $okCnt / Total $totalCnt")
    foreach ($s in $Summaries) {
        $clipEnLines.Add("")
        $clipEnLines.Add("* Host: $($s.Computer) (Level: $($s.Level)) — $($s.Headline)")
        $i = 1
        foreach ($a in $s.Actions) {
            $clipEnLines.Add("  $i. $a")
            $i++
        }
    }
    $clipEnEnc = [System.Net.WebUtility]::HtmlEncode(($clipEnLines -join "`n"))

    $css = @'
<style>
:root{
  --bg:#f4f6f9;--card:#ffffff;--text:#1f2937;--muted:#64748b;--border:#e2e8f0;
  --navy:#0f2942;--navy2:#1e40af;--red:#dc2626;--red-bg:#fef2f2;--red-bd:#fecaca;
  --amber:#d97706;--amber-bg:#fffbeb;--amber-bd:#fde68a;
  --green:#16a34a;--green-bg:#f0fdf4;--green-bd:#bbf7d0;
  --info:#475569;--info-bg:#f1f5f9;--info-bd:#cbd5e1;
}
*{box-sizing:border-box}
body{font-family:"Microsoft JhengHei","Segoe UI",sans-serif;font-size:13.5px;margin:0;padding:20px;background:var(--bg);color:var(--text);line-height:1.55}
.container{max-width:1460px;margin:0 auto}
.header{background:linear-gradient(135deg,#0f2942 0%,#1d4e89 100%);color:#fff;padding:20px 24px;border-radius:12px;box-shadow:0 4px 14px rgba(15,41,66,.15);display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:14px}
.header h1{margin:0;font-size:21px;font-weight:700;letter-spacing:.3px}
.header .sub{margin-top:6px;font-size:12.5px;color:#cbd5e1;display:flex;flex-wrap:wrap;gap:14px}
.header-actions{display:flex;gap:8px;flex-wrap:wrap}
.btn-top{border:1px solid rgba(255,255,255,.35);background:rgba(255,255,255,.12);color:#fff;padding:7px 14px;border-radius:7px;cursor:pointer;font-family:inherit;font-size:13px;font-weight:600;transition:all .15s}
.btn-top:hover{background:rgba(255,255,255,.24)}
.btn-top.copied{background:#16a34a;border-color:#16a34a}
.kpi-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(175px,1fr));gap:12px;margin-top:16px}
.kpi{background:var(--card);border:1px solid var(--border);border-radius:10px;padding:14px 18px;box-shadow:0 1px 3px rgba(0,0,0,.04);position:relative;overflow:hidden}
.kpi::before{content:"";position:absolute;left:0;top:0;bottom:0;width:4px;background:var(--navy2)}
.kpi.crit::before{background:var(--red)}.kpi.warn::before{background:var(--amber)}.kpi.ok::before{background:var(--green)}.kpi.info::before{background:var(--muted)}
.kpi .label{font-size:12px;color:var(--muted);font-weight:600}
.kpi .num{font-size:26px;font-weight:700;margin-top:4px;line-height:1.1}
.kpi.crit .num{color:var(--red)}.kpi.warn .num{color:var(--amber)}.kpi.ok .num{color:var(--green)}
.kpi .hint{font-size:11.5px;color:var(--muted);margin-top:3px}
.mod-wrap{margin-top:12px;background:var(--card);border:1px solid var(--border);border-radius:10px;padding:8px 14px}
.mod-wrap summary{cursor:pointer;font-size:12.5px;color:var(--muted);font-weight:600;user-select:none}
.mod-badges{display:flex;flex-wrap:wrap;gap:6px;margin-top:8px}
.mod-badge{background:#eef2f7;color:#334155;border:1px solid #d5e0ec;padding:2px 9px;border-radius:999px;font-size:12px}
.action-card{margin-top:14px;padding:14px 18px;border-radius:10px;border:1px solid var(--green-bd);border-left:5px solid var(--green);background:var(--green-bg);box-shadow:0 1px 3px rgba(0,0,0,.04)}
.action-card.CRIT{border-color:var(--red-bd);border-left-color:var(--red);background:var(--red-bg)}
.action-card.HIGH{border-color:#fed7aa;border-left-color:#ea580c;background:#fff7ed}
.action-card.WARN{border-color:var(--amber-bd);border-left-color:var(--amber);background:var(--amber-bg)}
.action-card h3{margin:0 0 6px 0;font-size:15px;color:#111827}
.action-card ol{margin:6px 0 0 20px;padding:0}
.action-card li{margin-bottom:4px}
.panel{margin-top:16px;background:var(--card);border:1px solid var(--border);border-radius:12px;box-shadow:0 2px 8px rgba(0,0,0,.04);overflow:hidden}
.toolbar{padding:12px 16px;border-bottom:1px solid var(--border);background:#f8fafc;display:flex;flex-wrap:wrap;gap:8px;align-items:center;justify-content:space-between}
.tool-group{display:flex;flex-wrap:wrap;gap:6px;align-items:center}
.toolbar button{padding:6px 11px;border:1px solid #cbd5e1;border-radius:6px;background:#fff;color:#334155;cursor:pointer;font-family:inherit;font-size:12.5px;font-weight:600;transition:all .12s}
.toolbar button:hover{border-color:#94a3b8;background:#f1f5f9}
.toolbar button.active{background:var(--navy);color:#fff;border-color:var(--navy)}
.toolbar input[type="search"],.toolbar select{padding:6px 10px;border:1px solid #cbd5e1;border-radius:6px;font-family:inherit;font-size:12.5px;background:#fff;color:var(--text)}
.toolbar input[type="search"]{min-width:210px}
.count-tag{font-size:12px;color:var(--muted);font-weight:600;margin-left:4px}
.table-wrap{overflow-x:auto}
table{border-collapse:collapse;width:100%;font-size:13px}
thead th{background:#1e293b;color:#f8fafc;text-align:left;padding:9px 10px;position:sticky;top:0;z-index:2;font-weight:600;white-space:nowrap}
tbody td{border-bottom:1px solid #edf2f7;padding:8px 10px;vertical-align:top;word-break:break-word}
tbody tr:nth-child(even){background:#fafcff}
tbody tr:hover{background:#eff6ff}
td.col-host{white-space:nowrap;font-weight:600;color:#0f2942}
td.col-cat{white-space:nowrap;color:#334155;font-weight:600}
td.col-item{min-width:170px}
td.col-val{max-width:460px}
td.col-status{white-space:nowrap;text-align:center}
td.col-note{color:#475569;min-width:200px}
.badge{display:inline-block;padding:2px 10px;border-radius:999px;font-size:11.5px;font-weight:700;letter-spacing:.4px;border:1px solid transparent}
.badge.FAIL{background:var(--red-bg);color:var(--red);border-color:var(--red-bd)}
.badge.WARN{background:var(--amber-bg);color:#b45309;border-color:var(--amber-bd)}
.badge.OK{background:var(--green-bg);color:var(--green);border-color:var(--green-bd)}
.badge.INFO{background:var(--info-bg);color:var(--info);border-color:var(--info-bd)}
details.guide-wrap{margin-top:18px;background:var(--card);border:1px solid var(--border);border-radius:10px;overflow:hidden}
details.guide-wrap summary{cursor:pointer;font-weight:700;color:var(--navy);padding:11px 16px;background:#eef3f9;user-select:none}
.guide{padding:16px 20px}
.guide h3{margin:0 0 10px 0;color:var(--navy);border-bottom:2px solid var(--navy);padding-bottom:4px}
.guide h4{margin:14px 0 6px 0;color:#1e293b}
.guide ul,.guide ol{margin:4px 0 8px 20px;padding:0}
.guide li{margin-bottom:4px}
.guide code{background:#eef2f5;padding:1px 5px;border-radius:4px;font-family:Consolas,monospace;font-size:12px}
.tag-red{display:inline-block;padding:1px 6px;border-radius:4px;background:var(--red-bg);color:var(--red);font-weight:700;font-size:12px}
.tag-yel{display:inline-block;padding:1px 6px;border-radius:4px;background:var(--amber-bg);color:#b45309;font-weight:700;font-size:12px}
@media print{
  body{background:#fff;padding:0;font-size:11.5px}
  .header-actions,.toolbar,.mod-wrap{display:none!important}
  .header,.kpi,.action-card,.badge{-webkit-print-color-adjust:exact;print-color-adjust:exact}
  .panel{box-shadow:none;border:1px solid #cbd5e1}
  tr{page-break-inside:avoid}
}
</style>
'@

    # 建立模組膠囊標籤 HTML
    $modBadgesHtml = ($LoadedModules | ForEach-Object { "<span class='mod-badge'>$([System.Net.WebUtility]::HtmlEncode($_))</span>" }) -join ''

    # 建立綜合行動建議卡片 HTML
    $actionCardsHtml = ($Summaries | ForEach-Object {
        $encHost = [System.Net.WebUtility]::HtmlEncode($_.Computer)
        $encHead = [System.Net.WebUtility]::HtmlEncode($_.Headline)
        $lis = ($_.Actions | ForEach-Object { "<li>$([System.Net.WebUtility]::HtmlEncode($_))</li>" }) -join ''
        "<div class='action-card $($_.Level)'><h3>$encHost — $encHead</h3><ol>$lis</ol></div>"
    }) -join ''

    # 手動組裝結構化表格列（中文表頭、主機不折行、多筆清單自動斷行、Status 膠囊標籤）
    $sbRows = New-Object System.Text.StringBuilder
    $rowIdx = 0
    foreach ($r in $Results) {
        $rowIdx++
        $h = [System.Net.WebUtility]::HtmlEncode([string]$r.Computer)
        $c = [System.Net.WebUtility]::HtmlEncode([string]$r.Category)
        $i = [System.Net.WebUtility]::HtmlEncode([string]$r.Item)
        $vRaw = [System.Net.WebUtility]::HtmlEncode([string]$r.Value)
        # 將以分號區隔的多筆清單與總數前綴自動斷行，提升報表閱讀清晰度
        $v = $vRaw -replace '\s*;\s*', '<br/>'
        $v = $v -replace '(共\s*\d+\s*[個份筆項][^：]*：)', '$1<br/>'
        $v = $v -replace '(HotFix：)', '$1<br/>'
        $v = $v -replace "`r?`n", '<br/>'
        $s = [System.Net.WebUtility]::HtmlEncode([string]$r.Status)
        $n = [System.Net.WebUtility]::HtmlEncode([string]$r.Note) -replace "`r?`n", '<br/>'
        [void]$sbRows.AppendLine("<tr data-idx='$rowIdx' data-host='$h' data-cat='$c' data-status='$s'><td class='col-host'>$h</td><td class='col-cat'>$c</td><td class='col-item'>$i</td><td class='col-val'>$v</td><td class='col-status'><span class='badge $s'>$s</span></td><td class='col-note'>$n</td></tr>")
    }

    $guide = @'
<details class="guide-wrap">
<summary data-i18n="guideSummary">點擊展開：完整通用修補與緩解參考指引（含 CVE-2026-105519 / NemesIIS / iis2bleed / Exchange / Entra Connect）</summary>
<div class="guide">
<h3>建議更新與處置指引（NemesIIS / iis2bleed / CVE-2026-105519 及 Windows 伺服器強化）</h3>

<h4>一、優先確認是否已遭入侵（對應 <span class="tag-red">FAIL</span>：IOC、w3wp / vbc 子程序、異常 WebShell）</h4>
<ol>
  <li><b>切勿直接重開機或刪除檔案</b>，避免清除記憶體與暫存區跡證。</li>
  <li>立即將受影響主機<b>斷網隔離</b>（或封鎖對外 80/443 連線）。</li>
  <li>保全 IIS 存取日誌（<code>C:\inetpub\logs\LogFiles</code>）、<code>C:\Windows\Temp\kem_*.txt</code>、Windows Security 事件紀錄與記憶體傾印，交由資安人員調查後再行復原。</li>
</ol>

<h4>二、正式修補與更新步驟（對應 <span class="tag-red">FAIL</span> / <span class="tag-yel">WARN</span>：Patch、CVE、OS）</h4>
<ol>
  <li><b>風險排序</b>：對外暴露且啟用 IIS + 傳統 ASP.NET 的主機最優先，內部網站次之。</li>
  <li><b>安裝對應月份官方安全更新</b>（請依各主機作業系統與 .NET 版本對應 MSRC 清單，<b>切勿將單一 KB 套用於所有主機</b>）：
    <ul>
      <li><b>CVE-2026-105519 (12/10 緊急頻外更新)</b>：安裝 <code>2026-12-10</code> 緊急頻外更新（Server 2025: <code>KB5143580</code>、Server 2022: <code>KB5143584</code>、Server 2019: <code>KB5143582</code>、Server 2016: <code>KB5143581</code>），修補 IIS 路徑等價存取繞過與 RCE。</li>
      <li><b>NemesIIS (CVE-2026-142748)</b>：安裝 <code>.NET Framework</code> 安全更新。</li>
      <li><b>iis2bleed (CVE-2026-145705)</b>：安裝 <code>Windows 累積更新</code>（修補 HTTP.sys）。</li>
      <li><b>Exchange Server (CVE-2026-145693) / Entra Connect (CVE-2026-20961)</b>：若偵測到本機部署，請立即套用微軟緊急緩解規則或升級至最新修補版本。</li>
      <li>離線環境可下載對應 <code>.msu</code> 後執行 <code>wusa.exe &lt;檔名&gt;.msu /quiet /norestart</code> 安裝。</li>
    </ul>
  </li>
  <li><b>務必重新開機</b>：安裝完畢後安排重新啟動，並重跑本工具確認「待重新開機 = 否」且 Patch 狀態為 OK。</li>
  <li><b>Windows Server 2012 / 2012 R2</b>：已終止支援且無官方修補，建議立即移入內網隔離、改由前端 WAF 嚴格保護，或儘速停用／升級。</li>
</ol>

<h4>三、無法立即修補時的暫時緩解措施（不能取代正式更新）</h4>
<ul>
  <li><b>WAF / IPS 虛擬修補</b>：立即啟用前端 WAF / IPS 防護規則（上線前先測試誤判）。若環境有部署趨勢科技產品，請確認以下規則已更新並套用：
    <ul>
      <li><b>TrendAI Vision One TippingPoint</b>：<code>Filter 48462</code>（HTTP: Microsoft .NET Framework Directory Traversal Vulnerability）</li>
      <li><b>TrendAI Vision One NDR（原 Deep Discovery Inspector）</b>：<code>Rule 6163</code>（CVE-2026-142748_HTTP_ASPNET_RCE_EXPLOIT_REQUEST）</li>
    </ul>
  </li>
  <li><b>防火牆限制來源（Firewall 亮 <span class="tag-yel">WARN</span>）</b>：若前端已有 WAF／反向代理，請將 Windows 防火牆 80/443 入站規則限縮為僅允許 WAF／代理 IP，避免直連繞過。</li>
  <li><b>移除未使用的 ASP.NET 元件</b>：若確認站台僅為靜態頁、PHP 或純 ASP.NET Core / .NET 5+，可執行 <code>Uninstall-WindowsFeature Web-Asp-Net, Web-Asp-Net45</code> 降低暴露面。</li>
  <li><b>IIS 與組態強化</b>：確認 Request Filtering 的 <code>allowDoubleEscaping = False</code>；經測試後關閉 <code>Switch.System.IO.UseLegacyPathHandling=true</code>，並將 <code>&lt;httpRuntime targetFramework&gt;</code> 調整至 <code>4.6.2</code> 以上。</li>
  <li><b>HTTP.sys 暫時緩解（僅對 iis2bleed 有效）</b>：若暫時無法安裝 Windows 累積更新，可於機碼 <code>HKLM\SYSTEM\CurrentControlSet\Services\HTTP\Parameters</code> 將 <code>EnableHttp2Tls</code>、<code>EnableHttp2Cleartext</code>、<code>EnableHttp3</code> 設為 <code>0</code> 並重開機（注意會影響 gRPC／HTTP2 服務，且<b>無法緩解 NemesIIS</b>）。</li>
</ul>

<h4>四、修補後的善後與監控強化</h4>
<ul>
  <li><b>更換金鑰（machineKey 亮 <span class="tag-yel">WARN</span>）</b>：若主機在修補前曾對外暴露，完成修補與調查後請更換 <code>web.config</code> 中的 <code>machineKey</code>（多節點叢集須同步更換為一致金鑰）。</li>
  <li><b>強化稽核紀錄（4688 亮 <span class="tag-yel">WARN</span>）</b>：建議透過 GPO 開啟「稽核程序建立」與「在程序建立事件中包含命令列」，以利日後威脅獵捕與事件回溯。</li>
</ul>
</div>
</details>
'@

    $scriptJs = @'
<script>
var currentStatus = 'ALL';
var riskSorted = false;
var currentLang = '__DEFAULT_LANG__';

var I18N = {
  zh: {
    title: 'SecCheck-Toolkit 資安漏洞檢查報告 (v__VER__)',
    lblTime: '產生時間：', lblMode: '執行模式：', lblPatch: '更新基準日：', lblSince: '異動基準日：', lblDays: '紀錄天數：', daysUnit: ' 天',
    btnCopy: '複製回報摘要', btnCopied: '✓ 已複製摘要！', btnPrint: '列印 / 匯出 PDF', btnLang: '🌐 English',
    kpiScore: '安全健康評分', kpiScoreHint: '整體評估：__SCORE_ZH__',
    kpiFail: 'FAIL 嚴重異常', kpiFailHint: '建議優先立即處置',
    kpiWarn: 'WARN 警告複查', kpiWarnHint: '建議人工核對強化',
    kpiOk: 'OK 通過項目', kpiOkHint: '符合安全基準',
    kpiTotal: '掃描檢查總數', kpiTotalHint: '涵蓋 __HOSTCNT__ 台主機',
    modSummary: '已載入 __MODCNT__ 個檢查模組（點擊展開清單）',
    btnAll: '全部 (__TOTAL__)', btnFail: '僅看 FAIL (__FAIL__)', btnFw: 'FAIL + WARN (__FW__)', btnWarn: '僅看 WARN (__WARN__)', btnOk: '僅看 OK (__OK__)',
    btnSortOff: '依風險置頂排序', btnSortOn: '✓ 已依風險置頂',
    optAllHosts: '全部主機', optAllCats: '全部分類',
    searchPh: '搜尋關鍵字（CVE / KB / IIS / RDP...）',
    thHost: '主機', thCat: '分類', thItem: '檢查項目', thVal: '偵測結果', thStatus: '狀態', thNote: '說明與處置建議',
    guideSummary: '點擊展開：完整通用修補與緩解參考指引（含 CVE-2026-105519 / NemesIIS / iis2bleed / Exchange / Entra Connect）',
    visPrefix: '顯示 ', visSuffix: ' 筆'
  },
  en: {
    title: 'SecCheck-Toolkit Security Vulnerability Report (v__VER__)',
    lblTime: 'Generated: ', lblMode: 'Mode: ', lblPatch: 'Patch Baseline: ', lblSince: 'File Change Since: ', lblDays: 'Log Window: ', daysUnit: ' days',
    btnCopy: 'Copy Summary', btnCopied: '✓ Summary Copied!', btnPrint: 'Print / Export PDF', btnLang: '🌐 繁體中文',
    kpiScore: 'Security Health Score', kpiScoreHint: 'Status: __SCORE_EN__',
    kpiFail: 'Critical (FAIL)', kpiFailHint: 'Immediate remediation required',
    kpiWarn: 'Warnings (WARN)', kpiWarnHint: 'Manual review recommended',
    kpiOk: 'Passed (OK)', kpiOkHint: 'Meets security baseline',
    kpiTotal: 'Total Checks', kpiTotalHint: 'Across __HOSTCNT__ host(s)',
    modSummary: 'Loaded __MODCNT__ check module(s) (click to expand)',
    btnAll: 'All (__TOTAL__)', btnFail: 'FAIL Only (__FAIL__)', btnFw: 'FAIL + WARN (__FW__)', btnWarn: 'WARN Only (__WARN__)', btnOk: 'OK Only (__OK__)',
    btnSortOff: 'Sort by Risk', btnSortOn: '✓ Sorted by Risk',
    optAllHosts: 'All Hosts', optAllCats: 'All Categories',
    searchPh: 'Search keyword (CVE / KB / IIS / RDP...)',
    thHost: 'Host', thCat: 'Category', thItem: 'Check Item', thVal: 'Detected Value', thStatus: 'Status', thNote: 'Notes & Remediation',
    guideSummary: 'Click to expand: Remediation & Mitigation Reference Guide (CVE-2026-105519 / NemesIIS / iis2bleed / Exchange / Entra Connect)',
    visPrefix: 'Showing ', visSuffix: ' item(s)'
  }
};

function applyLang(lang){
  currentLang = (lang === 'en') ? 'en' : 'zh';
  var d = I18N[currentLang];
  document.documentElement.lang = (currentLang === 'en') ? 'en' : 'zh-Hant';
  document.title = d.title;
  var els = document.querySelectorAll('[data-i18n]');
  for (var i = 0; i < els.length; i++){
    var k = els[i].getAttribute('data-i18n');
    if (d[k] !== undefined) els[i].textContent = d[k];
  }
  var phs = document.querySelectorAll('[data-i18n-ph]');
  for (var j = 0; j < phs.length; j++){
    var pk = phs[j].getAttribute('data-i18n-ph');
    if (d[pk] !== undefined) phs[j].setAttribute('placeholder', d[pk]);
  }
  var sortBtn = document.getElementById('riskSortBtn');
  if (sortBtn) sortBtn.textContent = riskSorted ? d.btnSortOn : d.btnSortOff;
  applyFilters();
}

function toggleLang(){
  applyLang(currentLang === 'zh' ? 'en' : 'zh');
}

(function initDashboard(){
  var tbody = document.querySelector('#reportTable tbody');
  var rows = Array.prototype.slice.call(tbody.querySelectorAll('tr'));
  var cats = {}, hosts = {};
  rows.forEach(function(r){
    var c = r.getAttribute('data-cat'); if (c) cats[c] = true;
    var h = r.getAttribute('data-host'); if (h) hosts[h] = true;
  });
  var catSel = document.getElementById('catFilter');
  Object.keys(cats).forEach(function(c){
    var opt = document.createElement('option'); opt.value = c; opt.textContent = c;
    catSel.appendChild(opt);
  });
  var hostKeys = Object.keys(hosts);
  var hostSel = document.getElementById('hostFilter');
  if (hostKeys.length > 1) {
    hostSel.style.display = '';
    hostKeys.forEach(function(h){
      var opt = document.createElement('option'); opt.value = h; opt.textContent = h;
      hostSel.appendChild(opt);
    });
  }
  applyLang(currentLang);
})();

function setStatusFilter(mode, btn){
  currentStatus = mode;
  var btns = document.querySelectorAll('.st-btn');
  for (var i = 0; i < btns.length; i++) btns[i].classList.remove('active');
  if (btn) btn.classList.add('active');
  applyFilters();
}

function applyFilters(){
  var kw = (document.getElementById('searchInput').value || '').trim().toLowerCase();
  var cat = document.getElementById('catFilter').value;
  var host = document.getElementById('hostFilter').value;
  var rows = document.querySelectorAll('#reportTable tbody tr');
  var shown = 0;
  for (var i = 0; i < rows.length; i++){
    var r = rows[i];
    var st = r.getAttribute('data-status') || '';
    var rCat = r.getAttribute('data-cat') || '';
    var rHost = r.getAttribute('data-host') || '';
    var okSt = (currentStatus === 'ALL') ||
               (currentStatus === 'FW' && (st === 'FAIL' || st === 'WARN')) ||
               (st === currentStatus);
    var okCat = (!cat || rCat === cat);
    var okHost = (!host || rHost === host);
    var okKw = (!kw || r.textContent.toLowerCase().indexOf(kw) !== -1);
    var show = okSt && okCat && okHost && okKw;
    r.style.display = show ? '' : 'none';
    if (show) shown++;
  }
  var d = I18N[currentLang] || I18N.zh;
  document.getElementById('visibleCount').textContent = d.visPrefix + shown + ' / ' + rows.length + d.visSuffix;
}

function toggleRiskSort(btn){
  var tbody = document.querySelector('#reportTable tbody');
  var rows = Array.prototype.slice.call(tbody.querySelectorAll('tr'));
  var rank = { FAIL: 0, WARN: 1, OK: 2, INFO: 3 };
  var d = I18N[currentLang] || I18N.zh;
  riskSorted = !riskSorted;
  if (riskSorted) {
    rows.sort(function(a, b){
      var ra = rank[a.getAttribute('data-status')]; if (ra === undefined) ra = 9;
      var rb = rank[b.getAttribute('data-status')]; if (rb === undefined) rb = 9;
      if (ra !== rb) return ra - rb;
      return parseInt(a.getAttribute('data-idx'), 10) - parseInt(b.getAttribute('data-idx'), 10);
    });
    btn.classList.add('active');
    btn.textContent = d.btnSortOn;
  } else {
    rows.sort(function(a, b){
      return parseInt(a.getAttribute('data-idx'), 10) - parseInt(b.getAttribute('data-idx'), 10);
    });
    btn.classList.remove('active');
    btn.textContent = d.btnSortOff;
  }
  rows.forEach(function(r){ tbody.appendChild(r); });
}

function copySummary(btn){
  var elId = (currentLang === 'en') ? 'summaryClipboard_en' : 'summaryClipboard_zh';
  var txt = document.getElementById(elId).value;
  var d = I18N[currentLang] || I18N.zh;
  var done = function(){
    btn.classList.add('copied');
    btn.textContent = d.btnCopied;
    setTimeout(function(){ btn.classList.remove('copied'); btn.textContent = (I18N[currentLang] || I18N.zh).btnCopy; }, 2000);
  };
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(txt).then(done).catch(function(){ fallbackCopy(txt, done); });
  } else {
    fallbackCopy(txt, done);
  }
}

function fallbackCopy(txt, cb){
  var ta = document.createElement('textarea');
  ta.value = txt; ta.style.position = 'fixed'; ta.style.opacity = '0';
  document.body.appendChild(ta); ta.select();
  try { document.execCommand('copy'); } catch(e) {}
  document.body.removeChild(ta);
  if (cb) cb();
}
</script>
'@
    $safeLang = if ($DefaultLang -eq 'en') { 'en' } else { 'zh' }
    $scriptJs = $scriptJs.Replace('__DEFAULT_LANG__', $safeLang).Replace('__VER__', $ToolVersion).Replace('__SCORE_ZH__', $scoreLbl).Replace('__SCORE_EN__', $scoreLblEn).Replace('__HOSTCNT__', [string]$hostNames.Count).Replace('__MODCNT__', [string]$LoadedModules.Count).Replace('__TOTAL__', [string]$totalCnt).Replace('__FAIL__', [string]$failCnt).Replace('__FW__', [string]$fwCnt).Replace('__WARN__', [string]$warnCnt).Replace('__OK__', [string]$okCnt)

    $encVer  = [System.Net.WebUtility]::HtmlEncode($ToolVersion)
    $encMode = [System.Net.WebUtility]::HtmlEncode($RunMode)
    $doc = @"
<!DOCTYPE html>
<html lang="zh-Hant">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>SecCheck-Toolkit 資安漏洞檢查報告 (v$encVer)</title>
$css
</head>
<body>
<div class="container">
  <div class="header">
    <div>
      <h1 data-i18n="title">SecCheck-Toolkit 資安漏洞檢查報告 (v$encVer)</h1>
      <div class="sub">
        <span><span data-i18n="lblTime">產生時間：</span>$nowStr</span>
        <span><span data-i18n="lblMode">執行模式：</span>$encMode</span>
        <span><span data-i18n="lblPatch">更新基準日：</span>$($PatchDate.ToString('yyyy-MM-dd'))</span>
        <span><span data-i18n="lblSince">異動基準日：</span>$($Since.ToString('yyyy-MM-dd'))</span>
        <span><span data-i18n="lblDays">紀錄天數：</span>$LogDays<span data-i18n="daysUnit"> 天</span></span>
      </div>
    </div>
    <div class="header-actions">
      <button type="button" class="btn-top" data-i18n="btnLang" onclick="toggleLang()">🌐 English</button>
      <button type="button" class="btn-top" data-i18n="btnCopy" onclick="copySummary(this)">複製回報摘要</button>
      <button type="button" class="btn-top" data-i18n="btnPrint" onclick="window.print()">列印 / 匯出 PDF</button>
    </div>
  </div>

  <div class="kpi-grid">
    <div class="kpi $scoreCls"><div class="label" data-i18n="kpiScore">安全健康評分</div><div class="num">$score <span style="font-size:14px;font-weight:600">/ 100</span></div><div class="hint" data-i18n="kpiScoreHint">整體評估：$scoreLbl</div></div>
    <div class="kpi crit"><div class="label" data-i18n="kpiFail">FAIL 嚴重異常</div><div class="num">$failCnt</div><div class="hint" data-i18n="kpiFailHint">建議優先立即處置</div></div>
    <div class="kpi warn"><div class="label" data-i18n="kpiWarn">WARN 警告複查</div><div class="num">$warnCnt</div><div class="hint" data-i18n="kpiWarnHint">建議人工核對強化</div></div>
    <div class="kpi ok"><div class="label" data-i18n="kpiOk">OK 通過項目</div><div class="num">$okCnt</div><div class="hint" data-i18n="kpiOkHint">符合安全基準</div></div>
    <div class="kpi info"><div class="label" data-i18n="kpiTotal">掃描檢查總數</div><div class="num">$totalCnt</div><div class="hint" data-i18n="kpiTotalHint">涵蓋 $($hostNames.Count) 台主機</div></div>
  </div>

  <details class="mod-wrap">
    <summary data-i18n="modSummary">已載入 $($LoadedModules.Count) 個檢查模組（點擊展開清單）</summary>
    <div class="mod-badges">$modBadgesHtml</div>
  </details>

  $actionCardsHtml

  <div class="panel">
    <div class="toolbar">
      <div class="tool-group">
        <button type="button" class="st-btn active" data-i18n="btnAll" onclick="setStatusFilter('ALL',this)">全部 ($totalCnt)</button>
        <button type="button" class="st-btn" data-i18n="btnFail" onclick="setStatusFilter('FAIL',this)">僅看 FAIL ($failCnt)</button>
        <button type="button" class="st-btn" data-i18n="btnFw" onclick="setStatusFilter('FW',this)">FAIL + WARN ($fwCnt)</button>
        <button type="button" class="st-btn" data-i18n="btnWarn" onclick="setStatusFilter('WARN',this)">僅看 WARN ($warnCnt)</button>
        <button type="button" class="st-btn" data-i18n="btnOk" onclick="setStatusFilter('OK',this)">僅看 OK ($okCnt)</button>
        <button type="button" id="riskSortBtn" onclick="toggleRiskSort(this)">依風險置頂排序</button>
      </div>
      <div class="tool-group">
        <select id="hostFilter" style="display:none" onchange="applyFilters()"><option value="" data-i18n="optAllHosts">全部主機</option></select>
        <select id="catFilter" onchange="applyFilters()"><option value="" data-i18n="optAllCats">全部分類</option></select>
        <input type="search" id="searchInput" data-i18n-ph="searchPh" placeholder="搜尋關鍵字（CVE / KB / IIS / RDP...）" oninput="applyFilters()">
        <span class="count-tag" id="visibleCount"></span>
      </div>
    </div>
    <div class="table-wrap">
      <table id="reportTable">
        <thead>
          <tr><th data-i18n="thHost">主機</th><th data-i18n="thCat">分類</th><th data-i18n="thItem">檢查項目</th><th data-i18n="thVal">偵測結果</th><th data-i18n="thStatus">狀態</th><th data-i18n="thNote">說明與處置建議</th></tr>
        </thead>
        <tbody>
$($sbRows.ToString())
        </tbody>
      </table>
    </div>
  </div>

  $guide
  <textarea id="summaryClipboard_zh" style="display:none">$clipTextEnc</textarea>
  <textarea id="summaryClipboard_en" style="display:none">$clipEnEnc</textarea>
</div>
$scriptJs
</body>
</html>
"@

    [System.IO.File]::WriteAllText($html, $doc, (New-Object System.Text.UTF8Encoding($true)))

    Write-Host ''
    Write-Host '報告已輸出：' -ForegroundColor Cyan
    Write-Host "  $csv"
    Write-Host "  $html"

    return [pscustomobject]@{
        CsvPath  = $csv
        HtmlPath = $html
    }
}
