<#
函式庫名稱：資安檢查報告產生器
功能說明：提供每台主機的綜合風險判定（支援中英雙語）、主控台彩色輸出，
         以及 CSV 與 100% 雙語切換現代化儀表板 HTML 報告匯出功能。
#>

function Get-HostSummary {
    <#
    說明：依據單一主機的所有檢查結果，自動計算最高風險等級並同步產生繁體中文與英文行動建議清單。
    #>
    param(
        [string]$HostName,
        [object[]]$Rows
    )

    $actions    = New-Object System.Collections.Generic.List[string]
    $actionsEn  = New-Object System.Collections.Generic.List[string]
    $level      = 'OK'
    $headline   = '已修補且未發現異常 — 維持定期監控即可'
    $headlineEn = 'Patched & No Anomalies Detected — Continue Routine Monitoring'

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
    $noIisLog   = @($Rows | Where-Object { $_.Category -eq 'Log' -and $_.Item -like 'IIS 請求總數*' -and $_.Value -eq '0' -and $_.Status -eq 'WARN' })
    $remoteFail = @($Rows | Where-Object { $_.Category -eq 'Remote' -and $_.Status -eq 'FAIL' })

    $knownFailCats = @('IOC', 'w3wp 子程序', 'OS', 'Patch', 'RequestFiltering', 'Remote')
    $otherFail     = @($Rows | Where-Object { $_.Status -eq 'FAIL' -and $_.Category -notin $knownFailCats })
    $knownWarnCats = @('Patch', 'WebShell', 'machineKey', 'w3wp 子程序', 'Log', '.NET', 'ASP.NET 元件', 'URL Rewrite', 'Firewall', 'Hardening')
    $otherWarn     = @($Rows | Where-Object { $_.Status -eq 'WARN' -and $_.Category -notin $knownWarnCats })

    if ($remoteFail.Count -gt 0) {
        $level      = 'CRIT'
        $headline   = '無法連線至目標主機 — 請改於本機執行或確認 WinRM 權限'
        $headlineEn = 'Unable to Connect to Target Host — Run Locally or Verify WinRM Permissions'
        $actions.Add("WinRM 連線失敗：$($remoteFail[0].Note)")
        $actionsEn.Add("WinRM connection failed: $($remoteFail[0].Note)")
    } elseif ($iocFail.Count -gt 0) {
        $level      = 'CRIT'
        $headline   = '緊急：疑似已遭入侵！切勿重開機，請立即隔離並保全證據'
        $headlineEn = 'CRITICAL: Suspected Compromise! Do NOT Reboot — Isolate & Preserve Evidence Immediately'
        $actions.Add('【最高優先】切勿重開機或刪除檔案！立即斷網隔離主機（或封鎖 80/443），保全 IIS 日誌、C:\Windows\Temp\kem_*.txt、Security 事件與記憶體。')
        $actionsEn.Add('[URGENT] Do NOT reboot or delete files! Isolate the host immediately (or block ports 80/443), and preserve IIS logs, C:\Windows\Temp\kem_*.txt, Security event logs, and memory dump.')
    }

    if ($osFail.Count -gt 0) {
        if ($level -ne 'CRIT') {
            $level      = 'CRIT'
            $headline   = '極高風險：作業系統已無官方修補，請立即隔離或移入內網'
            $headlineEn = 'CRITICAL RISK: End-of-Life OS with No Official Patches — Isolate Immediately'
        }
        $actions.Add('作業系統為 Server 2012/2012R2 或更舊版本（無官方安全修補），請立即隔離對外存取、前端套用 WAF 規則並規劃升級。')
        $actionsEn.Add('Operating System is Server 2012/2012 R2 or older (no official security updates). Isolate from public networks, enforce WAF rules, and plan an OS upgrade.')
    }

    if ($rebootFail.Count -gt 0) {
        if ($level -eq 'OK') {
            $level      = 'HIGH'
            $headline   = '高風險：更新已安裝但尚未重新開機，修補目前尚未生效！'
            $headlineEn = 'HIGH RISK: Security Updates Installed but Pending Reboot — Patches Not Yet Active!'
        }
        $actions.Add('【立即執行】已偵測到近期安裝安全更新，但系統處於「待重新開機」狀態。確認 EDR / WAF 無異常告警後，請儘速安排重開機讓修補生效。')
        $actionsEn.Add('[ACTION REQUIRED] Recent security updates were detected, but the system is pending a reboot. After verifying no EDR/WAF alerts, reboot as soon as possible to activate the patches.')
    } elseif ($patchFail.Count -gt 0) {
        if ($level -eq 'OK') {
            $level      = 'HIGH'
            $headline   = '高風險：尚未安裝目標安全更新，請儘速修補並重開機'
            $headlineEn = 'HIGH RISK: Required Security Updates Missing — Patch & Reboot Immediately'
        }
        $missItems = ($patchFail | ForEach-Object { $_.Item }) -join '、'
        $actions.Add("【立即執行】尚未偵測到修補（$missItems）。請依本機 OS 版本安裝對應 .NET Framework 安全更新與 Windows 累積更新，完成後重新開機。")
        $actionsEn.Add("[ACTION REQUIRED] Missing security updates detected ($($patchFail.Count) item(s)). Install the corresponding .NET Framework security updates and Windows cumulative updates per MSRC, then reboot.")
    } elseif ($patchWarn.Count -gt 0) {
        if ($level -eq 'OK') {
            $level      = 'WARN'
            $headline   = '需人工確認：偵測到手動更新或舊月份更新，請核對目標 KB'
            $headlineEn = 'MANUAL REVIEW: Manual HotFix or Older Patch Detected — Verify Required KBs'
        }
        $actions.Add('請核對已安裝 HotFix 是否同時包含本機 OS 對應的 .NET 安全更新與 Windows 累積更新，確認後重跑腳本複查。')
        $actionsEn.Add('Verify whether the installed HotFixes include both the .NET Framework security update and Windows cumulative update for this OS version, then re-run the check.')
    } elseif ($rebootWarn.Count -gt 0) {
        if ($level -eq 'OK') {
            $level      = 'WARN'
            $headline   = '提醒：系統有待重新開機旗標，請確認更新已生效'
            $headlineEn = 'NOTICE: System Pending Reboot Flag Detected — Confirm Updates Are Active'
        }
        $actions.Add('系統處於「待重新開機」狀態，建議擇時重新開機以確保所有系統更新生效。')
        $actionsEn.Add('The system has a pending reboot flag. Schedule a reboot to ensure all system updates take effect.')
    }

    if ($otherFail.Count -gt 0) {
        if ($level -in 'OK', 'WARN') {
            $level      = 'HIGH'
            $headline   = "高風險：偵測到 $($otherFail.Count) 項其他漏洞或設定高風險異常"
            $headlineEn = "HIGH RISK: $($otherFail.Count) Additional Critical Vulnerability or Misconfiguration Detected"
        }
        $otherNames = ($otherFail | ForEach-Object { "[$($_.Category)] $($_.Item)" } | Select-Object -First 5) -join '、'
        $actions.Add("【立即處理】其他檢查模組回報高風險項目：$otherNames，請參閱下方明細表並依建議修補。")
        $actionsEn.Add("[IMMEDIATE ACTION] Additional high-risk findings reported ($($otherFail.Count) item(s)). Review the FAIL items in the table below and apply remediation.")
    }

    if ($rfFail.Count -gt 0) {
        if ($level -eq 'OK') {
            $level      = 'WARN'
            $headline   = '中度風險：線上站台設定較寬鬆，建議調整 IIS 過濾設定'
            $headlineEn = 'MEDIUM RISK: Permissive IIS Request Filtering Settings Detected'
        }
        $sites = ($rfFail | ForEach-Object { $_.Item -replace '\s*allowDoubleEscaping$', '' }) -join '、'
        $actions.Add("【建議調整】線上站台 $sites 開啟了 allowDoubleEscaping=True（允許雙重編碼穿透），請與開發團隊評估於測試環境改為 False。")
        $actionsEn.Add("[RECOMMENDED] Active IIS site(s) ($sites) have allowDoubleEscaping=True enabled. Coordinate with developers to set it to False after testing.")
    }

    if ($wsWarn.Count -gt 0) {
        $actions.Add("【人工複查】站台目錄近來有 $($wsWarn.Count) 個新增／修改的可執行網頁檔，請核對是否為正常部署作業。")
        $actionsEn.Add("[MANUAL REVIEW] $($wsWarn.Count) recently created/modified executable web file(s) found under IIS site directories. Verify if they belong to authorized deployments.")
    }

    if ($no4688.Count -gt 0 -or $noIisLog.Count -gt 0) {
        $gaps   = @()
        $gapsEn = @()
        if ($no4688.Count -gt 0)   { $gaps += '未啟用 Security 4688 程序建立稽核'; $gapsEn += 'Security 4688 process creation auditing disabled' }
        if ($noIisLog.Count -gt 0) { $gaps += '近期間 IIS 存取日誌為 0';             $gapsEn += 'Zero recent IIS access logs' }
        $actions.Add("【回溯提醒】本機缺少歷史證據（$($gaps -join '、')），請同步向 EDR 中控台與前端 WAF 確認近期是否有異常告警。")
        $actionsEn.Add("[FORENSIC GAP] Missing historical telemetry ($($gapsEn -join '; ')). Check EDR console and WAF logs for recent suspicious alerts.")
    }

    if ($mkWarn.Count -gt 0) {
        $actions.Add('【善後強化】偵測到 web.config 明確寫死 machineKey，完成修補並確認無入侵後建議更換新金鑰（多節點須同步）。')
        $actionsEn.Add('[HARDENING] Explicit machineKey found in web.config. Rotate keys across all cluster nodes after patching and confirming no compromise.')
    }

    if ($otherWarn.Count -gt 0) {
        if ($level -eq 'OK') {
            $level      = 'WARN'
            $headline   = "需人工複查：偵測到 $($otherWarn.Count) 項安全提醒或建議強化項目"
            $headlineEn = "REVIEW NEEDED: $($otherWarn.Count) Security Warning(s) or Hardening Recommendations"
        }
        $owNames = ($otherWarn | ForEach-Object { "[$($_.Category)] $($_.Item)" } | Select-Object -First 5) -join '、'
        $actions.Add("【安全提醒】其他檢查模組回報提醒項目：$owNames，請參閱明細表評估修補或強化。")
        $actionsEn.Add("[SECURITY NOTICE] $($otherWarn.Count) warning item(s) reported by additional modules. Review the WARN rows in the table below.")
    }

    if ($actions.Count -eq 0) {
        $actions.Add('本機安全修補與關鍵安全項目皆正常，未發現入侵跡象，維持例行監控即可。')
        $actionsEn.Add('Security patches and baseline controls look healthy with no indicators of compromise detected. Continue routine monitoring.')
    }

    return [pscustomobject]@{
        Computer   = $HostName
        Level      = $level
        Headline   = $headline
        HeadlineEn = $headlineEn
        Actions    = $actions
        ActionsEn  = $actionsEn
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
    說明：將檢查結果匯出為 UTF-8 編碼的 CSV 與 100% 雙語切換現代化儀表板 HTML 報告檔案。
    #>
    param(
        [object[]]$Results,
        [object[]]$Summaries,
        [string]$OutputDir,
        [datetime]$PatchDate,
        [datetime]$Since,
        [int]$LogDays,
        [string]$ToolVersion = '2.4.0',
        [string]$RunMode = '未知',
        [object[]]$LoadedModules = @(),
        [string]$DefaultLang = 'zh'
    )

    if (-not (Test-Path $OutputDir)) {
        New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
    }

    $stamp  = Get-Date -Format 'yyyyMMdd_HHmm'
    $nowStr = Get-Date -Format 'yyyy-MM-dd HH:mm'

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

    $totalCnt   = $Results.Count
    $failCnt    = @($Results | Where-Object Status -eq 'FAIL').Count
    $warnCnt    = @($Results | Where-Object Status -eq 'WARN').Count
    $okCnt      = @($Results | Where-Object Status -eq 'OK').Count
    $fwCnt      = $failCnt + $warnCnt
    $score      = [math]::Max(0, [math]::Min(100, 100 - ($failCnt * 20) - ($warnCnt * 5)))
    $scoreCls   = if ($failCnt -gt 0 -or $score -lt 60) { 'crit' } elseif ($warnCnt -gt 0 -or $score -lt 85) { 'warn' } else { 'ok' }
    $scoreLbl   = if ($failCnt -gt 0) { '高風險' } elseif ($warnCnt -gt 0) { '需複查' } else { '良好' }
    $scoreLblEn = if ($failCnt -gt 0) { 'High Risk' } elseif ($warnCnt -gt 0) { 'Review Needed' } else { 'Good' }
    $runModeEn  = if ($RunMode -match '線上') { 'Online GitHub Mode' } else { 'Offline Local Mode' }

    # 組合繁體中文與純英文兩份回報摘要
    $clipLines = New-Object System.Collections.Generic.List[string]
    $clipLines.Add("【SecCheck-Toolkit 資安檢查摘要】(v$ToolVersion)")
    $clipLines.Add("掃描時間：$nowStr | 模式：$RunMode")
    $clipLines.Add("整體統計：健康評分 $score 分（$scoreLbl）｜FAIL $failCnt / WARN $warnCnt / OK $okCnt / 總計 $totalCnt 項")
    foreach ($s in $Summaries) {
        $clipLines.Add("")
        $clipLines.Add("■ 主機：$($s.Computer) — $($s.Headline)")
        $i = 1
        foreach ($a in $s.Actions) { $clipLines.Add("  $i. $a"); $i++ }
    }
    $clipTextEnc = [System.Net.WebUtility]::HtmlEncode(($clipLines -join "`n"))

    $clipEnLines = New-Object System.Collections.Generic.List[string]
    $clipEnLines.Add("[SecCheck-Toolkit Security Audit Summary] (v$ToolVersion)")
    $clipEnLines.Add("Scan Time: $nowStr | Mode: $runModeEn")
    $clipEnLines.Add("Summary: Health Score $score/100 ($scoreLblEn) | FAIL $failCnt / WARN $warnCnt / OK $okCnt / Total $totalCnt")
    foreach ($s in $Summaries) {
        $clipEnLines.Add("")
        $clipEnLines.Add("* Host: $($s.Computer) ($($s.Level)) — $($s.HeadlineEn)")
        $i = 1
        foreach ($a in $s.ActionsEn) { $clipEnLines.Add("  $i. $a"); $i++ }
    }
    $clipEnEnc = [System.Net.WebUtility]::HtmlEncode(($clipEnLines -join "`n"))

    $css = @'
<style>
:root{
  --bg:#fafafa;--surface:#ffffff;--surface-subtle:#f4f4f5;--ink:#09090b;--ink-2:#3f3f46;--muted:#71717a;
  --border:#e4e4e7;--border-strong:#d4d4d8;
  --red:#b91c1c;--red-dot:#dc2626;--red-bg:#fef2f2;--red-bd:#fecaca;
  --amber:#b45309;--amber-dot:#d97706;--amber-bg:#fffbeb;--amber-bd:#fde68a;
  --green:#15803d;--green-dot:#16a34a;--green-bg:#f0fdf4;--green-bd:#bbf7d0;
  --info:#52525b;--info-dot:#a1a1aa;--info-bg:#f4f4f5;--info-bd:#e4e4e7;
  --mono:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,"Liberation Mono",monospace;
}
*{box-sizing:border-box}
html{-webkit-font-smoothing:antialiased;-moz-osx-font-smoothing:grayscale}
body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","Microsoft JhengHei",sans-serif;font-size:13.5px;margin:0;padding:28px 24px 48px;background:var(--bg);color:var(--ink);line-height:1.55}
.container{max-width:1380px;margin:0 auto}

/* 頁首：克制編輯風格表頭（無漸層橫幅） */
.header{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:flex-end;gap:16px;padding-bottom:20px;border-bottom:1px solid var(--border)}
.brand-kicker{font-family:var(--mono);font-size:11.5px;font-weight:600;letter-spacing:.06em;text-transform:uppercase;color:var(--muted);margin-bottom:4px}
.header h1{margin:0;font-size:22px;font-weight:700;letter-spacing:-.02em;color:var(--ink);text-wrap:balance}
.header .sub{margin-top:8px;font-size:12.5px;color:var(--muted);display:flex;flex-wrap:wrap;gap:6px 16px;font-variant-numeric:tabular-nums}
.header-actions{display:flex;gap:8px;flex-wrap:wrap}
.btn-top{border:1px solid var(--border-strong);background:var(--surface);color:var(--ink-2);padding:7px 13px;border-radius:6px;cursor:pointer;font-family:inherit;font-size:12.5px;font-weight:600;box-shadow:0 1px 2px rgba(0,0,0,.03);transition-property:background-color,border-color,color,transform;transition-duration:150ms;transition-timing-function:ease-out}
.btn-top:hover{background:var(--surface-subtle);border-color:#a1a1aa;color:var(--ink)}
.btn-top:active{transform:scale(.98)}
.btn-top.copied{background:var(--ink);border-color:var(--ink);color:#fff}

/* 數據摘要條：一體式 1px 分隔線，無彩色粗條與浮誇陰影 */
.kpi-grid{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));margin-top:20px;background:var(--surface);border:1px solid var(--border);border-radius:8px;overflow:hidden;box-shadow:0 1px 2px rgba(0,0,0,.02)}
.kpi{padding:16px 20px;border-right:1px solid var(--border)}
.kpi:last-child{border-right:none}
.kpi .label{font-size:12px;color:var(--muted);font-weight:500}
.kpi .num{font-size:26px;font-weight:700;margin-top:4px;line-height:1.15;letter-spacing:-.02em;font-variant-numeric:tabular-nums;color:var(--ink)}
.kpi.crit .num{color:var(--red)}.kpi.warn .num{color:var(--amber)}.kpi.ok .num{color:var(--green)}
.kpi .hint{font-size:11.5px;color:var(--muted);margin-top:4px}
@media(max-width:860px){.kpi-grid{grid-template-columns:repeat(2,minmax(0,1fr))}.kpi{border-bottom:1px solid var(--border)}}

/* 極簡底線分頁列 */
.tabs{display:flex;gap:24px;margin-top:22px;border-bottom:1px solid var(--border)}
.tab-btn{padding:10px 2px;border:none;border-bottom:2px solid transparent;background:transparent;color:var(--muted);cursor:pointer;font-family:inherit;font-size:13.5px;font-weight:600;margin-bottom:-1px;transition-property:color,border-color;transition-duration:150ms;transition-timing-function:ease-out}
.tab-btn:hover{color:var(--ink)}
.tab-btn.active{color:var(--ink);border-bottom-color:var(--ink)}
.tab-pane{display:none}
.tab-pane.active{display:block}

/* 稽核結論 Callout */
.action-card{margin-top:18px;padding:14px 18px;border-radius:8px;border:1px solid var(--border);border-left:3px solid var(--green-dot);background:var(--surface)}
.action-card.CRIT{border-color:var(--red-bd);border-left-color:var(--red-dot);background:#fffafa}
.action-card.HIGH{border-color:#fed7aa;border-left-color:#ea580c;background:#fffcf9}
.action-card.WARN{border-color:var(--amber-bd);border-left-color:var(--amber-dot);background:#fffdf7}
.action-card h3{margin:0 0 6px 0;font-size:14px;font-weight:700;color:var(--ink);text-wrap:balance}
.action-card ol{margin:6px 0 0 18px;padding:0;color:var(--ink-2)}
.action-card li{margin-bottom:4px;text-wrap:pretty}

/* 主表格容器與篩選工具列 */
.panel{margin-top:16px;background:var(--surface);border:1px solid var(--border);border-radius:8px;overflow:hidden;box-shadow:0 1px 2px rgba(0,0,0,.02)}
.toolbar{padding:10px 14px;border-bottom:1px solid var(--border);background:var(--surface);display:flex;flex-wrap:wrap;gap:8px;align-items:center;justify-content:space-between}
.tool-group{display:flex;flex-wrap:wrap;gap:6px;align-items:center}
.toolbar button{padding:5px 10px;border:1px solid var(--border);border-radius:6px;background:var(--surface);color:var(--ink-2);cursor:pointer;font-family:inherit;font-size:12px;font-weight:600;font-variant-numeric:tabular-nums;transition-property:background-color,border-color,color,transform;transition-duration:140ms;transition-timing-function:ease-out}
.toolbar button:hover{background:var(--surface-subtle);border-color:var(--border-strong);color:var(--ink)}
.toolbar button:active{transform:scale(.98)}
.toolbar button.active{background:var(--ink);color:#fff;border-color:var(--ink)}
.toolbar input[type="search"],.toolbar select{padding:5px 10px;border:1px solid var(--border);border-radius:6px;font-family:inherit;font-size:12.5px;background:var(--surface);color:var(--ink);transition-property:border-color;transition-duration:140ms}
.toolbar input[type="search"]:focus,.toolbar select:focus{outline:none;border-color:#71717a}
.toolbar input[type="search"]{min-width:220px}
.count-tag{font-size:12px;color:var(--muted);font-variant-numeric:tabular-nums;margin-left:4px}

.table-wrap{overflow-x:auto}
table{border-collapse:collapse;width:100%;font-size:13px}
thead th{background:var(--surface-subtle);color:var(--ink-2);text-align:left;padding:9px 12px;border-bottom:1px solid var(--border);position:sticky;top:0;z-index:2;font-size:12px;font-weight:600;letter-spacing:.01em;white-space:nowrap}
tbody td{border-bottom:1px solid #f1f1f3;padding:9px 12px;vertical-align:top;word-break:break-word;font-variant-numeric:tabular-nums}
tbody tr:last-child td{border-bottom:none}
tbody tr:hover{background:#f9f9fb}
td.col-host{white-space:nowrap;font-family:var(--mono);font-size:12px;font-weight:600;color:var(--ink)}
td.col-cat{white-space:nowrap;color:var(--ink-2);font-weight:600;font-size:12.5px}
td.col-item{min-width:170px;color:var(--ink)}
td.col-val{max-width:460px;color:var(--ink-2)}
td.col-status{white-space:nowrap;text-align:left}
td.col-note{color:var(--muted);min-width:200px;text-wrap:pretty}

/* 精緻微圓點 + 等寬狀態標籤 */
.badge{display:inline-flex;align-items:center;gap:5px;padding:2px 8px;border-radius:5px;font-family:var(--mono);font-size:11px;font-weight:700;letter-spacing:.03em;border:1px solid transparent}
.badge::before{content:"";width:6px;height:6px;border-radius:50%;flex-shrink:0}
.badge.FAIL{background:var(--red-bg);color:var(--red);border-color:var(--red-bd)}.badge.FAIL::before{background:var(--red-dot)}
.badge.WARN{background:var(--amber-bg);color:var(--amber);border-color:var(--amber-bd)}.badge.WARN::before{background:var(--amber-dot)}
.badge.OK{background:var(--green-bg);color:var(--green);border-color:var(--green-bd)}.badge.OK::before{background:var(--green-dot)}
.badge.INFO{background:var(--info-bg);color:var(--info);border-color:var(--info-bd)}.badge.INFO::before{background:var(--info-dot)}

/* 分頁 2：CVE 與資安事件總覽（專業白皮書卡片，無彩頂粗條） */
.advisory-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(440px,1fr));gap:14px;margin-top:18px}
.adv-card{background:var(--surface);border:1px solid var(--border);border-radius:8px;padding:18px 20px;display:flex;flex-direction:column;gap:8px;box-shadow:0 1px 2px rgba(0,0,0,.02)}
.adv-head{display:flex;justify-content:space-between;align-items:flex-start;gap:10px;flex-wrap:wrap}
.adv-title{margin:0;font-size:14.5px;font-weight:700;color:var(--ink);letter-spacing:-.01em;text-wrap:balance}
.adv-tags{display:flex;flex-wrap:wrap;gap:6px;align-items:center}
.adv-pill{display:inline-block;padding:2px 7px;border-radius:4px;font-family:var(--mono);font-size:11px;font-weight:600}
.adv-pill.sev-CRITICAL{background:var(--red-bg);color:var(--red);border:1px solid var(--red-bd)}
.adv-pill.sev-HIGH{background:#fff7ed;color:#c2410c;border:1px solid #fed7aa}
.adv-pill.sev-BASELINE{background:var(--surface-subtle);color:var(--ink-2);border:1px solid var(--border)}
.adv-pill.kev{background:var(--red);color:#fff}
.adv-pill.date{background:var(--surface);color:var(--muted);border:1px solid var(--border)}
.adv-pill.cve{background:var(--surface-subtle);color:var(--ink);border:1px solid var(--border-strong)}
.adv-sec{font-size:13px;color:var(--ink-2);line-height:1.6;text-wrap:pretty}
.adv-sec b{color:var(--ink);font-weight:600}
.adv-incident{background:var(--bg);border-left:2px solid var(--border-strong);padding:8px 12px;border-radius:0 4px 4px 0;font-size:12.5px;color:var(--ink-2);text-wrap:pretty}
.adv-card.CRITICAL .adv-incident{background:#fffafa;border-left-color:var(--red-dot);color:#7f1d1d}

/* 收合式參考指引 */
details.guide-wrap{margin-top:18px;background:var(--surface);border:1px solid var(--border);border-radius:8px;overflow:hidden}
details.guide-wrap summary{cursor:pointer;font-weight:600;font-size:13px;color:var(--ink-2);padding:11px 16px;background:var(--surface-subtle);user-select:none}
details.guide-wrap summary:hover{color:var(--ink)}
.guide{padding:18px 22px}
.guide h3{margin:0 0 12px 0;font-size:15px;color:var(--ink);border-bottom:1px solid var(--border);padding-bottom:8px}
.guide h4{margin:16px 0 6px 0;font-size:13.5px;color:var(--ink)}
.guide ul,.guide ol{margin:4px 0 8px 20px;padding:0;color:var(--ink-2)}
.guide li{margin-bottom:4px}
.guide code{background:var(--surface-subtle);border:1px solid var(--border);padding:1px 5px;border-radius:4px;font-family:var(--mono);font-size:12px;color:var(--ink)}
.tag-red{display:inline-block;padding:1px 6px;border-radius:4px;background:var(--red-bg);color:var(--red);font-family:var(--mono);font-weight:700;font-size:11px}
.tag-yel{display:inline-block;padding:1px 6px;border-radius:4px;background:var(--amber-bg);color:var(--amber);font-family:var(--mono);font-weight:700;font-size:11px}

.lang-en{display:none}
body.is-en .lang-zh{display:none}
body.is-en .lang-en{display:block}
body.is-en span.lang-en{display:inline}
@media print{
  body{background:#fff;padding:0;font-size:11.5px}
  .header-actions,.toolbar,.tabs{display:none!important}
  .tab-pane{display:block!important}
  .kpi,.action-card,.badge,.adv-card,.adv-pill{-webkit-print-color-adjust:exact;print-color-adjust:exact}
  .panel{box-shadow:none;border:1px solid #d4d4d8}
  tr,.adv-card{page-break-inside:avoid}
}
</style>
'@

    # 建立「涵蓋漏洞與資安事件總覽（分頁 2）」雙語卡片 HTML（自動依發布日期由新到舊排序，常駐基線置後）
    $sevRank = @{ 'CRITICAL' = 3; 'HIGH' = 2; 'BASELINE' = 1 }
    $sortedModules = @($LoadedModules | Sort-Object -Descending -Property @(
        {
            $rel = if ($_ -isnot [string] -and $_.releasedAt) { [string]$_.releasedAt } else { '' }
            if ($rel -match '^(\d{4})-(\d{2})-(\d{2})$') { [int]("$($Matches[1])$($Matches[2])$($Matches[3])") }
            elseif ($rel -match '^(\d{4})-(\d{2})$')     { [int]("$($Matches[1])$($Matches[2])00") }
            else                                         { 0 }
        },
        { if ($_ -isnot [string] -and $_.kev -eq $true) { 1 } else { 0 } },
        { if ($_ -isnot [string] -and $_.severity -and $sevRank.ContainsKey([string]$_.severity)) { $sevRank[[string]$_.severity] } else { 0 } }
    ))
    $sbAdv = New-Object System.Text.StringBuilder
    foreach ($m in $sortedModules) {
        if ($m -is [string]) {
            $mNameZh = [System.Net.WebUtility]::HtmlEncode($m)
            $mNameEn = $mNameZh
            $mSev    = 'BASELINE'
            $mRelZh  = '常駐檢查'
            $mRelEn  = 'Baseline'
            $mKev    = $false
            $mCves   = @()
            $mSumZh  = '系統安全檢查模組。'
            $mSumEn  = 'System security audit module.'
            $mIncZh  = ''
            $mIncEn  = ''
        } else {
            $mNameZh = [System.Net.WebUtility]::HtmlEncode([string]$m.name)
            $mNameEn = if ($m.nameEn) { [System.Net.WebUtility]::HtmlEncode([string]$m.nameEn) } else { $mNameZh }
            $mSev    = if ($m.severity) { [string]$m.severity } else { 'BASELINE' }
            $mRelRaw = if ($m.releasedAt) { [string]$m.releasedAt } else { '常駐基線' }
            $mRelZh  = [System.Net.WebUtility]::HtmlEncode($mRelRaw)
            $mRelEn  = if ($mRelRaw -eq '常駐基線') { 'Baseline' } else { $mRelZh }
            $mKev    = ($m.kev -eq $true)
            $mCves   = if ($m.cves) { @($m.cves) } else { @() }
            $mSumZh  = [System.Net.WebUtility]::HtmlEncode([string]$m.summaryZh)
            $mSumEn  = [System.Net.WebUtility]::HtmlEncode([string]$m.summaryEn)
            $mIncZh  = [System.Net.WebUtility]::HtmlEncode([string]$m.incidentZh)
            $mIncEn  = [System.Net.WebUtility]::HtmlEncode([string]$m.incidentEn)
        }
        $cveTags = ($mCves | ForEach-Object { "<span class='adv-pill cve'>$([System.Net.WebUtility]::HtmlEncode([string]$_))</span>" }) -join ''
        $kevTagZh = if ($mKev) { "<span class='adv-pill kev'>CISA KEV 積極利用中</span>" } else { '' }
        $kevTagEn = if ($mKev) { "<span class='adv-pill kev'>CISA KEV Exploited</span>" } else { '' }
        $incZhHtml = if ($mIncZh) { "<div class='adv-incident'><b>資安事件背景：</b>$mIncZh</div>" } else { '' }
        $incEnHtml = if ($mIncEn) { "<div class='adv-incident'><b>Incident Context:</b> $mIncEn</div>" } else { '' }

        [void]$sbAdv.AppendLine(@"
      <div class="adv-card $mSev">
        <div class="lang-zh">
          <div class="adv-head">
            <h3 class="adv-title">$mNameZh</h3>
            <div class="adv-tags"><span class="adv-pill sev-$mSev">$mSev</span>$kevTagZh<span class="adv-pill date">發布：$mRelZh</span></div>
          </div>
          $(if ($cveTags) { "<div class='adv-tags' style='margin-top:6px'>$cveTags</div>" })
          <div class="adv-sec" style="margin-top:8px"><b>主要問題與檢查範圍：</b>$mSumZh</div>
          $incZhHtml
        </div>
        <div class="lang-en">
          <div class="adv-head">
            <h3 class="adv-title">$mNameEn</h3>
            <div class="adv-tags"><span class="adv-pill sev-$mSev">$mSev</span>$kevTagEn<span class="adv-pill date">Released: $mRelEn</span></div>
          </div>
          $(if ($cveTags) { "<div class='adv-tags' style='margin-top:6px'>$cveTags</div>" })
          <div class="adv-sec" style="margin-top:8px"><b>Core Issue &amp; Scope:</b> $mSumEn</div>
          $incEnHtml
        </div>
      </div>
"@)
    }
    $advisoryCardsHtml = $sbAdv.ToString()

    # 雙語行動建議卡片（切換語系時完整無縫切換）
    $actionCardsHtml = ($Summaries | ForEach-Object {
        $encHost   = [System.Net.WebUtility]::HtmlEncode($_.Computer)
        $encHeadZh = [System.Net.WebUtility]::HtmlEncode($_.Headline)
        $encHeadEn = [System.Net.WebUtility]::HtmlEncode($_.HeadlineEn)
        $lisZh = ($_.Actions   | ForEach-Object { "<li>$([System.Net.WebUtility]::HtmlEncode($_))</li>" }) -join ''
        $lisEn = ($_.ActionsEn | ForEach-Object { "<li>$([System.Net.WebUtility]::HtmlEncode($_))</li>" }) -join ''
        "<div class='action-card $($_.Level)'><div class='lang-zh'><h3>$encHost — $encHeadZh</h3><ol>$lisZh</ol></div><div class='lang-en'><h3>$encHost — $encHeadEn</h3><ol>$lisEn</ol></div></div>"
    }) -join ''

    # 手動組裝結構化表格列（中文表頭、主機不折行、多筆清單自動斷行、Status 膠囊標籤、加上 tr-cell 支援完整英語化）
    $sbRows = New-Object System.Text.StringBuilder
    $rowIdx = 0
    foreach ($r in $Results) {
        $rowIdx++
        $h = [System.Net.WebUtility]::HtmlEncode([string]$r.Computer)
        $c = [System.Net.WebUtility]::HtmlEncode([string]$r.Category)
        $i = [System.Net.WebUtility]::HtmlEncode([string]$r.Item)
        $vRaw = [System.Net.WebUtility]::HtmlEncode([string]$r.Value)
        $v = $vRaw -replace '\s*;\s*', '<br/>'
        $v = $v -replace '(共\s*\d+\s*[個份筆項][^：]*：)', '$1<br/>'
        $v = $v -replace '(HotFix：)', '$1<br/>'
        $v = $v -replace "`r?`n", '<br/>'
        $s = [System.Net.WebUtility]::HtmlEncode([string]$r.Status)
        $n = [System.Net.WebUtility]::HtmlEncode([string]$r.Note) -replace "`r?`n", '<br/>'
        [void]$sbRows.AppendLine("<tr data-idx='$rowIdx' data-host='$h' data-cat='$c' data-status='$s'><td class='col-host'>$h</td><td class='col-cat tr-cell'>$c</td><td class='col-item tr-cell'>$i</td><td class='col-val tr-cell'>$v</td><td class='col-status'><span class='badge $s'>$s</span></td><td class='col-note tr-cell'>$n</td></tr>")
    }

    $guide = @'
<details class="guide-wrap">
<summary data-i18n="guideSummary">點擊展開：完整通用修補與緩解參考指引（含 CVE-2026-105519 / NemesIIS / iis2bleed / Exchange / Entra Connect）</summary>
<div class="guide lang-zh">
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
  <li><b>安裝對應月份官方安全更新</b>（請依各主機作業系統與 .NET 版本對應 MSRC 清單）：
    <ul>
      <li><b>CVE-2026-105519 (12/10 緊急頻外更新)</b>：Server 2025 <code>KB5143580</code>、Server 2022 <code>KB5143584</code>、Server 2019 <code>KB5143582</code>、Server 2016 <code>KB5143581</code>。</li>
      <li><b>NemesIIS (CVE-2026-142748)</b>：安裝 <code>.NET Framework</code> 安全更新。</li>
      <li><b>iis2bleed (CVE-2026-145705)</b>：安裝 <code>Windows 累積更新</code>（修補 HTTP.sys）。</li>
      <li><b>Exchange Server (CVE-2026-145693) / Entra Connect (CVE-2026-20961)</b>：套用微軟緊急緩解規則或升級至最新修補版本。</li>
    </ul>
  </li>
  <li><b>務必重新開機</b>：安裝完畢後重新啟動並重跑本工具複查。</li>
</ol>
<h4>三、無法立即修補時的暫時緩解與善後強化</h4>
<ul>
  <li><b>WAF / IPS 虛擬修補</b>：啟用前端 WAF / IPS 防護規則（趨勢科技 TippingPoint <code>Filter 48462</code>、NDR <code>Rule 6163</code>）。</li>
  <li><b>更換金鑰（machineKey）</b>：修補並確認無入侵後更換 <code>web.config</code> 的 <code>machineKey</code>。</li>
  <li><b>強化稽核紀錄</b>：透過 GPO 開啟「稽核程序建立 (4688)」與「包含命令列」。</li>
</ul>
</div>
<div class="guide lang-en">
<h3>Remediation & Mitigation Reference Guide (NemesIIS / iis2bleed / CVE-2026-105519 & Windows Hardening)</h3>
<h4>1. Triage Suspected Compromise First (<span class="tag-red">FAIL</span>: IOC, w3wp/vbc Child Processes, WebShell)</h4>
<ol>
  <li><b>Do NOT reboot or delete files</b> to preserve volatile memory and temporary forensic artifacts.</li>
  <li><b>Isolate affected hosts</b> immediately from the network (or block inbound ports 80/443).</li>
  <li>Preserve IIS logs (<code>C:\inetpub\logs\LogFiles</code>), <code>C:\Windows\Temp\kem_*.txt</code>, Windows Security event logs, and memory dumps for incident response.</li>
</ol>
<h4>2. Official Security Patching (<span class="tag-red">FAIL</span> / <span class="tag-yel">WARN</span>: Patch, CVE, OS)</h4>
<ol>
  <li><b>Prioritization</b>: Internet-facing IIS servers running classic ASP.NET first, followed by internal servers.</li>
  <li><b>Install Official Security Updates</b> (match exact KB per OS and .NET version via MSRC):
    <ul>
      <li><b>CVE-2026-105519 (12/10 Out-of-Band Update)</b>: Server 2025 <code>KB5143580</code>, Server 2022 <code>KB5143584</code>, Server 2019 <code>KB5143582</code>, Server 2016 <code>KB5143581</code>.</li>
      <li><b>NemesIIS (CVE-2026-142748)</b>: Install <code>.NET Framework</code> security updates.</li>
      <li><b>iis2bleed (CVE-2026-145705)</b>: Install <code>Windows Cumulative Updates</code> (patches HTTP.sys).</li>
      <li><b>Exchange Server (CVE-2026-145693) / Entra Connect (CVE-2026-20961)</b>: Apply Microsoft emergency mitigations or upgrade to patched releases.</li>
    </ul>
  </li>
  <li><b>Reboot Required</b>: Restart servers after patching and re-run SecCheck-Toolkit to verify.</li>
</ol>
<h4>3. Temporary Mitigations & Post-Patch Hardening</h4>
<ul>
  <li><b>WAF / IPS Virtual Patching</b>: Enable WAF/IPS rules (e.g., Trend Micro TippingPoint <code>Filter 48462</code>, NDR <code>Rule 6163</code>).</li>
  <li><b>Rotate machineKey</b>: Rotate explicit <code>machineKey</code> values in <code>web.config</code> across all nodes after confirming no compromise.</li>
  <li><b>Enable Process Auditing</b>: Enable Windows Security Event 4688 with command-line logging via GPO.</li>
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
    modeText: '__MODE_ZH__',
    btnCopy: '複製回報摘要', btnCopied: '已複製摘要', btnPrint: '列印 / PDF', btnLang: 'English',
    kpiScore: '安全健康評分', kpiScoreHint: '整體評估：__SCORE_ZH__',
    kpiFail: 'FAIL 嚴重異常', kpiFailHint: '建議優先立即處置',
    kpiWarn: 'WARN 警告複查', kpiWarnHint: '建議人工核對強化',
    kpiOk: 'OK 通過項目', kpiOkHint: '符合安全基準',
    kpiTotal: '掃描檢查總數', kpiTotalHint: '涵蓋 __HOSTCNT__ 台主機',
    tabResults: '掃描結果明細', tabAdvisories: '涵蓋漏洞與資安事件 (__MODCNT__)',
    btnAll: '全部 (__TOTAL__)', btnFail: 'FAIL (__FAIL__)', btnFw: 'FAIL + WARN (__FW__)', btnWarn: 'WARN (__WARN__)', btnOk: 'OK (__OK__)',
    btnSortOff: '依風險置頂', btnSortOn: '已依風險置頂',
    optAllHosts: '全部主機', optAllCats: '全部分類',
    searchPh: '搜尋關鍵字（CVE / KB / IIS / RDP...）',
    thHost: '主機', thCat: '分類', thItem: '檢查項目', thVal: '偵測結果', thStatus: '狀態', thNote: '說明與處置建議',
    guideSummary: '點擊展開：完整通用修補與緩解參考指引（含 CVE-2026-105519 / NemesIIS / iis2bleed / Exchange / Entra Connect）',
    visPrefix: '顯示 ', visSuffix: ' 筆'
  },
  en: {
    title: 'SecCheck-Toolkit Security Vulnerability Report (v__VER__)',
    lblTime: 'Generated: ', lblMode: 'Mode: ', lblPatch: 'Patch Baseline: ', lblSince: 'File Change Since: ', lblDays: 'Log Window: ', daysUnit: ' days',
    modeText: '__MODE_EN__',
    btnCopy: 'Copy Summary', btnCopied: 'Copied', btnPrint: 'Print / PDF', btnLang: '繁體中文',
    kpiScore: 'Security Health Score', kpiScoreHint: 'Status: __SCORE_EN__',
    kpiFail: 'Critical (FAIL)', kpiFailHint: 'Immediate remediation required',
    kpiWarn: 'Warnings (WARN)', kpiWarnHint: 'Manual review recommended',
    kpiOk: 'Passed (OK)', kpiOkHint: 'Meets security baseline',
    kpiTotal: 'Total Checks', kpiTotalHint: 'Across __HOSTCNT__ host(s)',
    tabResults: 'Scan Findings', tabAdvisories: 'Covered CVEs & Advisories (__MODCNT__)',
    btnAll: 'All (__TOTAL__)', btnFail: 'FAIL (__FAIL__)', btnFw: 'FAIL + WARN (__FW__)', btnWarn: 'WARN (__WARN__)', btnOk: 'OK (__OK__)',
    btnSortOff: 'Sort by Risk', btnSortOn: 'Sorted by Risk',
    optAllHosts: 'All Hosts', optAllCats: 'All Categories',
    searchPh: 'Search keyword (CVE / KB / IIS / RDP...)',
    thHost: 'Host', thCat: 'Category', thItem: 'Check Item', thVal: 'Detected Value', thStatus: 'Status', thNote: 'Notes & Remediation',
    guideSummary: 'Click to expand: Remediation & Mitigation Reference Guide (CVE-2026-105519 / NemesIIS / iis2bleed / Exchange / Entra Connect)',
    visPrefix: 'Showing ', visSuffix: ' item(s)'
  }
};

// 全內容中轉英對照規則（依長句優先替換，保留動態日期、版本號與 <br/> 斷行）
var TR_RULES = [
  // 模組名稱
  ['作業系統與端點防護檢查', 'OS & Endpoint Protection Check'],
  ['.NET Framework 與 Windows 安全更新檢查', '.NET Framework & Windows Security Updates'],
  ['HTTP.sys (iis2bleed) 緩解設定檢查', 'HTTP.sys (iis2bleed) Mitigation Check'],
  ['IIS 元件、組態、防火牆與金鑰強化檢查', 'IIS Components, Config, Firewall & Hardening'],
  ['IIS / HTTPERR 日誌與疑似 Web Shell 檢查', 'IIS / HTTPERR Logs & WebShell Check'],
  ['w3wp 與動態編譯器子程序及入侵指標 (IOC) 檢查', 'w3wp/Compiler Child Processes & IOC Check'],
  ['CVE-2026-105519 (IIS 12/10 緊急頻外更新) 檢查', 'CVE-2026-105519 (12/10 IIS OoB Update) Check'],
  ['Exchange Server (CVE-2026-145693) 與 Entra Connect (CVE-2026-20961) 檢查', 'Exchange Server (CVE-2026-145693) & Entra Connect (CVE-2026-20961)'],
  ['Windows 伺服器高風險暴露面與安全基線檢查', 'Windows Server Exposure & Security Baseline'],
  // 類別與檢查項目
  ['ASP.NET 元件', 'ASP.NET Role'],
  ['w3wp 子程序', 'w3wp Child Proc'],
  ['作業系統', 'Operating System'],
  ['上次開機時間', 'Last Boot Time'],
  ['檢查執行帳號', 'Execution Account'],
  ['端點防護服務', 'Endpoint Protection (EDR/AV)'],
  ['Windows Update 歷史 (WUA)', 'Windows Update History (WUA)'],
  ['Windows 安全/累積更新', 'Windows Security/Cumulative Update'],
  ['Windows 累積更新', 'Windows Cumulative Update'],
  ['.NET Framework 更新', '.NET Framework Update'],
  ['.NET 更新', '.NET Update'],
  ['HotFix 備援', 'HotFix Fallback'],
  ['指定 KB ', 'Required KB '],
  ['待重新開機', 'Pending Reboot'],
  ['12/10 IIS 緊急頻外更新', '12/10 IIS Emergency OoB Update'],
  ['ASP.NET Forms 驗證組態', 'ASP.NET Forms Auth Config'],
  ['地端 Exchange Server', 'On-Premises Exchange Server'],
  ['SMBv1 協定', 'SMBv1 Protocol'],
  ['遠端桌面 (RDP / NLA)', 'Remote Desktop (RDP / NLA)'],
  ['防火牆 RDP 3389 來源限制', 'Firewall RDP 3389 Source Restriction'],
  ['過時加密協定 (SCHANNEL)', 'Legacy Protocols (SCHANNEL)'],
  ['本機 Administrators 成員', 'Local Administrators Members'],
  ['kem_*.txt 落地檔', 'kem_*.txt Dropped Files'],
  ['明確設定 machineKey', 'Explicit machineKey'],
  ['角色服務', 'Role Service'],
  ['IIS 請求總數', 'Total IIS Requests'],
  ['HTTP 500 數量', 'HTTP 500 Count'],
  ['異常編碼 URI 筆數', 'Suspicious Encoded URIs'],
  ['HTTPERR 筆數', 'HTTPERR Count'],
  ['近期新增/修改檔案', 'Recently Modified Web Files'],
  ['目前執行中', 'Currently Running'],
  ['Security 4688 歷史', 'Security 4688 History'],
  ['4688 歷史', '4688 History'],
  ['Sysmon 歷史', 'Sysmon History'],
  ['4688 命令列', '4688 CommandLine'],
  ['Sysmon 命令列', 'Sysmon CommandLine'],
  ['執行中程序命令列', 'Live Process CommandLine'],
  ['WinRM 連線', 'WinRM Connection'],
  // 常見完整備註與數值片語
  ['建議同步檢視中控台是否有近期異常告警', 'Verify recent alerts in your EDR/AV management console'],
  ['請確認本機是否已部署端點防護', 'Verify whether endpoint protection is deployed on this host'],
  ['未偵測到常見執行中 EDR/AV 服務', 'No common running EDR/AV services detected'],
  ['NemesIIS 核心修補檔案；重開機後若修改時間於基準日後即代表檔案已更新', 'Core NemesIIS patch binary; modified date after baseline indicates file is updated'],
  ['已安裝近期安全更新但尚未重新開機，修補目前尚未生效！請儘速安排重開機', 'Recent security updates installed but pending reboot — patches are NOT active yet! Reboot ASAP'],
  ['系統有待重新開機旗標，建議擇時重開機確保變更生效', 'Pending reboot flag detected; schedule a reboot to apply pending changes'],
  ['若為手動安裝 .msu，請比對 MSRC 清單確認是否含目標累積更新', 'If installed manually via .msu, verify against MSRC for the target cumulative update'],
  ['若為手動安裝 .msu，請比對 MSRC 清單確認是否含目標 .NET 修補', 'If installed manually via .msu, verify against MSRC for the target .NET update'],
  ['若尚未修補 iis2bleed，可暫設為 0 並重開機 (影響 gRPC/HTTP2 服務；不能修補 NemesIIS)', 'Temporary iis2bleed mitigation: set to 0 & reboot if unpatched (impacts gRPC/HTTP2; does not mitigate NemesIIS)'],
  ['未安裝 IIS，NemesIIS 不適用；仍建議安裝最新系統安全更新', 'IIS not installed (NemesIIS N/A); still recommended to install latest OS security updates'],
  ['請依本機 OS 版本核對 MSRC 2026-12-10 緊急頻外更新（CVE-2026-105519）', 'Verify MSRC 2026-12-10 Out-of-Band update (CVE-2026-105519) for this OS version'],
  ['已完成 CVE-2026-105519 修補', 'CVE-2026-105519 patch verified'],
  ['SMBv1 為勒索軟體橫向移動主要跳板，建議立即停用', 'SMBv1 is a major ransomware lateral movement vector; disable immediately'],
  ['請定期核對是否有不明或未授權之高權限帳號', 'Periodically audit for unauthorized privileged accounts'],
  ['建議將 3389 入站規則限縮為僅允許管理網段或 VPN/堡壘機 IP', 'Restrict inbound port 3389 to management subnets or VPN/bastion IPs only'],
  ['建議停用 SSL 3.0 / TLS 1.0 / TLS 1.1，僅保留 TLS 1.2 / 1.3', 'Disable SSL 3.0 / TLS 1.0 / TLS 1.1 and retain TLS 1.2 / 1.3 only'],
  ['WUA 無紀錄，但近期有手動安裝 HotFix：', 'No WUA record, but recent HotFix detected:'],
  ['無法讀取，改以 HotFix 備援', 'Unreadable, falling back to HotFix'],
  ['未設定(系統預設)', 'Not Set (OS Default)'],
  ['C:\\Windows\\Temp 未發現', 'Not found in C:\\Windows\\Temp'],
  ['未發現明確啟用之弱協定', 'No explicitly enabled weak protocols found'],
  ['（非預設 Server 對照清單）', ' (Not in default Server KB map)'],
  ['RDP 已關閉', 'RDP Disabled'],
  ['RDP 已啟用且已強制 NLA', 'RDP Enabled with NLA Enforced'],
  ['RDP 已啟用但未啟用 NLA', 'RDP Enabled without NLA'],
  ['對任意 IP (Any) 開放', 'Open to Any IP'],
  ['無可疑子程序', 'No suspicious child processes'],
  ['未發現特徵字串', 'No IOC signatures found'],
  ['未安裝', 'Not Installed'],
  ['已安裝', 'Installed'],
  ['已停用', 'Disabled'],
  ['已啟用', 'Enabled'],
  ['未發現', 'None Found'],
  ['版本=', 'Version='],
  ['修改時間=', 'Modified='],
  ['安全性更新', 'Security Update'],
  ['累積更新', 'Cumulative Update'],
  ['專業版', 'Pro'],
  ['企業版', 'Enterprise'],
  ['標準版', 'Standard'],
  ['資料中心版', 'Datacenter'],
  ['失敗', 'Failed']
];

function translateHtmlToEn(zhHtml){
  if (!zhHtml) return zhHtml;
  var s = zhHtml;
  // 動態句型正則替換
  s = s.replace(/屬受影響版本範圍，但已偵測到\s*([0-9-]+)\s*或更新之\s*\.NET\s*安全修補/g, 'Within affected range, but $1 or newer .NET security patch detected');
  s = s.replace(/4\.6\.2~4\.8\.1 皆受影響，尚未確認安裝\s*([0-9-]+)\s*\.NET\s*安全更新/g, '4.6.2-4.8.1 affected; $1 .NET security update not yet confirmed');
  s = s.replace(/受影響版本，尚未確認安裝\s*([0-9-]+)\s*\.NET\s*安全更新/g, 'Affected version; $1 .NET security update not yet confirmed');
  s = s.replace(/\((\d+)\s*項執行中\)/g, '($1 running)');
  s = s.replace(/共\s*(\d+)\s*個：/g, 'Total $1:');
  s = s.replace(/共\s*(\d+)\s*份/g, 'Total $1 file(s)');
  s = s.replace(/共\s*(\d+)\s*筆/g, 'Total $1 record(s)');
  s = s.replace(/\(近\s*(\d+)\s*天\)/g, '(Last $1 days)');
  s = s.replace(/\(舊月份\)/g, '(Older Month)');
  s = s.replace(/\(已停止\)/g, '(Stopped)');
  for (var i = 0; i < TR_RULES.length; i++){
    if (s.indexOf(TR_RULES[i][0]) !== -1) {
      s = s.split(TR_RULES[i][0]).join(TR_RULES[i][1]);
    }
  }
  if (s === '否') s = 'No';
  if (s === '是') s = 'Yes';
  if (s === '無') s = 'None';
  return s;
}

function applyLang(lang){
  currentLang = (lang === 'en') ? 'en' : 'zh';
  var d = I18N[currentLang];
  document.documentElement.lang = (currentLang === 'en') ? 'en' : 'zh-Hant';
  document.title = d.title;
  if (currentLang === 'en') { document.body.classList.add('is-en'); } else { document.body.classList.remove('is-en'); }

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
  // 同步切換所有表格儲存格與模組標籤內容
  var cells = document.querySelectorAll('.tr-cell');
  for (var c = 0; c < cells.length; c++){
    var el = cells[c];
    if (!el.hasAttribute('data-zh-html')) {
      var zhH = el.innerHTML;
      el.setAttribute('data-zh-html', zhH);
      el.setAttribute('data-en-html', translateHtmlToEn(zhH));
    }
    el.innerHTML = (currentLang === 'en') ? el.getAttribute('data-en-html') : el.getAttribute('data-zh-html');
  }
  var sortBtn = document.getElementById('riskSortBtn');
  if (sortBtn) sortBtn.textContent = riskSorted ? d.btnSortOn : d.btnSortOff;
  applyFilters();
}

function toggleLang(){
  applyLang(currentLang === 'zh' ? 'en' : 'zh');
}

function switchTab(tabId, btn){
  var panes = document.querySelectorAll('.tab-pane');
  for (var i = 0; i < panes.length; i++) panes[i].classList.remove('active');
  var btns = document.querySelectorAll('.tab-btn');
  for (var j = 0; j < btns.length; j++) btns[j].classList.remove('active');
  var target = document.getElementById(tabId);
  if (target) target.classList.add('active');
  if (btn) btn.classList.add('active');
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
    $scriptJs = $scriptJs.Replace('__DEFAULT_LANG__', $safeLang).Replace('__VER__', $ToolVersion).Replace('__MODE_ZH__', $RunMode).Replace('__MODE_EN__', $runModeEn).Replace('__SCORE_ZH__', $scoreLbl).Replace('__SCORE_EN__', $scoreLblEn).Replace('__HOSTCNT__', [string]$hostNames.Count).Replace('__MODCNT__', [string]$LoadedModules.Count).Replace('__TOTAL__', [string]$totalCnt).Replace('__FAIL__', [string]$failCnt).Replace('__FW__', [string]$fwCnt).Replace('__WARN__', [string]$warnCnt).Replace('__OK__', [string]$okCnt)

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
      <div class="brand-kicker">SECCHECK-TOOLKIT · SECURITY AUDIT REPORT · v$encVer</div>
      <h1 data-i18n="title">SecCheck-Toolkit 資安漏洞檢查報告 (v$encVer)</h1>
      <div class="sub">
        <span><span data-i18n="lblTime">產生時間：</span>$nowStr</span>
        <span><span data-i18n="lblMode">執行模式：</span><span data-i18n="modeText">$encMode</span></span>
        <span><span data-i18n="lblPatch">更新基準日：</span>$($PatchDate.ToString('yyyy-MM-dd'))</span>
        <span><span data-i18n="lblSince">異動基準日：</span>$($Since.ToString('yyyy-MM-dd'))</span>
        <span><span data-i18n="lblDays">紀錄天數：</span>$LogDays<span data-i18n="daysUnit"> 天</span></span>
      </div>
    </div>
    <div class="header-actions">
      <button type="button" class="btn-top" data-i18n="btnLang" onclick="toggleLang()">English</button>
      <button type="button" class="btn-top" data-i18n="btnCopy" onclick="copySummary(this)">複製回報摘要</button>
      <button type="button" class="btn-top" data-i18n="btnPrint" onclick="window.print()">列印 / PDF</button>
    </div>
  </div>

  <div class="kpi-grid">
    <div class="kpi $scoreCls"><div class="label" data-i18n="kpiScore">安全健康評分</div><div class="num">$score <span style="font-size:14px;font-weight:600">/ 100</span></div><div class="hint" data-i18n="kpiScoreHint">整體評估：$scoreLbl</div></div>
    <div class="kpi crit"><div class="label" data-i18n="kpiFail">FAIL 嚴重異常</div><div class="num">$failCnt</div><div class="hint" data-i18n="kpiFailHint">建議優先立即處置</div></div>
    <div class="kpi warn"><div class="label" data-i18n="kpiWarn">WARN 警告複查</div><div class="num">$warnCnt</div><div class="hint" data-i18n="kpiWarnHint">建議人工核對強化</div></div>
    <div class="kpi ok"><div class="label" data-i18n="kpiOk">OK 通過項目</div><div class="num">$okCnt</div><div class="hint" data-i18n="kpiOkHint">符合安全基準</div></div>
    <div class="kpi info"><div class="label" data-i18n="kpiTotal">掃描檢查總數</div><div class="num">$totalCnt</div><div class="hint" data-i18n="kpiTotalHint">涵蓋 $($hostNames.Count) 台主機</div></div>
  </div>

  <div class="tabs">
    <button type="button" class="tab-btn active" data-i18n="tabResults" onclick="switchTab('paneResults',this)">掃描結果明細</button>
    <button type="button" class="tab-btn" data-i18n="tabAdvisories" onclick="switchTab('paneAdvisories',this)">涵蓋漏洞與資安事件 ($($LoadedModules.Count))</button>
  </div>

  <div id="paneResults" class="tab-pane active">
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
  </div>

  <div id="paneAdvisories" class="tab-pane">
    <div class="advisory-grid">
$advisoryCardsHtml
    </div>
  </div>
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
