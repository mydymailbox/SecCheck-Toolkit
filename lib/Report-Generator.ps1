<#
函式庫名稱：資安檢查報告產生器
功能說明：提供每台主機的綜合風險判定、主控台彩色輸出，以及 CSV 與互動式 HTML 報告匯出功能。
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
    $otherFail = @($Rows | Where-Object { $_.Status -eq 'FAIL' -and $_.Category -notin $knownFailCats })
    $knownWarnCats = @('Patch', 'WebShell', 'machineKey', 'w3wp 子程序', 'Log', '.NET', 'ASP.NET 元件', 'URL Rewrite', 'Firewall', 'Hardening')
    $otherWarn = @($Rows | Where-Object { $_.Status -eq 'WARN' -and $_.Category -notin $knownWarnCats })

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
    說明：將檢查結果匯出為 UTF-8 編碼的 CSV 與互動式 HTML 報告檔案。
    #>
    param(
        [object[]]$Results,
        [object[]]$Summaries,
        [string]$OutputDir,
        [datetime]$PatchDate,
        [datetime]$Since,
        [int]$LogDays,
        [string]$ToolVersion = '2.1.0',
        [string]$RunMode = '未知',
        [string[]]$LoadedModules = @()
    )

    if (-not (Test-Path $OutputDir)) {
        New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
    }

    $stamp = Get-Date -Format 'yyyyMMdd_HHmm'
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

    $css = @'
<style>
body{font-family:"Microsoft JhengHei",Segoe UI,sans-serif;font-size:13px;margin:20px;line-height:1.55;color:#222}
table{border-collapse:collapse;width:100%}th,td{border:1px solid #ccc;padding:4px 6px;vertical-align:top}
th{background:#333;color:#fff;position:sticky;top:0}
td.FAIL{background:#f8d7da;color:#721c24;font-weight:bold}td.WARN{background:#fff3cd;color:#856404;font-weight:bold}
td.OK{background:#d4edda;color:#155724}td.INFO{color:#666}
.meta{color:#455a64;font-size:12.5px;margin-bottom:10px}
.guide{margin-top:26px;padding:16px 20px;border:1px solid #cfd8dc;border-radius:6px;background:#f8fafc}
.guide h3{margin:0 0 10px 0;color:#1b3a57;border-bottom:2px solid #1b3a57;padding-bottom:4px}
.guide h4{margin:14px 0 6px 0;color:#2c3e50}
.guide ul,.guide ol{margin:4px 0 8px 20px;padding:0}
.guide li{margin-bottom:4px}
.tag-red{display:inline-block;padding:1px 6px;border-radius:3px;background:#f8d7da;color:#721c24;font-weight:bold;font-size:12px}
.tag-yel{display:inline-block;padding:1px 6px;border-radius:3px;background:#fff3cd;color:#856404;font-weight:bold;font-size:12px}
.guide code{background:#eef2f5;padding:1px 4px;border-radius:3px;font-family:Consolas,monospace;font-size:12px}
.toolbar{margin:10px 0 12px 0;display:flex;gap:8px;align-items:center}
.toolbar button{padding:5px 12px;border:1px solid #888;border-radius:4px;background:#fff;cursor:pointer;font-family:inherit;font-size:13px}
.toolbar button.active{background:#1b3a57;color:#fff;border-color:#1b3a57;font-weight:bold}
.action-card{margin:12px 0;padding:12px 16px;border-radius:6px;border-left:6px solid #2e7d32;background:#f1f8f2}
.action-card.CRIT{border-left-color:#c62828;background:#fdf2f2}
.action-card.HIGH{border-left-color:#e65100;background:#fff8f0}
.action-card.WARN{border-left-color:#f9a825;background:#fffdf0}
.action-card h3{margin:0 0 6px 0;font-size:15px}
.action-card ol{margin:6px 0 0 20px;padding:0}
.action-card li{margin-bottom:4px}
details.guide-wrap{margin-top:24px}
details.guide-wrap summary{cursor:pointer;font-weight:bold;color:#1b3a57;padding:8px 12px;background:#eef3f7;border:1px solid #cfd8dc;border-radius:6px}
</style>
'@

    $filterUi = @'
<div class="toolbar">
  <span>快速篩選：</span>
  <button type="button" class="active" onclick="filterRows('ALL',this)">顯示全部</button>
  <button type="button" onclick="filterRows('FAIL',this)">僅看 FAIL</button>
  <button type="button" onclick="filterRows('FW',this)">僅看 FAIL + WARN</button>
</div>
<script>
function filterRows(mode, btn){
  var btns = document.querySelectorAll('.toolbar button');
  for (var i = 0; i < btns.length; i++) btns[i].classList.remove('active');
  if (btn) btn.classList.add('active');
  var rows = document.querySelectorAll('table tr');
  for (var r = 1; r < rows.length; r++){
    var td = rows[r].cells[4];
    if (!td) continue;
    var st = td.textContent.trim();
    var show = (mode === 'ALL') || (mode === 'FAIL' && st === 'FAIL') || (mode === 'FW' && (st === 'FAIL' || st === 'WARN'));
    rows[r].style.display = show ? '' : 'none';
  }
}
</script>
'@

    $guide = @'
<details class="guide-wrap">
<summary>點擊展開：完整通用修補與緩解參考指引（含趨勢科技虛擬修補規則 ID）</summary>
<div class="guide">
<h3>建議更新與處置指引（NemesIIS / iis2bleed / CVE-2026-105519 及 Windows 伺服器強化）</h3>

<h4>一、優先確認是否已遭入侵（對應 <span class="tag-red">FAIL</span>：IOC、w3wp 子程序、異常 WebShell）</h4>
<ol>
  <li><b>切勿直接重開機或刪除檔案</b>，避免清除記憶體與暫存區跡證。</li>
  <li>立即將受影響主機<b>斷網隔離</b>（或封鎖對外 80/443 連線）。</li>
  <li>保全 IIS 存取日誌（<code>C:\inetpub\logs\LogFiles</code>）、<code>C:\Windows\Temp\kem_*.txt</code>、Windows Security 事件紀錄與記憶體傾印，交由資安人員調查後再行復原。</li>
</ol>

<h4>二、正式修補與更新步驟（對應 <span class="tag-red">FAIL</span> / <span class="tag-yel">WARN</span>：Patch、OS）</h4>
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

    $actionCardsHtml = ($Summaries | ForEach-Object {
        $encHost = [System.Net.WebUtility]::HtmlEncode($_.Computer)
        $encHead = [System.Net.WebUtility]::HtmlEncode($_.Headline)
        $lis = ($_.Actions | ForEach-Object { "<li>$([System.Net.WebUtility]::HtmlEncode($_))</li>" }) -join ''
        "<div class='action-card $($_.Level)'><h3>$encHost — $encHead</h3><ol>$lis</ol></div>"
    }) -join ''

    $body = $Results | ConvertTo-Html -Fragment
    $body = $body -replace '<td>(FAIL|WARN|OK|INFO)</td>', '<td class="$1">$1</td>'
    $sum = ($Results | Group-Object Computer | ForEach-Object {
        "<li><b>$([System.Net.WebUtility]::HtmlEncode($_.Name))</b>：FAIL $(@($_.Group | Where-Object Status -eq 'FAIL').Count) / WARN $(@($_.Group | Where-Object Status -eq 'WARN').Count)</li>"
    }) -join ''

    $modListText = if ($LoadedModules.Count -gt 0) { [System.Net.WebUtility]::HtmlEncode(($LoadedModules -join '、')) } else { '無' }
    $doc = "<html><head><meta charset='utf-8'><title>SecCheck-Toolkit 資安漏洞檢查報告</title>$css</head><body>" +
           "<h2>SecCheck-Toolkit 資安漏洞檢查報告 (v$([System.Net.WebUtility]::HtmlEncode($ToolVersion)))</h2>" +
           "<p class='meta'>產生時間：$(Get-Date -Format 'yyyy-MM-dd HH:mm')　執行模式：$([System.Net.WebUtility]::HtmlEncode($RunMode))　更新基準日：$($PatchDate.ToString('yyyy-MM-dd'))　檔案異動基準日：$($Since.ToString('yyyy-MM-dd'))　紀錄天數：$LogDays<br/>已載入模組：$modListText</p>" +
           "<ul>$sum</ul>$actionCardsHtml$filterUi$body$guide</body></html>"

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
