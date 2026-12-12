<#
模組名稱：IIS 元件、組態、防火牆與金鑰強化檢查
功能說明：檢查 W3SVC 服務、ASP.NET 元件、應用程式集區、站台、Request Filtering、URL Rewrite、IP 限制、Windows 防火牆、machineKey 與相容性強化開關。
#>
param(
    [Parameter(Mandatory = $true)]
    [hashtable]$Context
)

$AddR   = $Context.AddResult
$Shared = $Context.Shared

# 1. 檢查 IIS 服務是否安裝
$w3svc = Get-Service W3SVC -ErrorAction SilentlyContinue
if (-not $w3svc) {
    $Shared.HasIIS = $false
    & $AddR 'IIS' 'IIS (W3SVC)' '未安裝' 'OK' '未安裝 IIS，NemesIIS 不適用；仍建議安裝最新系統安全更新'
    return
}
$Shared.HasIIS = $true
& $AddR 'IIS' 'IIS (W3SVC)' $w3svc.Status 'INFO' ''

# 2. 檢查 IIS 相關角色與元件
$feat = @{}
if (Get-Command Get-WindowsFeature -ErrorAction SilentlyContinue) {
    Get-WindowsFeature Web-Asp-Net, Web-Asp-Net45, Web-IP-Security, Web-Filtering -ErrorAction SilentlyContinue |
        ForEach-Object { $feat[$_.Name] = $_.Installed }
} elseif (Get-Command Get-WindowsOptionalFeature -ErrorAction SilentlyContinue) {
    $map = @{
        'IIS-ASPNET'           = 'Web-Asp-Net'
        'IIS-ASPNET45'         = 'Web-Asp-Net45'
        'IIS-IPSecurity'       = 'Web-IP-Security'
        'IIS-RequestFiltering' = 'Web-Filtering'
    }
    foreach ($k in $map.Keys) {
        $f = Get-WindowsOptionalFeature -Online -FeatureName $k -ErrorAction SilentlyContinue
        $feat[$map[$k]] = ($f.State -eq 'Enabled')
    }
}

foreach ($pair in @(@('Web-Asp-Net', 'ASP.NET 3.5'), @('Web-Asp-Net45', 'ASP.NET 4.x'))) {
    if ($feat[$pair[0]]) {
        if ($Shared.NetPatched) {
            & $AddR 'ASP.NET 元件' $pair[1] '已安裝' 'OK' '已安裝對應 .NET 安全更新；若確認站台不需傳統 ASP.NET 仍可移除以縮小暴露面'
        } else {
            & $AddR 'ASP.NET 元件' $pair[1] '已安裝' 'WARN' '受影響元件且尚未確認 .NET 安全更新。請儘速修補或確認不需要後移除'
        }
    } else {
        & $AddR 'ASP.NET 元件' $pair[1] '未安裝' 'OK' ''
    }
}

# 3. 載入 IIS 管理介面並寫入共用上下文供後續模組重複使用
try {
    Add-Type -Path "$env:windir\System32\inetsrv\Microsoft.Web.Administration.dll" -ErrorAction Stop
    $sm  = New-Object Microsoft.Web.Administration.ServerManager
    $cfg = $sm.GetApplicationHostConfiguration()
    $Shared.ServerManager = $sm
    $Shared.AppHostConfig = $cfg
} catch {
    & $AddR 'IIS' 'Microsoft.Web.Administration' '無法載入' 'WARN' $_.Exception.Message
    return
}

# 4. 應用程式集區與站台盤點
foreach ($ap in $sm.ApplicationPools) {
    $rt = if ([string]::IsNullOrEmpty($ap.ManagedRuntimeVersion)) { 'No Managed Code' } else { $ap.ManagedRuntimeVersion }
    & $AddR 'AppPool' $ap.Name "Runtime=$rt / State=$($ap.State) / Identity=$($ap.ProcessModel.IdentityType)" 'INFO' '設為 No Managed Code 不等於已移除受影響元件'
}

$sitePaths = New-Object System.Collections.Generic.List[string]
foreach ($s in $sm.Sites) {
    $b = ($s.Bindings | ForEach-Object { "$($_.Protocol)/$($_.BindingInformation)" }) -join ' ; '
    # 避免缺少根應用程式或虛擬目錄時發生空值例外
    $rootApp = $s.Applications['/']
    $rootVd  = if ($rootApp) { $rootApp.VirtualDirectories['/'] } else { $null }
    $root    = if ($rootVd -and $rootVd.PhysicalPath) { $rootVd.PhysicalPath } else { '' }
    $rootX   = if ($root) { [Environment]::ExpandEnvironmentVariables($root) } else { '(無根目錄)' }
    foreach ($app in $s.Applications) {
        foreach ($vd in $app.VirtualDirectories) {
            if ($vd.PhysicalPath) {
                $p = [Environment]::ExpandEnvironmentVariables($vd.PhysicalPath)
                if ($p -and -not $sitePaths.Contains($p)) { $sitePaths.Add($p) }
            }
        }
    }
    $pools = ($s.Applications | ForEach-Object { $_.ApplicationPoolName } | Select-Object -Unique) -join ','
    & $AddR 'Site' $s.Name "Bindings=$b / Path=$rootX / Pools=$pools / State=$($s.State)" 'INFO' ''
}
$Shared.SitePaths = $sitePaths

# 5. Request Filtering 過濾設定檢查
function Test-RequestFiltering {
    param($Conf, $Scope, [bool]$IsStopped = $false)
    try {
        $rf  = $Conf.GetSection('system.webServer/security/requestFiltering')
        $lim = $rf.GetChildElement('requestLimits')
        $de  = ($rf['allowDoubleEscaping'] -eq $true -or "$($rf['allowDoubleEscaping'])" -ieq 'true')
        $hb  = ($rf['allowHighBitCharacters'] -eq $true -or "$($rf['allowHighBitCharacters'])" -ieq 'true')
        $mu  = $lim['maxUrl']
        $mq  = $lim['maxQueryString']
        $ds  = $rf.GetCollection('denyUrlSequences').Count
        if ($de) {
            # 已停止站台降級為 WARN，讓 FAIL 聚焦於正在對外運作的正式站台
            $deSt   = if ($IsStopped) { 'WARN' } else { 'FAIL' }
            $deNote = if ($IsStopped) { '站台目前為已停止狀態；若未來重新啟用，應改為 False' } else { '應為 False，拒絕雙重編碼網址' }
            & $AddR 'RequestFiltering' "$Scope allowDoubleEscaping" $de $deSt $deNote
        } else {
            & $AddR 'RequestFiltering' "$Scope allowDoubleEscaping" $de 'OK' ''
        }
        & $AddR 'RequestFiltering' "$Scope allowHighBitCharacters" $hb ($(if ($hb) { 'INFO' } else { 'OK' })) '無中文/非 ASCII 網址的站台可關閉'
        & $AddR 'RequestFiltering' "$Scope maxUrl" $mu ($(if ($mu -ge 4096) { 'INFO' } else { 'OK' })) '預設 4096，可依業務縮短 (注意 SSO/API)'
        & $AddR 'RequestFiltering' "$Scope maxQueryString" $mq ($(if ($mq -ge 2048) { 'INFO' } else { 'OK' })) '可依業務縮短'
        & $AddR 'RequestFiltering' "$Scope denyUrlSequences 數量" $ds 'INFO' ''
    } catch {
        & $AddR 'RequestFiltering' $Scope '讀取失敗' 'WARN' $_.Exception.Message
    }
}

Test-RequestFiltering $cfg '[Server]' $false
foreach ($s in $sm.Sites) {
    $stopped = ($s.State -eq 'Stopped')
    $label   = if ($stopped) { "[$($s.Name)](已停止)" } else { "[$($s.Name)]" }
    try { Test-RequestFiltering ($sm.GetWebConfiguration($s.Name)) $label $stopped }
    catch { & $AddR 'RequestFiltering' $label '讀取失敗' 'WARN' $_.Exception.Message }
}

# 6. URL Rewrite 模組與全域規則檢查（系統已完成修補時降為 INFO，避免對標準主機產生噪音）
$fullyPatched = ($Shared.NetPatched -eq $true -and $Shared.CuPatched -eq $true)
if (Test-Path "$env:windir\System32\inetsrv\rewrite.dll") {
    try {
        $gr = $cfg.GetSection('system.webServer/rewrite/globalRules').GetCollection()
        if ($gr.Count -gt 0) {
            $names = ($gr | ForEach-Object { $_['name'] }) -join ', '
            & $AddR 'URL Rewrite' 'globalRules' "$($gr.Count) 條：$names" 'OK' '請確認安全規則順序在最前且 stopProcessing'
        } else {
            & $AddR 'URL Rewrite' 'globalRules' '0 條' ($(if ($fullyPatched) { 'INFO' } else { 'WARN' })) '已安裝模組但無全域規則'
        }
    } catch {
        & $AddR 'URL Rewrite' 'globalRules' '讀取失敗' 'WARN' $_.Exception.Message
    }
} else {
    & $AddR 'URL Rewrite' '模組' '未安裝' ($(if ($fullyPatched) { 'INFO' } else { 'WARN' })) '未安裝 URL Rewrite（若已完成正式修補或有前端 WAF 則屬正常）'
}

# 7. IP 存取限制檢查
if (-not $feat['Web-IP-Security']) {
    & $AddR 'IP Restriction' '角色服務' '未安裝' 'INFO' '內部/後台站台可考慮安裝並限制來源'
} else {
    foreach ($s in $sm.Sites) {
        try {
            $ips = $sm.GetWebConfiguration($s.Name).GetSection('system.webServer/security/ipSecurity')
            $au  = ($ips['allowUnlisted'] -eq $true -or "$($ips['allowUnlisted'])" -ieq 'true')
            $c   = $ips.GetCollection().Count
            & $AddR 'IP Restriction' "[$($s.Name)]" "allowUnlisted=$au / 規則數=$c" ($(if ($au) { 'INFO' } else { 'OK' })) '公開站台為 True 屬正常；內部站台建議 False'
        } catch {
            & $AddR 'IP Restriction' "[$($s.Name)]" '讀取失敗' 'WARN' $_.Exception.Message
        }
    }
}

# 8. Windows 防火牆入站規則檢查
try {
    # 同時納入 80、443 與全埠開放規則，並檢查綁定程式以排除非網頁系統服務噪音
    $pfs = Get-NetFirewallPortFilter -ErrorAction Stop |
        Where-Object {
            ($_.Protocol -eq 'TCP' -or $_.Protocol -eq 'Any') -and
            ($_.LocalPort -contains '80' -or $_.LocalPort -contains '443' -or $_.LocalPort -contains 'Any')
        }
    $found = $false
    foreach ($pf in $pfs) {
        $rule = $pf | Get-NetFirewallRule -ErrorAction SilentlyContinue
        if (-not $rule) { continue }
        if ($rule.Enabled -eq 'True' -and $rule.Direction -eq 'Inbound' -and $rule.Action -eq 'Allow') {
            $lp = ($pf.LocalPort) -join ','
            $prog = ($rule | Get-NetFirewallApplicationFilter -ErrorAction SilentlyContinue).Program
            if ([string]::IsNullOrEmpty($prog)) { $prog = 'Any' }
            # 若為全埠開放但僅限特定系統執行檔，則略過以降低誤報噪音
            if ($lp -match 'Any' -and $prog -notin 'Any', 'System') { continue }
            $found = $true
            $ra = (($rule | Get-NetFirewallAddressFilter).RemoteAddress) -join ','
            $st = if ($lp -match 'Any') { 'WARN' } elseif ($ra -match 'Any') { 'INFO' } else { 'OK' }
            $note = if ($lp -match 'Any') { '此規則對系統/任意程式開放所有連接埠 (Any)，請確認是否過度寬鬆並避免繞過 WAF' }
                    else { '若前端有 WAF/反向代理，應只允許其來源 IP，避免直連繞過' }
            & $AddR 'Firewall' $rule.DisplayName "Proto=$($pf.Protocol) / Port=$lp / Remote=$ra / Program=$prog / Profile=$($rule.Profile)" $st $note
        }
    }
    if (-not $found) { & $AddR 'Firewall' '80/443/Any 入站允許規則' '無' 'INFO' '' }
} catch {
    & $AddR 'Firewall' 'Windows 防火牆' '讀取失敗' 'WARN' $_.Exception.Message
}

# 9. 組態檔金鑰 (machineKey) 與相容性強化開關檢查
$cfgFiles = New-Object System.Collections.Generic.List[string]
Get-ChildItem "$env:windir\Microsoft.NET\Framework*\v*\Config\web.config", "$env:windir\Microsoft.NET\Framework*\v*\Config\machine.config" -ErrorAction SilentlyContinue |
    ForEach-Object { $cfgFiles.Add($_.FullName) }
foreach ($p in $sitePaths) {
    if (Test-Path $p) {
        Get-ChildItem -Path $p -Recurse -Filter web.config -File -ErrorAction SilentlyContinue | ForEach-Object { $cfgFiles.Add($_.FullName) }
    }
}
$uniqueCfgFiles = @($cfgFiles | Select-Object -Unique)
$Shared.UniqueConfigFiles = $uniqueCfgFiles

$mkHit        = 0
$legacy       = 0
$oldTf        = 0
$oldTfBackup  = New-Object System.Collections.Generic.List[string]
$mkRegex      = '(?is)<machineKey\b[^>]*\b(validationKey|decryptionKey)\s*=\s*"(?!AutoGenerate)'
$tfRegex      = '(?is)<httpRuntime\b[^>]*\btargetFramework\s*=\s*"([0-9\.]+)"'
$bakPathRegex = '(?i)(\\|/)(_?backup[^\\/]*|backup_[^\\/]*|[^\\/]*BK[^\\/]*|_?old[^\\/]*)(\\|/)'

foreach ($f in $uniqueCfgFiles) {
    try {
        # 讀取完整文字並移除 XML 註解區塊，避免已註解的設定造成誤報
        $raw = [System.IO.File]::ReadAllText($f)
        $raw = [regex]::Replace($raw, '<!--[\s\S]*?-->', '')
        if ($raw -match $mkRegex) {
            $mkHit++
            & $AddR 'machineKey' '明確設定 machineKey' $f 'WARN' '完成修補與調查後建議更換金鑰 (多節點需一致)'
        }
        if ($raw -match 'UseLegacyPathHandling\s*=\s*true') {
            $legacy++
            & $AddR 'Hardening' 'UseLegacyPathHandling=true' $f 'WARN' '建議關閉此相容性開關 (需測試；不能取代修補)'
        }
        if ($raw -match $tfRegex) {
            $tfStr = $Matches[1]
            try {
                if ([version]$tfStr -lt [version]'4.6.2') {
                    $oldTf++
                    # 區分現行目錄與疑似備份目錄，避免大量舊備份洗版
                    if ($f -match $bakPathRegex) {
                        $oldTfBackup.Add("$f ($tfStr)")
                    } else {
                        & $AddR 'Hardening' "httpRuntime targetFramework=$tfStr" $f 'WARN' '低於 4.6.2 會預設啟用舊版路徑相容行為，建議測試後升級至 4.6.2 以上 (不能取代修補)'
                    }
                }
            } catch {}
        }
    } catch {}
}

if ($mkHit -eq 0)  { & $AddR 'machineKey' '明確設定 machineKey' '未發現' 'OK' '' }
if ($oldTfBackup.Count -gt 0) {
    $sampleBak = ($oldTfBackup | Select-Object -First 5) -join ' ; '
    & $AddR 'Hardening' '備份目錄 targetFramework (<4.6.2)' "共 $($oldTfBackup.Count) 份（前 5 筆：$sampleBak）" 'WARN' '站台目錄內留有舊版備份組態，建議將備份移出 IIS 目錄以降低暴露風險'
}
if ($legacy -eq 0) { & $AddR 'Hardening' 'UseLegacyPathHandling=true' '未發現' 'OK' '' }
if ($oldTf -eq 0)  { & $AddR 'Hardening' 'httpRuntime targetFramework (<4.6.2)' '未發現' 'OK' '' }
