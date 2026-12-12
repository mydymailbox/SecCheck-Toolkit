<#
模組名稱：Windows 伺服器高風險暴露面與安全基線檢查
功能說明：檢查 SMBv1、遠端桌面 (RDP) 與 NLA 設定、過時 SSL/TLS 加密協定，以及本機系統管理員群組成員。
#>
param(
    [Parameter(Mandatory = $true)]
    [hashtable]$Context
)

$AddR = $Context.AddResult

# 1. SMBv1 協定狀態檢查（優先以實際伺服器協定組態與機碼為準，避免已停用卻因角色未移除而誤報 FAIL）
$smb1Enabled  = $false
$smb1Disabled = $false
$smb1Checked  = $false
if (Get-Command Get-SmbServerConfiguration -ErrorAction SilentlyContinue) {
    try {
        $smbCfg = Get-SmbServerConfiguration -ErrorAction Stop
        $smb1Checked = $true
        if ($smbCfg.EnableSMB1Protocol -eq $true) { $smb1Enabled = $true } else { $smb1Disabled = $true }
    } catch {}
}
$smb1Reg = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' -Name 'SMB1' -ErrorAction SilentlyContinue).SMB1
if ($null -ne $smb1Reg) {
    $smb1Checked = $true
    if ($smb1Reg -eq 1) { $smb1Enabled = $true } elseif ($smb1Reg -eq 0) { $smb1Disabled = $true }
}
# 僅在尚未確認協定已明確停用時，才以系統功能狀態輔助判斷
if (-not $smb1Enabled -and -not $smb1Disabled) {
    if (Get-Command Get-WindowsFeature -ErrorAction SilentlyContinue) {
        try {
            $wf = Get-WindowsFeature -Name 'FS-SMB1' -ErrorAction Stop
            if ($wf) { $smb1Checked = $true; if ($wf.Installed) { $smb1Enabled = $true } }
        } catch {}
    }
    if (-not $smb1Enabled -and (Get-Command Get-WindowsOptionalFeature -ErrorAction SilentlyContinue)) {
        try {
            $f = Get-WindowsOptionalFeature -Online -FeatureName 'SMB1Protocol' -ErrorAction Stop
            if ($f) { $smb1Checked = $true; if ($f.State -eq 'Enabled') { $smb1Enabled = $true } }
        } catch {}
    }
}
if ($smb1Enabled) {
    & $AddR 'Baseline' 'SMBv1 協定' '已啟用' 'FAIL' 'SMBv1 為勒索軟體橫向移動主要跳板，建議立即停用'
} elseif ($smb1Checked) {
    & $AddR 'Baseline' 'SMBv1 協定' '已停用' 'OK' ''
} else {
    & $AddR 'Baseline' 'SMBv1 協定' '無法完整驗證（建議以系統管理員權限複查）' 'INFO' ''
}

# 2. 遠端桌面 (RDP) 與網路層級驗證 (NLA) 檢查
$rdpDeny = (Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server' -Name 'fDenyTSConnections' -ErrorAction SilentlyContinue).fDenyTSConnections
if ($rdpDeny -eq 0) {
    $nla = (Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name 'UserAuthentication' -ErrorAction SilentlyContinue).UserAuthentication
    if ($nla -eq 1) {
        & $AddR 'Baseline' '遠端桌面 (RDP / NLA)' 'RDP 已啟用且已強制 NLA' 'INFO' '請確認防火牆僅允許管理網段或堡壘機連線 3389'
    } else {
        & $AddR 'Baseline' '遠端桌面 (RDP / NLA)' 'RDP 已啟用但未啟用 NLA' 'FAIL' '未啟用網路層級驗證易受登入前漏洞與暴力破解攻擊，請立即開啟 NLA'
    }
    # 檢查防火牆 3389 是否對 Any 全開
    try {
        $rdpAny = Get-NetFirewallPortFilter -ErrorAction Stop |
            Where-Object { $_.Protocol -eq 'TCP' -and $_.LocalPort -contains '3389' } |
            ForEach-Object { $_ | Get-NetFirewallRule } |
            Where-Object { $_.Enabled -eq 'True' -and $_.Direction -eq 'Inbound' -and $_.Action -eq 'Allow' } |
            Where-Object { (($_ | Get-NetFirewallAddressFilter).RemoteAddress -join ',') -match 'Any' }
        if ($rdpAny) {
            & $AddR 'Baseline' '防火牆 RDP 3389 來源限制' '對任意 IP (Any) 開放' 'WARN' '建議將 3389 入站規則限縮為僅允許管理網段或 VPN/堡壘機 IP'
        }
    } catch {}
} else {
    & $AddR 'Baseline' '遠端桌面 (RDP / NLA)' 'RDP 已關閉' 'OK' ''
}

# 3. 過時加密協定 (SSL 3.0 / TLS 1.0 / TLS 1.1) 檢查
$weakProtos = @('SSL 3.0', 'TLS 1.0', 'TLS 1.1')
$enabledWeak = New-Object System.Collections.Generic.List[string]
foreach ($wp in $weakProtos) {
    $srvKey = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\$wp\Server"
    if (Test-Path $srvKey) {
        $p = Get-ItemProperty $srvKey -ErrorAction SilentlyContinue
        if ($p.Enabled -eq 1 -and $p.DisabledByDefault -ne 1) {
            $enabledWeak.Add($wp)
        }
    }
}
if ($enabledWeak.Count -gt 0) {
    & $AddR 'Baseline' '過時加密協定 (SCHANNEL)' ("明確啟用：" + ($enabledWeak -join ', ')) 'WARN' '建議停用 SSL 3.0 / TLS 1.0 / TLS 1.1，僅保留 TLS 1.2 / 1.3'
} else {
    & $AddR 'Baseline' '過時加密協定 (SCHANNEL)' '未發現明確啟用之弱協定' 'OK' ''
}

# 4. 本機 Administrators 群組成員盤點（若網域孤立 SID 導致 Get-LocalGroupMember 失敗則退回 net localgroup）
$admins = @()
try {
    if (Get-Command Get-LocalGroupMember -ErrorAction SilentlyContinue) {
        $admins = @(Get-LocalGroupMember -Group 'Administrators' -ErrorAction Stop | ForEach-Object { "$($_.Name) ($($_.PrincipalSource))" })
    }
} catch {}
if ($admins.Count -eq 0) {
    try {
        $netOut = & "$env:SystemRoot\System32\net.exe" localgroup Administrators 2>$null
        $inList = $false
        foreach ($line in $netOut) {
            if ($line -match '^-{5,}') { $inList = $true; continue }
            if ($inList) {
                if ([string]::IsNullOrWhiteSpace($line) -or $line -match '成功|successfully') { break }
                $admins += $line.Trim()
            }
        }
    } catch {}
}
if ($admins.Count -gt 0) {
    $st = if ($admins.Count -gt 5) { 'WARN' } else { 'INFO' }
    & $AddR 'Baseline' '本機 Administrators 成員' ("共 $($admins.Count) 個：" + ($admins -join ' ; ')) $st '請定期核對是否有不明或未授權之高權限帳號'
} else {
    & $AddR 'Baseline' '本機 Administrators 成員' '讀取失敗' 'INFO' '請以系統管理員身分手動執行 net localgroup Administrators 檢視'
}
