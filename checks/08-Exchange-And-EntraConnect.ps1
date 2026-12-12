<#
模組名稱：Exchange Server (CVE-2026-145693) 與 Entra Connect (CVE-2026-20961) 檢查
功能說明：偵測本機是否部署地端 Microsoft Exchange Server 或 Microsoft Entra Connect，
         若存在則輸出版本資訊並提醒進行對應零日與提權漏洞之修補或緩解。
#>
param(
    [Parameter(Mandatory = $true)]
    [hashtable]$Context
)

$AddR = $Context.AddResult

# 1. 檢查地端 Microsoft Exchange Server (CVE-2026-145693 OWA 欺騙 / XSS 零日漏洞)
$exSetupPath = 'HKLM:\SOFTWARE\Microsoft\ExchangeServer\v15\Setup'
$exSvc       = Get-Service -Name 'MSExchangeIS', 'MSExchangeFrontEndTransport' -ErrorAction SilentlyContinue
if ((Test-Path $exSetupPath) -or $exSvc) {
    $exProps = Get-ItemProperty $exSetupPath -ErrorAction SilentlyContinue
    $exVer   = if ($exProps) { "$($exProps.MsiProductMajor).$($exProps.MsiProductMinor).$($exProps.MsiBuildMajor).$($exProps.MsiBuildMinor)" } else { '版本未知' }
    & $AddR 'CVE-2026-145693' '地端 Exchange Server' "已安裝 (版本 $exVer)" 'FAIL' '偵測到地端 Exchange Server！CVE-2026-145693 (OWA) 已遭積極利用，請立即套用微軟緊急緩解措施、檢查 OWA 日誌並關注官方修補'
} else {
    & $AddR 'CVE-2026-145693' '地端 Exchange Server' '未安裝' 'OK' ''
}

# 2. 檢查 Microsoft Entra Connect / Azure AD Connect (CVE-2026-20961 權限提升漏洞，含 64/32 位元機碼)
$adSyncSvc = Get-Service -Name 'ADSync' -ErrorAction SilentlyContinue
$entraReg  = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue |
    Where-Object { $_.DisplayName -match 'Microsoft (Entra|Azure AD) Connect' } | Select-Object -First 1

if ($adSyncSvc -or $entraReg) {
    $verStr = if ($entraReg -and $entraReg.DisplayVersion) { $entraReg.DisplayVersion } else { '版本未知' }
    $svcStr = if ($adSyncSvc) { "服務狀態=$($adSyncSvc.Status)" } else { '無 ADSync 服務' }
    & $AddR 'CVE-2026-20961' 'Microsoft Entra Connect' "已安裝 (版本=$verStr / $svcStr)" 'WARN' 'CVE-2026-20961 存在地端同步帳號提權至雲端租戶管理員風險，請確認已升級至微軟 2026-12 修補版本'
} else {
    & $AddR 'CVE-2026-20961' 'Microsoft Entra Connect' '未安裝' 'OK' ''
}
