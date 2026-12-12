<#
模組名稱：HTTP.sys (iis2bleed) 緩解設定檢查
功能說明：檢查 HTTP.sys 的 HTTP/2 與 HTTP/3 機碼設定狀態，評估 CVE-2026-145705 暫時緩解措施。
#>
param(
    [Parameter(Mandatory = $true)]
    [hashtable]$Context
)

$AddR = $Context.AddResult

$hp = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters' -ErrorAction SilentlyContinue
foreach ($n in 'EnableHttp2Tls', 'EnableHttp2Cleartext', 'EnableHttp3') {
    $v = if ($hp) { $hp.$n } else { $null }
    if ($null -eq $v) { $v = '未設定(系統預設)' }
    & $AddR 'HTTP.sys' $n $v 'INFO' '若尚未修補 iis2bleed，可暫設為 0 並重開機 (影響 gRPC/HTTP2 服務；不能修補 NemesIIS)'
}
