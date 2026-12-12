<#
模組名稱：新漏洞檢查範本（複製後請重新命名，例如 07-CVE-2026-XXXXX.ps1）
功能說明：示範如何撰寫新的漏洞檢查模組，寫完後請在 rules/manifest.json 的 modules 陣列中登錄。
使用規範：
  1. 僅進行唯讀檢查，切勿修改目標主機設定或檔案。
  2. 透過 & $Context.AddResult 回報結果，狀態值限定為 OK、INFO、WARN、FAIL。
#>
param(
    [Parameter(Mandatory = $true)]
    [hashtable]$Context
)

$AddR   = $Context.AddResult
$Shared = $Context.Shared

# 範例：檢查特定登錄檔機碼或服務是否存在（實際撰寫時請替換為新漏洞檢查邏輯）
# $regPath = 'HKLM:\SYSTEM\CurrentControlSet\Services\範例服務'
# if (Test-Path $regPath) {
#     & $AddR 'CVE-2026-XXXXX' '漏洞設定檢查' '偵測到風險設定' 'FAIL' '請套用官方修補或停用該功能'
# } else {
#     & $AddR 'CVE-2026-XXXXX' '漏洞設定檢查' '未發現風險' 'OK' ''
# }
