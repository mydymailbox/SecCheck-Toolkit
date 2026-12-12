<#
模組名稱：作業系統與端點防護檢查
功能說明：檢查作業系統版本與修補支援狀態、上次開機時間、執行帳號，以及常見端點偵測與防毒服務運行狀態。
#>
param(
    [Parameter(Mandatory = $true)]
    [hashtable]$Context
)

$AddR = $Context.AddResult

# 1. 作業系統版本與稽核基本資訊
$os  = Get-CimInstance Win32_OperatingSystem
$ver = [version]$os.Version
$cv  = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
$fullBuild = if ($cv -and $null -ne $cv.UBR) { "$($os.Version).$($cv.UBR)" } else { $os.Version }

if ($ver -lt [version]'10.0') {
    & $AddR 'OS' '作業系統' "$($os.Caption) ($fullBuild)" 'FAIL' '2012/2012R2 或更舊：本次無修補，CERT-EU 建議隔離或停用'
} else {
    & $AddR 'OS' '作業系統' "$($os.Caption) ($fullBuild)" 'OK' ''
}
& $AddR 'OS' '上次開機時間' $os.LastBootUpTime 'INFO' ''
& $AddR 'OS' '檢查執行帳號' ([Security.Principal.WindowsIdentity]::GetCurrent().Name) 'INFO' ''

# 2. 常見端點偵測與防毒服務運行狀態
$edrPatterns = @(
    @{ Name = 'CyCraft XCockpit / CyCarrier'; Pat = 'CyCraft|XCockpit|CyCarrier' },
    @{ Name = 'Trend Micro / Vision One';     Pat = 'Trend|TMBM|ntrtscan|tmlisten|ds_agent|XBC|EndpointBasecamp' },
    @{ Name = 'Microsoft Defender';           Pat = '^WinDefend$|^Sense$' },
    @{ Name = 'CrowdStrike Falcon';           Pat = 'CSFalcon' },
    @{ Name = 'SentinelOne';                  Pat = 'SentinelAgent' },
    @{ Name = 'Palo Alto Cortex XDR';         Pat = 'cyserver|Traps' },
    @{ Name = 'Sophos';                       Pat = 'Sophos|SAVService' },
    @{ Name = 'ESET';                         Pat = '^ekrn$' },
    @{ Name = 'Carbon Black';                 Pat = 'CbDefense|CarbonBlack' }
)

$allSvcs = @(Get-Service -ErrorAction SilentlyContinue)
$edrFound = New-Object System.Collections.Generic.List[string]
foreach ($ep in $edrPatterns) {
    $matched = @($allSvcs | Where-Object { ($_.Name -match $ep.Pat -or $_.DisplayName -match $ep.Pat) -and $_.Status -eq 'Running' })
    if ($matched.Count -gt 0) {
        $edrFound.Add("$($ep.Name) ($($matched.Count) 項執行中)")
    }
}

if ($edrFound.Count -gt 0) {
    & $AddR 'EDR/AV' '端點防護服務' ($edrFound -join ' ; ') 'OK' '建議同步檢視中控台是否有近期異常告警'
} else {
    & $AddR 'EDR/AV' '端點防護服務' '未偵測到常見執行中 EDR/AV 服務' 'WARN' '請確認本機是否已部署端點防護'
}
