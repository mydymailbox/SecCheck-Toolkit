<#
模組名稱：w3wp 子程序與入侵指標 (IOC) 檢查
功能說明：檢查目前執行中與歷史事件（Security 4688、Sysmon Event 1）中由 w3wp.exe 衍生的可疑子程序，並比對已知入侵特徵與落地檔案。
#>
param(
    [Parameter(Mandatory = $true)]
    [hashtable]$Context
)

$AddR    = $Context.AddResult
$Shared  = $Context.Shared
$LogDays = $Context.LogDays

# 若未安裝 IIS，仍進行核心 IOC 落地檔與執行中程序檢查，但略過 w3wp 專屬檢視
Write-Host "  [$env:COMPUTERNAME] 正在檢查 w3wp 子程序與事件紀錄..." -ForegroundColor DarkCyan

$benign = 'csc.exe', 'vbc.exe', 'cvtres.exe', 'conhost.exe', 'werfault.exe', 'vbcscompiler.exe', 'php-cgi.exe', 'dotnet.exe'
$bad    = 'cmd.exe', 'powershell.exe', 'pwsh.exe', 'whoami.exe', 'net.exe', 'net1.exe', 'certutil.exe', 'rundll32.exe', 'regsvr32.exe',
          'mshta.exe', 'wscript.exe', 'cscript.exe', 'bitsadmin.exe', 'curl.exe', 'nltest.exe', 'tasklist.exe', 'systeminfo.exe',
          'ipconfig.exe', 'reg.exe', 'sc.exe', 'schtasks.exe', 'wmic.exe', 'quser.exe', 'query.exe', 'netstat.exe', 'ping.exe', 'nslookup.exe'

function Get-ProcessRiskLevel {
    param([string]$ImagePath)
    if ([string]::IsNullOrWhiteSpace($ImagePath)) { return 'BENIGN' }
    $leaf = [System.IO.Path]::GetFileName($ImagePath).ToLower()
    if ($bad -contains $leaf) { return 'FAIL' }
    elseif ($benign -contains $leaf) { return 'BENIGN' }
    else { return 'WARN' }
}

$procs = @(Get-CimInstance Win32_Process)
$ms    = [int64]$LogDays * 86400000

# 1. w3wp.exe 子程序檢查（僅在有 IIS 時執行）
$has4688 = $null -ne (Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4688 } -MaxEvents 1 -ErrorAction SilentlyContinue)
$hasSysmon = $null -ne (Get-WinEvent -ListLog 'Microsoft-Windows-Sysmon/Operational' -ErrorAction SilentlyContinue)

if ($Shared.HasIIS) {
    $w3   = @($procs | Where-Object { $_.Name -eq 'w3wp.exe' })
    $live = 0
    foreach ($w in $w3) {
        foreach ($c in ($procs | Where-Object { $_.ParentProcessId -eq $w.ProcessId })) {
            $cls = Get-ProcessRiskLevel $c.Name
            if ($cls -ne 'BENIGN') {
                $live++
                & $AddR 'w3wp 子程序' "執行中 (w3wp PID $($w.ProcessId))" "$($c.Name) : $($c.CommandLine)" $cls ''
            }
        }
    }
    if ($live -eq 0) { & $AddR 'w3wp 子程序' '目前執行中' '無可疑子程序' 'OK' '' }

    # 考量事件紀錄 XPath 區分大小寫，動態組合 w3wp 與動態編譯器（vbc/csc，含 .NET 4.x 與 2.0/3.5）常見大小寫變體
    $wd = $env:windir
    $relTargets = @(
        'System32\inetsrv\w3wp.exe',
        'SysWOW64\inetsrv\w3wp.exe',
        'Microsoft.NET\Framework64\v4.0.30319\vbc.exe',
        'Microsoft.NET\Framework\v4.0.30319\vbc.exe',
        'Microsoft.NET\Framework64\v4.0.30319\csc.exe',
        'Microsoft.NET\Framework\v4.0.30319\csc.exe',
        'Microsoft.NET\Framework64\v2.0.50727\vbc.exe',
        'Microsoft.NET\Framework\v2.0.50727\vbc.exe',
        'Microsoft.NET\Framework64\v2.0.50727\csc.exe',
        'Microsoft.NET\Framework\v2.0.50727\csc.exe'
    )
    $w3Paths = @($relTargets | ForEach-Object {
        "$wd\$_"
        "$($wd.ToLower())\$($_.ToLower())"
        "$($wd.ToUpper())\$($_.ToUpper())"
    } | Select-Object -Unique)
    $parents = ($w3Paths | ForEach-Object { "Data[@Name='ParentProcessName']='$_'" }) -join ' or '

    # 同步檢查目前執行中由 vbc.exe / csc.exe 衍生的可疑子程序（依風險等級分類，避免未知良性程序誤觸 CRIT）
    $compilers = @($procs | Where-Object { $_.Name -in 'vbc.exe', 'csc.exe' })
    foreach ($cp in $compilers) {
        foreach ($cc in ($procs | Where-Object { $_.ParentProcessId -eq $cp.ProcessId })) {
            $cls = Get-ProcessRiskLevel $cc.Name
            if ($cls -ne 'BENIGN') {
                & $AddR 'IOC' "編譯器衍生子程序 ($($cp.Name) PID $($cp.ProcessId))" "$($cc.Name) : $($cc.CommandLine)" $cls '偵測到動態編譯器衍生子程序，請核對是否為 NemesIIS 入侵鏈或正常編譯作業'
            }
        }
    }

    if (-not $has4688) {
        & $AddR 'w3wp 子程序' 'Security 4688 歷史' '無 4688 事件' 'WARN' '未啟用「稽核程序建立」，無法回溯；查無紀錄不代表未遭入侵'
    } else {
        $xp  = "*[System[(EventID=4688) and TimeCreated[timediff(@SystemTime) <= $ms]]] and *[EventData[$parents]]"
        $ev  = @(Get-WinEvent -LogName Security -FilterXPath $xp -ErrorAction SilentlyContinue)
        $agg = @{}
        foreach ($e in $ev) {
            $x   = [xml]$e.ToXml()
            $img = ($x.Event.EventData.Data | Where-Object { $_.Name -eq 'NewProcessName' }).'#text'
            if ((Get-ProcessRiskLevel $img) -ne 'BENIGN') { $agg[$img] = 1 + [int]$agg[$img] }
        }
        if ($agg.Count -eq 0) { & $AddR 'w3wp 子程序' "4688 歷史 (近 $LogDays 天)" '無可疑子程序' 'OK' '' }
        foreach ($k in $agg.Keys) {
            & $AddR 'w3wp 子程序' "4688 歷史 (近 $LogDays 天)" "$k x $($agg[$k])" (Get-ProcessRiskLevel $k) '請檢視事件詳細內容與命令列'
        }
    }

    if ($hasSysmon) {
        $sp  = $parents -replace 'ParentProcessName', 'ParentImage'
        $xp  = "*[System[(EventID=1) and TimeCreated[timediff(@SystemTime) <= $ms]]] and *[EventData[$sp]]"
        $ev  = @(Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -FilterXPath $xp -ErrorAction SilentlyContinue)
        $agg = @{}
        foreach ($e in $ev) {
            $x   = [xml]$e.ToXml()
            $img = ($x.Event.EventData.Data | Where-Object { $_.Name -eq 'Image' }).'#text'
            if ((Get-ProcessRiskLevel $img) -ne 'BENIGN') { $agg[$img] = 1 + [int]$agg[$img] }
        }
        if ($agg.Count -eq 0) { & $AddR 'w3wp 子程序' "Sysmon 歷史 (近 $LogDays 天)" '無可疑子程序' 'OK' '' }
        foreach ($k in $agg.Keys) {
            & $AddR 'w3wp 子程序' "Sysmon 歷史 (近 $LogDays 天)" "$k x $($agg[$k])" (Get-ProcessRiskLevel $k) '請檢視 Sysmon Event 1 命令列'
        }
    }
}

# 2. 通報入侵指標 (IOC) 檢查
$iocPattern = 'echo RCE:|set /a kk|IISEND|kem_'

# 檢查暫存目錄特徵落地檔
$kem = @(Get-ChildItem "$env:windir\Temp" -Filter 'kem_*.txt' -File -ErrorAction SilentlyContinue)
if ($kem.Count -gt 0) {
    foreach ($k in $kem) {
        & $AddR 'IOC' 'kem_*.txt 落地檔' "$($k.FullName) (建立 $($k.CreationTime.ToString('yyyy-MM-dd HH:mm')))" 'FAIL' '符合通報指標：視為已遭入侵，立即隔離並保全日誌/記憶體'
    }
} else {
    & $AddR 'IOC' 'kem_*.txt 落地檔' 'C:\Windows\Temp 未發現' 'OK' ''
}

# 檢查目前執行中程序命令列（排除本檢查腳本自身行程 PID 避免自我誤報）
$liveIoc = @($procs | Where-Object { $_.ProcessId -ne $PID -and $_.CommandLine -and $_.CommandLine -match $iocPattern })
foreach ($p in $liveIoc) {
    & $AddR 'IOC' '執行中程序命令列' "$($p.Name) PID $($p.ProcessId): $($p.CommandLine)" 'FAIL' '符合通報指令特徵'
}

# 檢查 Security 4688 歷史命令列
if ($has4688) {
    $hasCmdLine = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' -ErrorAction SilentlyContinue).ProcessCreationIncludeCmdLine_Enabled
    if ($hasCmdLine -ne 1) {
        & $AddR 'IOC' '4688 命令列' '未啟用「在程序建立事件中包含命令列」' 'WARN' '無法比對指令特徵（已跳過全系統 4688 掃描）'
    } else {
        Write-Host "  [$env:COMPUTERNAME] 正在掃描 Security 4688 命令列紀錄..." -ForegroundColor DarkCyan
        $xp = "*[System[(EventID=4688) and TimeCreated[timediff(@SystemTime) <= $ms]]]"
        $hitCount4688 = 0
        Get-WinEvent -LogName Security -FilterXPath $xp -ErrorAction SilentlyContinue | ForEach-Object {
            $rawXml = $_.ToXml()
            if ($rawXml -match $iocPattern) {
                $x  = [xml]$rawXml; $d = $x.Event.EventData.Data
                $cl = ($d | Where-Object { $_.Name -eq 'CommandLine' }).'#text'
                if ($cl -and $cl -match $iocPattern) {
                    $hitCount4688++
                    if ($hitCount4688 -le 20) {
                        $usr = ($d | Where-Object { $_.Name -eq 'SubjectUserName' }).'#text'
                        & $AddR 'IOC' "4688 命令列 $($_.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss'))" "[$usr] $cl" 'FAIL' '符合通報指令特徵'
                    }
                }
            }
        }
        if ($hitCount4688 -gt 20) {
            & $AddR 'IOC' '4688 命令列 (總命中數)' "共命中 $hitCount4688 筆（僅列前 20 筆）" 'FAIL' '符合通報指令特徵'
        } elseif ($hitCount4688 -eq 0) {
            & $AddR 'IOC' "4688 命令列 (近 $LogDays 天)" '未發現特徵字串' 'OK' ''
        }
    }
}

# 檢查 Sysmon 歷史命令列
if ($hasSysmon) {
    $xp = "*[System[(EventID=1) and TimeCreated[timediff(@SystemTime) <= $ms]]]"
    $hitCountSysmon = 0
    Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -FilterXPath $xp -ErrorAction SilentlyContinue | ForEach-Object {
        $rawXml = $_.ToXml()
        if ($rawXml -match $iocPattern) {
            $x  = [xml]$rawXml; $d = $x.Event.EventData.Data
            $cl = ($d | Where-Object { $_.Name -eq 'CommandLine' }).'#text'
            if ($cl -and $cl -match $iocPattern) {
                $hitCountSysmon++
                if ($hitCountSysmon -le 20) {
                    $usr = ($d | Where-Object { $_.Name -eq 'User' }).'#text'
                    & $AddR 'IOC' "Sysmon 命令列 $($_.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss'))" "[$usr] $cl" 'FAIL' '符合通報指令特徵'
                }
            }
        }
    }
    if ($hitCountSysmon -gt 20) {
        & $AddR 'IOC' 'Sysmon 命令列 (總命中數)' "共命中 $hitCountSysmon 筆（僅列前 20 筆）" 'FAIL' '符合通報指令特徵'
    } elseif ($hitCountSysmon -eq 0) {
        & $AddR 'IOC' "Sysmon 命令列 (近 $LogDays 天)" '未發現特徵字串' 'OK' ''
    }
}
