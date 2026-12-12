# SecCheck-Toolkit — 模組化資安漏洞唯讀檢查工具箱

本專案是一套**純唯讀、不修改任何系統設定**的資安漏洞與弱點檢查工具箱，採用**模組化架構**，方便日後持續擴充各種 CVE 漏洞與系統弱點檢查規則，並同時支援「**GitHub 線上即時一鍵執行**」與「**離線環境批次檔執行**」兩種模式。

---

## 一、快速開始

### 方式 A：線上版一鍵執行（隨時自動使用最新規則）

請以**系統管理員身分**開啟 PowerShell，貼上以下指令即可自動載入最新版檢查模組並匯出 CSV 與 HTML 互動式報告：

```powershell
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; irm https://raw.githubusercontent.com/mydymailbox/SecCheck-Toolkit/main/Invoke-SecCheck.ps1 | iex
```

> **提示**：報告預設會輸出至目前目錄的 `SecCheck_Report`；若管理員 PowerShell 位於 `C:\Windows\System32`，程式會自動改存至 `桌面\SecCheck_Report`（或 `C:\SecCheck_Report`），避免寫入系統目錄。

### 方式 B：線上版帶參數執行（指定輸出目錄、遠端主機或特定 KB）

```powershell
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$script = irm https://raw.githubusercontent.com/mydymailbox/SecCheck-Toolkit/main/Invoke-SecCheck.ps1
& ([scriptblock]::Create($script)) -OutputDir 'C:\Temp\SecCheck_Report' -RequiredKB KB5099999
```

### 方式 C：離線環境執行（適用於無對外網路之正式機）

1. 從 GitHub 下載本專案 ZIP（或 Release 壓縮包）並解壓縮至目標主機。
2. 對 `Run-SecCheck.bat` 按右鍵選擇「**以系統管理員身分執行**」。
3. 程式會自動偵測本機模組並以**完全離線模式**執行，報告輸出至同目錄下的 `SecCheck_Report`。

---

## 二、專案目錄結構

```text
SecCheck-Toolkit/
├── Invoke-SecCheck.ps1                 # 主入口腳本（自動切換線上／離線模式、支援 WinRM 遠端多機）
├── Run-SecCheck.bat                    # 離線啟動批次檔（自動驗證管理員權限與 64 位元 PowerShell）
├── rules/
│   └── manifest.json                   # 模組註冊總清單與預設基準日期設定
├── lib/
│   └── Report-Generator.ps1            # 綜合風險判定、主控台彩色輸出、CSV / HTML 報告產生器
└── checks/                             # 獨立漏洞檢查模組（未來新增漏洞只需在此加檔案）
    ├── 01-OS-And-EDR.ps1               # 作業系統支援度、開機時間、EDR / AV 服務狀態
    ├── 02-DotNet-And-Patch.ps1         # .NET 版本、System.Web.dll、WUA / HotFix / KB、待重開機
    ├── 03-HTTP-Sys-iis2bleed.ps1       # HTTP.sys (CVE-2026-145705) 暫時緩解設定
    ├── 04-IIS-Config-And-Hardening.ps1 # IIS 元件、站台、Request Filtering、URL Rewrite、防火牆、machineKey
    ├── 05-Logs-And-WebShell.ps1        # IIS 存取日誌異常編碼 / 404.x、HTTPERR、疑似 Web Shell
    ├── 06-Process-And-IOC.ps1          # w3wp.exe 子程序即時與 4688/Sysmon 歷史、入侵指標 (IOC)
    └── _TEMPLATE-NewVuln.ps1           # 未來新增漏洞檢查模組用的標準範本
```

---

## 三、如何新增未來的資安漏洞檢查模組

未來只要有新的漏洞需要加入檢查，只需 **2 個步驟**：

1. **建立模組檔**：複製 `checks/_TEMPLATE-NewVuln.ps1`，重新命名（例如 `checks/07-CVE-2026-99999.ps1`），撰寫唯讀檢查邏輯，並透過以下語法回報結果：
   ```powershell
   & $Context.AddResult '類別名稱' '檢查項目' '偵測數值' 'FAIL' '建議處置說明'
   # 狀態值限定為：OK、INFO、WARN、FAIL
   ```
2. **登錄清單並推送**：在 `rules/manifest.json` 的 `modules` 陣列中加入該模組並 `git push`：
   ```json
   {
     "id": "07-cve-2026-99999",
     "name": "新漏洞名稱檢查",
     "file": "checks/07-CVE-2026-99999.ps1",
     "enabled": true,
     "cves": ["CVE-2026-99999"]
   }
   ```

推送至 GitHub 後，所有使用者下次執行同一行 PowerShell 指令即會自動納入新漏洞檢查。

---

## 四、常用參數說明

| 參數 | 說明 | 範例 |
| :--- | :--- | :--- |
| `-ComputerName` | 透過 WinRM 一次掃描多台遠端主機（遠端主機不需連外網） | `-ComputerName WEB01,WEB02` |
| `-ComputerListFile` | 從文字檔讀取主機清單（每行一台，`#` 開頭為註解） | `-ComputerListFile .\hosts.txt` |
| `-OutputDir` | 自訂 CSV 與 HTML 報告輸出路徑 | `-OutputDir D:\Reports` |
| `-PatchDate` | 覆寫安全更新檢查基準日 | `-PatchDate 2026-12-08` |
| `-Since` | 覆寫疑似 Web Shell 檔案異動起始日 | `-Since 2026-12-01` |
| `-LogDays` | 覆寫日誌與事件紀錄回溯天數 | `-LogDays 30` |
| `-RequiredKB` | 指定必須安裝的 KB 編號清單 | `-RequiredKB KB5099999,KB5098888` |
| `-ForceOnline` | 即使在離線資料夾內，仍強制從 GitHub 拉取最新版模組 | `-ForceOnline` |

---

## 五、企業環境資安與 EDR 注意事項

- 部分企業端點防護（如 Defender、CrowdStrike、Trend Micro Vision One、CyCraft）可能會將 `irm <網址> | iex` 視為無檔案下載執行行為而觸發告警。
- 若遇到 EDR 攔截，請改採「**先下載整包 ZIP 離線執行**（方式 C）」或將本工具託管於公司內部網站並事先加入白名單。
