# SecCheck-Toolkit — 跨平台模組化資安漏洞唯讀檢查工具箱

本專案是一套**純唯讀、不修改任何系統設定**的跨平台（**Windows + Linux**）資安漏洞與弱點檢查工具箱，採用**模組化架構**，方便持續擴充新 CVE 檢查規則，並同時支援「**GitHub 線上即時一鍵執行**」與「**離線環境執行**」兩種模式，皆會匯出 CSV 與互動式 HTML 報告。

---

## 一、快速開始（一鍵線上執行）

### Windows 主機（以系統管理員身分開啟 PowerShell）

```powershell
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; irm https://raw.githubusercontent.com/mydymailbox/SecCheck-Toolkit/main/Invoke-SecCheck.ps1 | iex
```

- **線上帶參數執行**（指定輸出目錄、遠端主機或特定 KB）：
  ```powershell
  [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
  $s = irm https://raw.githubusercontent.com/mydymailbox/SecCheck-Toolkit/main/Invoke-SecCheck.ps1
  & ([scriptblock]::Create($s)) -OutputDir 'C:\Temp\SecCheck_Report' -RequiredKB KB5143584
  ```
- **離線執行**：下載專案 ZIP 解壓後，對 `Run-SecCheck.bat` 按右鍵「以系統管理員身分執行」。

### Linux 主機（Ubuntu / Debian / RHEL / CentOS / Rocky / Alma 等）

```bash
curl -fsSL https://raw.githubusercontent.com/mydymailbox/SecCheck-Toolkit/main/linux/seccheck.sh | sudo bash
```

- **線上指定輸出目錄**：
  ```bash
  curl -fsSL https://raw.githubusercontent.com/mydymailbox/SecCheck-Toolkit/main/linux/seccheck.sh | sudo bash -s -- --output /tmp/SecCheck_Report
  ```
- **離線執行**：下載專案 ZIP 解壓後執行 `sudo bash ./linux/seccheck.sh`。

---

## 二、目前已涵蓋之漏洞與安全檢查項目

### Windows 模組（`checks/`）

| 模組 | 涵蓋重點 |
| :--- | :--- |
| `01-OS-And-EDR.ps1` | 作業系統支援度 (EOL)、開機時間、常見 EDR / AV 服務運行狀態 |
| `02-DotNet-And-Patch.ps1` | .NET 3.5 / 4.x、`System.Web.dll` 修補時間、WUA / HotFix / 指定 KB、待重開機狀態 |
| `03-HTTP-Sys-iis2bleed.ps1` | HTTP.sys `CVE-2026-145705` (iis2bleed) 暫時緩解機碼檢查 |
| `04-IIS-Config-And-Hardening.ps1` | IIS 元件、站台、Request Filtering、URL Rewrite、防火牆、machineKey 與相容性強化 |
| `05-Logs-And-WebShell.ps1` | IIS 存取日誌異常編碼 / 404.x、HTTPERR、站台近期異動疑似 WebShell |
| `06-Process-And-IOC.ps1` | `w3wp.exe` 與 `vbc.exe` / `csc.exe` 動態編譯孫程序追蹤（即時 + 4688 / Sysmon）、通報 IOC |
| `07-CVE-2026-105519-IIS-OoB.ps1` | **CVE-2026-105519 (CISA KEV)** 12/10 IIS 緊急頻外更新 (KB5143580/5143584/5143582/5143581) 與 Forms 驗證風險 |
| `08-Exchange-And-EntraConnect.ps1` | 地端 Exchange Server (**CVE-2026-145693**) 與 Microsoft Entra Connect (**CVE-2026-20961**) 偵測 |
| `09-Windows-Baseline-Hardening.ps1` | SMBv1、RDP / NLA 與 3389 來源暴露、SSL 3.0 / TLS 1.0 / 1.1、本機 Administrators 成員盤點 |

### Linux 模組（`linux/checks/`）

| 模組 | 涵蓋重點 |
| :--- | :--- |
| `01-os-kernel-cve.sh` | 發行版 EOL、Kernel 版本、待重開機狀態、**CVE-2026-52910 (CISA KEV)** `unprivileged_bpf_disabled` 緩解、APT/DNF/YUM 待安裝安全更新 |
| `02-ssh-sudo-auth.sh` | OpenSSH 版本與 `sshd_config` (Root 登入、密碼登入、空密碼)、`sudo` 版本與 `NOPASSWD`、UID 0 與無密碼帳號 |
| `03-web-and-services.sh` | Nginx / Apache / PHP / Docker 盤點、高風險連接埠 (`23/2375/3306/5432/6379/11211/27017`) 對外暴露、UFW/firewalld/iptables 狀態 |
| `04-ioc-and-persistence.sh` | `/tmp` / `memfd` 無檔案異常程序、可疑 `crontab` 下載執行語法、網頁目錄近期異動疑似 WebShell、SSH 暴力破解紀錄 |

---

## 三、如何擴充新的漏洞檢查模組

### 新增 Windows 漏洞模組
1. 複製 `checks/_TEMPLATE-NewVuln.ps1` 並改名（例如 `checks/10-CVE-2027-XXXXX.ps1`）。
2. 在 `rules/manifest.json` 的 `modules` 陣列中登錄後 `git push`。

### 新增 Linux 漏洞模組
1. 複製 `linux/checks/_TEMPLATE-new-vuln.sh` 並改名（例如 `linux/checks/05-cve-2027-xxxxx.sh`）。
2. 在 `linux/manifest.txt` 新增一行 `linux/checks/05-cve-2027-xxxxx.sh|新漏洞檢查名稱` 後 `git push`。

---

## 四、企業環境資安與 EDR 注意事項

- 部分端點防護（Defender、CrowdStrike、Trend Micro Vision One、CyCraft）可能會將 `irm ... | iex` 或 `curl ... | bash` 視為無檔案下載執行行為而攔截。
- 若遇攔截，請改採「下載整包 ZIP 離線執行」，或將本工具託管於公司內部伺服器並加入白名單。
