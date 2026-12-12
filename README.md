# SecCheck-Toolkit — 跨平台模組化資安漏洞唯讀檢查工具箱

> **目前版本**：`v2.4.0` ｜ **最後更新**：`2026-12-12` ｜ **支援平台**：Windows / Linux ｜ **語系**：繁體中文 / English 自由切換

本專案是一套**純唯讀、不修改任何系統設定**的跨平台（**Windows + Linux**）資安漏洞與弱點檢查工具箱，採用**模組化架構**，方便持續擴充新 CVE 檢查規則，並同時支援「**GitHub 線上即時一鍵執行**」與「**離線環境執行**」兩種模式，皆會匯出 CSV 與互動式 HTML 報告。

---

## 一、快速開始（一鍵線上執行）

### Windows 主機（以系統管理員身分開啟 PowerShell）

```powershell
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; (irm https://raw.githubusercontent.com/mydymailbox/SecCheck-Toolkit/main/Invoke-SecCheck.ps1).TrimStart([char]0xFEFF) | iex
```

- **線上帶參數執行**（指定輸出目錄、遠端主機或特定 KB）：
  ```powershell
  [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
  $s = (irm https://raw.githubusercontent.com/mydymailbox/SecCheck-Toolkit/main/Invoke-SecCheck.ps1).TrimStart([char]0xFEFF)
  & ([scriptblock]::Create($s)) -OutputDir 'C:\Temp\SecCheck_Report' -RequiredKB KB5143584
  ```
- **離線執行**：下載專案 ZIP 解壓後，對 `Run-SecCheck.bat` 按右鍵「以系統管理員身分執行」。
- **常用進階參數**：`-ComputerName WEB01,WEB02`、`-ComputerListFile .\hosts.txt`、`-OutputDir <路徑>`、`-PatchDate <日期>`、`-Since <日期>`、`-LogDays <天數>`、`-RequiredKB KB1,KB2`、`-Lang zh|en`（預設報表語系）、`-ForceOnline`、`-NoOpenReport`（停用自動開啟 HTML 報告）。

### Linux 主機（Ubuntu / Debian / RHEL / CentOS / Rocky / Alma 等）

```bash
curl -fsSL https://raw.githubusercontent.com/mydymailbox/SecCheck-Toolkit/main/linux/seccheck.sh | sudo bash
```

- **線上指定輸出目錄**：
  ```bash
  curl -fsSL https://raw.githubusercontent.com/mydymailbox/SecCheck-Toolkit/main/linux/seccheck.sh | sudo bash -s -- --output /tmp/SecCheck_Report
  ```
- **離線執行**：下載專案 ZIP 解壓後執行 `sudo bash ./linux/seccheck.sh`。
- **常用進階參數**：`-o|--output <路徑>`、`--days <天數>`、`--lang zh|en`（預設報表語系）、`--repo <來源網址>`、`--force-online`、`--no-open`（停用自動開啟 HTML 報告）。

---

## 二、已涵蓋重大資安漏洞清單 (CVE)

下表列出本工具目前已支援檢查之重大資安漏洞與官方發布／通報時間：

| CVE 編號 | 漏洞名稱 / 影響元件 | 官方發布日期 | 嚴重程度 / 威脅狀態 | 適用平台 | 檢查重點 |
| :--- | :--- | :---: | :--- | :---: | :--- |
| **CVE-2026-105519** | IIS 路徑等價存取繞過 / RCE（緊急頻外更新） | `2026-12-10` | **Critical（CISA KEV，積極利用中）** | Windows | 核對 12/10 緊急頻外更新 KB（`KB5143580` / `KB5143584` / `KB5143582` / `KB5143581`）與 ASP.NET Forms 驗證組態 |
| **CVE-2026-142748** | **NemesIIS** — .NET Framework / ASP.NET RCE | `2026-12-08` | **Critical 9.8（CISA KEV，積極利用中）** | Windows | 檢查 12 月 `.NET` 更新、`System.Web.dll`、IIS 過濾設定、`machineKey`、`w3wp`/`vbc`/`csc` 子程序與通報 IOC |
| **CVE-2026-145705** | **iis2bleed** — Windows HTTP.sys 記憶體外洩 | `2026-12-08` | **High / Critical（記憶體洩漏鏈）** | Windows | 檢查 12 月 Windows 累積更新、HTTP.sys HTTP/2 與 HTTP/3 緩解機碼、HTTPERR 紀錄 |
| **CVE-2026-145693** | Microsoft Exchange Server (OWA) 欺騙 / XSS | `2026-12-08` | **High（零日，積極利用中）** | Windows | 偵測地端 Exchange Server 部署與版本，提醒套用緊急緩解規則與檢查 OWA 日誌 |
| **CVE-2026-20961** | Microsoft Entra Connect 權限提升漏洞 | `2026-12-08` | **High（已公開揭露）** | Windows | 偵測本機是否安裝 Entra Connect / ADSync 服務與版本，提醒升級避免雲端提權 |
| **CVE-2026-52910** | Linux Kernel BPF `reuseport` 本機提權 (UAF) | `2026-12` | **High（CISA KEV，積極利用中）** | Linux | 檢查核心版本、待重開機狀態、`kernel.unprivileged_bpf_disabled` 緩解與待安裝安全更新 |

> 除上述特定 CVE 外，本工具亦內建 **Windows 與 Linux 通用高風險暴露面與持久化 IOC 基線檢查**（詳見下方模組清單）。

---

## 三、檢查模組總覽

### Windows 模組（`checks/`）

| 模組檔案 | 檢查項目與涵蓋重點 |
| :--- | :--- |
| `01-OS-And-EDR.ps1` | 作業系統支援度 (EOL)、上次開機時間、常見 EDR / AV 服務運行狀態 |
| `02-DotNet-And-Patch.ps1` | .NET 3.5 / 4.x、`System.Web.dll` 修補時間、WUA / HotFix / 指定 KB、待重開機狀態 |
| `03-HTTP-Sys-iis2bleed.ps1` | HTTP.sys `CVE-2026-145705` (iis2bleed) HTTP/2、HTTP/3 暫時緩解機碼 |
| `04-IIS-Config-And-Hardening.ps1` | IIS 元件、站台、Request Filtering、URL Rewrite、防火牆、machineKey 與相容性強化 |
| `05-Logs-And-WebShell.ps1` | IIS 存取日誌異常編碼 / 404.x、HTTPERR、站台近期異動疑似 WebShell |
| `06-Process-And-IOC.ps1` | `w3wp.exe` 與 `vbc.exe` / `csc.exe` 動態編譯孫程序追蹤（即時 + 4688 / Sysmon）、通報 IOC |
| `07-CVE-2026-105519-IIS-OoB.ps1` | `CVE-2026-105519` 12/10 IIS 緊急頻外更新 KB 與 ASP.NET Forms 驗證組態檢查 |
| `08-Exchange-And-EntraConnect.ps1` | 地端 Exchange Server (`CVE-2026-145693`) 與 Microsoft Entra Connect (`CVE-2026-20961`) 偵測 |
| `09-Windows-Baseline-Hardening.ps1` | SMBv1、RDP / NLA 與防火牆 3389 來源限制、SSL 3.0 / TLS 1.0 / 1.1、本機 Administrators 成員 |

### Linux 模組（`linux/checks/`）

| 模組檔案 | 檢查項目與涵蓋重點 |
| :--- | :--- |
| `01-os-kernel-cve.sh` | 發行版 EOL、Kernel 版本、待重開機狀態、`CVE-2026-52910` `unprivileged_bpf_disabled` 緩解、APT/DNF/YUM 待安裝安全更新 |
| `02-ssh-sudo-auth.sh` | OpenSSH 版本與 `sshd_config` (Root 登入、密碼登入、空密碼)、`sudo` 版本與 `NOPASSWD`、UID 0 與無密碼帳號 |
| `03-web-and-services.sh` | Nginx / Apache / PHP / Docker 盤點、高風險連接埠 (`23/2375/3306/5432/6379/11211/27017`) 對外暴露、UFW/firewalld/nftables/iptables 狀態 |
| `04-ioc-and-persistence.sh` | `/tmp` / `memfd` 無檔案異常程序、高風險目錄可疑 SUID 檔案、可疑 `crontab` 下載執行語法、網頁目錄近期異動疑似 WebShell、SSH 暴力破解紀錄 |

---

## 四、版本更新紀錄 (Changelog)

### `v2.4.0`（2026-12-12）
- **[全新雙分頁架構]** 將 Windows 與 Linux HTML 報告升級為雙分頁切換儀表板：
  - **分頁 1（掃描結果儀表板）**：聚焦 KPI 評分、綜合行動建議卡片與可搜尋篩選之明細表。
  - **分頁 2（涵蓋漏洞與資安事件總覽）**：資料驅動展示所有已載入模組與 CVE 的官方發布日期、威脅等級、`CISA KEV 積極利用中` 徽章、主要問題範圍與資安事件背景。
- **[100% 全內容雙語]** 補齊行動建議卡片、表格欄位內容、模組總覽卡片與修補指引之完整英文切換。

### `v2.3.0`（2026-12-12）
- **[新增雙語支援]** Windows 與 Linux HTML 報表右上角新增 **`🌐 English / 繁體中文`** 一鍵即時切換按鈕（含英文版一鍵複製摘要），並支援以 `-Lang en`（Windows）或 `--lang en`（Linux）指定預設語系。
- **[防誤報全面強化 — Windows]**
  - 更新檢查改採年月數值 `>=` 比對，支援後續較新月份之取代性更新與簡化安全更新標題，並排除 Defender 病毒碼更新誤觸「待重新開機 FAIL」。
  - 跨模組聯動修補狀態：已安裝對應安全更新時，`.NET 3.5 / 4.x`、`ASP.NET 元件`、`URL Rewrite`、`ASP.NET Forms 驗證` 不再重複誤亮 `WARN`。
  - 修正布林屬性字串 `'False'` 反轉誤判、SMBv1 已停用卻被角色覆寫回 `FAIL`、`vbc/csc` 未知子程序誤觸 `CRIT`、以及掃描行程自身 PID 自我誤報。
- **[防誤報全面強化 — Linux]**
  - 改以 `/etc/os-release` 的 `ID` 與 `VERSION_ID` 精準判定 EOL（修正 `Debian 11.9/12.10` 被正則誤傷）。
  - 精準比對本機監聽位址欄位（杜絕合法內網 IPv6 誤判）、支援 `iptables -P INPUT DROP` 與 `nftables hook input`、排除 `/opt/` 與 `/snap/` 合法更新殘留、區分 `root` 擁有之 SUID 並精準比對 Crontab 管線執行。

### `v2.2.0`（2026-12-12）
- **[新增]** 雙平台檢查完畢後自動以預設瀏覽器開啟 HTML 報告（Windows 支援 `-NoOpenReport`、Linux 支援 `--no-open` 停用）。
- **[視覺與功能升級]** 全面改版 Windows 與 Linux HTML 報告為現代化資安儀表板：
  - 新增頂部 KPI 卡片（安全健康評分、FAIL / WARN / OK / 總計數）與摺疊式已載入模組標籤。
  - 新增即時關鍵字搜尋框、分類下拉篩選、多主機篩選與「依風險置頂排序」切換按鈕。
  - 新增「一鍵複製回報摘要」（相容本機 `file://` 開啟，可直接貼上 Teams / LINE / Email）與「列印 / 匯出 PDF」專屬排版樣式。
  - 優化表格中文化表頭、主機欄位不折行與圓角狀態膠囊標籤。

### `v2.1.0`（2026-12-12）
- **[新增 Windows]** 加入 `07-CVE-2026-105519-IIS-OoB.ps1`，支援 2026-12-10 緊急頻外更新（`KB5143580` / `KB5143584` / `KB5143582` / `KB5143581`）與 ASP.NET Forms 驗證檢查。
- **[新增 Windows]** 加入 `08-Exchange-And-EntraConnect.ps1`，支援偵測地端 Exchange Server（`CVE-2026-145693`）與 Microsoft Entra Connect（`CVE-2026-20961`）。
- **[新增 Windows]** 加入 `09-Windows-Baseline-Hardening.ps1`，涵蓋 SMBv1、RDP/NLA、過時 SSL/TLS 協定與本機管理員帳號盤點。
- **[強化 Windows]** 更新 `06-Process-And-IOC.ps1`，將 `vbc.exe` / `csc.exe` 納入可疑父程序追蹤，補齊 NemesIIS 動態編譯孫程序入侵鏈偵測。
- **[新增 Linux]** 建立全新跨平台 Linux 模組化檢查架構（`linux/seccheck.sh` + 4 個核心檢查模組 + HTML/CSV 報告引擎），涵蓋 `CVE-2026-52910`（BPF 提權）、OpenSSH/sudo、高危監聽埠與持久化 IOC。
- **[修正]** 補強 `09-Windows-Baseline-Hardening.ps1` 在非系統管理員權限下查詢 SMBv1 功能的容錯處理，並新增 `.gitattributes` 確保 Linux 腳本維持 LF 換行。

### `v2.0.0`（2026-12-12）
- **[重構]** 將原本單檔式 NemesIIS 檢查腳本升級為模組化架構 **SecCheck-Toolkit**。
- **[新增]** 支援「GitHub 線上 `irm | iex` 一鍵執行」與「離線 `Run-SecCheck.bat` 執行」雙模式，並內建 TLS 1.2 強制啟用、避開 `System32` 輸出與 WinRM 遠端多機掃描。
- **[初始涵蓋]** `CVE-2026-142748` (NemesIIS) 與 `CVE-2026-145705` (iis2bleed) 完整 6 大模組與互動式 HTML / CSV 報告。

---

## 五、如何擴充新的漏洞檢查模組

### 新增 Windows 漏洞模組
1. 複製 `checks/_TEMPLATE-NewVuln.ps1` 並改名（例如 `checks/10-CVE-2027-XXXXX.ps1`）。
2. 在 `rules/manifest.json` 的 `modules` 陣列中登錄。
3. 更新本文件（`README.md`）的「已涵蓋重大資安漏洞清單」與「版本更新紀錄」後 `git push`。

### 新增 Linux 漏洞模組
1. 複製 `linux/checks/_TEMPLATE-new-vuln.sh` 並改名（例如 `linux/checks/05-cve-2027-xxxxx.sh`）。
2. 在 `linux/manifest.txt` 新增一行 `linux/checks/05-cve-2027-xxxxx.sh|新漏洞檢查名稱`。
3. 更新本文件（`README.md`）的漏洞清單與更新紀錄後 `git push`。

---

## 六、企業環境資安與 EDR 注意事項

- 部分端點防護（Defender、CrowdStrike、Trend Micro Vision One、CyCraft）可能會將 `irm ... | iex` 或 `curl ... | bash` 視為無檔案下載執行行為而攔截。
- 若遇攔截，請改採「下載整包 ZIP 離線執行」，或將本工具託管於公司內部伺服器並加入白名單。
