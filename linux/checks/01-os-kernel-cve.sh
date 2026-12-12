#!/usr/bin/env bash
# 模組名稱：Linux 作業系統、核心版本與重大核心漏洞檢查
# 功能說明：檢查作業系統發行版與支援度、Kernel 版本、是否待重開機、
#          CVE-2026-52910 (BPF reuseport 本機提權) 之 sysctl 緩解設定、
#          以及系統待安裝之安全更新數量。

# 1. 作業系統發行版資訊
os_pretty="未知 Linux"
if [[ -r /etc/os-release ]]; then
    os_pretty="$(grep -E '^PRETTY_NAME=' /etc/os-release | head -n1 | cut -d= -f2- | tr -d '"')"
fi
add_result "OS" "作業系統發行版" "$os_pretty" "INFO" ""

# 檢查是否為已知已終止支援 (EOL) 之舊版系統
if printf '%s' "$os_pretty" | grep -Eqi 'CentOS Linux 7|CentOS Linux 8|Ubuntu 18\.04|Ubuntu 20\.04|Debian.*(9|10)\b'; then
    add_result "OS" "系統生命週期 (EOL)" "$os_pretty" "FAIL" "此發行版已終止官方安全支援，建議儘速升級或隔離"
fi

# 2. 核心版本與執行時間
kver="$(uname -r 2>/dev/null || echo '未知')"
uptime_str="$(uptime -p 2>/dev/null || uptime 2>/dev/null || echo '未知')"
add_result "Kernel" "目前運行核心版本" "$kver" "INFO" "運行時間：$uptime_str"

# 3. 是否處於待重新開機狀態
reboot_needed="否"
if [[ -f /var/run/reboot-required ]]; then
    reboot_needed="是 (/var/run/reboot-required)"
elif command -v needs-restarting >/dev/null 2>&1; then
    if ! needs-restarting -r >/dev/null 2>&1; then
        reboot_needed="是 (needs-restarting)"
    fi
fi
if [[ "$reboot_needed" != "否" ]]; then
    add_result "Patch" "待重新開機" "$reboot_needed" "FAIL" "已安裝核心或系統更新但尚未重新開機，修補目前尚未生效！請儘速安排重開機"
else
    add_result "Patch" "待重新開機" "否" "OK" ""
fi

# 4. CVE-2026-52910 (Linux Kernel BPF reuseport 提權漏洞，已列 CISA KEV) 緩解設定檢查
if [[ -r /proc/sys/kernel/unprivileged_bpf_disabled ]]; then
    bpf_dis="$(cat /proc/sys/kernel/unprivileged_bpf_disabled 2>/dev/null)"
    if [[ "$bpf_dis" == "1" || "$bpf_dis" == "2" ]]; then
        add_result "CVE-2026-52910" "kernel.unprivileged_bpf_disabled" "$bpf_dis (已限制非特權 BPF)" "OK" "已大幅降低非特權本機帳號利用 BPF 核心漏洞提權風險；仍請確認核心已更新至最新修補版"
    else
        add_result "CVE-2026-52910" "kernel.unprivileged_bpf_disabled" "$bpf_dis (允許非特權 BPF)" "FAIL" "CVE-2026-52910 (CISA KEV) 遭積極利用於核心提權！請立即更新核心並將 kernel.unprivileged_bpf_disabled 設為 1 或 2"
    fi
else
    add_result "CVE-2026-52910" "kernel.unprivileged_bpf_disabled" "無法讀取" "INFO" "請確認核心是否支援 BPF 並已更新至最新安全修補版本"
fi

# 5. 非特權 User Namespace 狀態（多數核心 LPE 漏洞常見前置條件）
if [[ -r /proc/sys/kernel/unprivileged_userns_clone ]]; then
    uns="$(cat /proc/sys/kernel/unprivileged_userns_clone 2>/dev/null)"
    if [[ "$uns" == "1" ]]; then
        add_result "Kernel" "unprivileged_userns_clone" "1 (啟用)" "WARN" "若本機不需無特權容器，建議關閉以縮小核心提權攻擊面"
    else
        add_result "Kernel" "unprivileged_userns_clone" "$uns" "OK" ""
    fi
fi

# 6. 系統待安裝之安全更新檢查（唯讀查詢現有套件快取，不主動修改套件庫）
if command -v apt-get >/dev/null 2>&1; then
    sec_cnt="$(apt-get -s upgrade 2>/dev/null | grep -i '^Inst ' | grep -ic 'security' || true)"
    if [[ "${sec_cnt:-0}" -gt 0 ]]; then
        add_result "Patch" "待安裝安全更新 (APT)" "${sec_cnt} 個安全套件待更新" "WARN" "請執行 apt update && apt upgrade 套用最新核心與元件安全修補"
    else
        add_result "Patch" "待安裝安全更新 (APT)" "快取中無待安裝安全更新" "OK" "若久未執行 apt update，建議先更新索引再複查"
    fi
elif command -v dnf >/dev/null 2>&1; then
    sec_cnt="$(dnf -q --cacheonly updateinfo list security 2>/dev/null | grep -Ec 'RHSA|ALSA|RLSA|CVE' || true)"
    if [[ "${sec_cnt:-0}" -gt 0 ]]; then
        add_result "Patch" "待安裝安全更新 (DNF)" "${sec_cnt} 筆安全公告待更新" "WARN" "請執行 dnf update --security 套用安全更新"
    else
        add_result "Patch" "待安裝安全更新 (DNF)" "快取中無待安裝安全公告" "OK" ""
    fi
elif command -v yum >/dev/null 2>&1; then
    sec_cnt="$(yum -q -C updateinfo list security 2>/dev/null | grep -Ec 'RHSA|CESA|CVE' || true)"
    if [[ "${sec_cnt:-0}" -gt 0 ]]; then
        add_result "Patch" "待安裝安全更新 (YUM)" "${sec_cnt} 筆安全公告待更新" "WARN" "請執行 yum update --security 套用安全更新"
    else
        add_result "Patch" "待安裝安全更新 (YUM)" "快取中無待安裝安全公告" "OK" ""
    fi
fi
