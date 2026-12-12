#!/usr/bin/env bash
# 模組名稱：持久化後門、可疑 SUID、WebShell 與異常程序 IOC 檢查
# 功能說明：檢查可疑記憶體／暫存目錄執行程序、可疑 SUID 檔案、近期異常排程任務、
#          網頁目錄近期異動疑似 WebShell，以及近期 SSH 登入失敗暴力破解紀錄。

log_days="${SECCHECK_LOG_DAYS:-14}"

# 1. 檢查由 /tmp、/dev/shm 或已刪除執行檔 (memfd / deleted) 啟動的可疑執行中程序
susp_procs=""
if [[ -d /proc ]]; then
    for p in /proc/[0-9]*; do
        [[ -L "$p/exe" ]] || continue
        exe_target="$(readlink "$p/exe" 2>/dev/null || true)"
        if printf '%s' "$exe_target" | grep -Eq '^(/tmp/|/var/tmp/|/dev/shm/|memfd:)|\(deleted\)$'; then
            # 排除合法系統與商用代理程式更新後尚未重啟之良性殘留路徑，避免誤報木馬
            if ! printf '%s' "$exe_target" | grep -Eq '^(/usr(/local)?|/opt|/snap|/var/lib)?/(bin|sbin|lib|lib64|libexec)/|^/(opt|snap)/'; then
                pid="${p#/proc/}"
                cmd=""
                if [[ -r "$p/cmdline" ]]; then
                    cmd="$(tr '\0' ' ' 2>/dev/null < "$p/cmdline" | cut -c1-120 || true)"
                fi
                susp_procs="${susp_procs}[PID ${pid}] ${exe_target} (${cmd}) ; "
            fi
        fi
    done
fi

if [[ -n "$susp_procs" ]]; then
    add_result "IOC" "異常路徑或無檔案執行程序" "${susp_procs:0:400}" "FAIL" "偵測到由暫存目錄或記憶體執行之可疑程序，疑似惡意程式或挖礦木馬，請立即調查"
else
    add_result "IOC" "異常路徑或無檔案執行程序" "未發現" "OK" ""
fi

# 2. 檢查暫存區與家目錄下異常 root 擁有之 SUID 提權後門檔案（非 root 擁有無法提權至 root）
suid_dirs=(/tmp /var/tmp /dev/shm /home /var/www)
suid_hits=""
suid_cnt=0
for sd in "${suid_dirs[@]}"; do
    [[ -d "$sd" ]] || continue
    found_suid="$(find "$sd" -xdev -type f -user root -perm -4000 2>/dev/null | head -n 10 || true)"
    if [[ -n "$found_suid" ]]; then
        while IFS= read -r sf; do
            [[ -z "$sf" ]] && continue
            suid_cnt=$((suid_cnt + 1))
            if [[ "$suid_cnt" -le 5 ]]; then
                suid_hits="${suid_hits}${sf} ; "
            fi
        done <<< "$found_suid"
    fi
done

if [[ "$suid_cnt" -gt 0 ]]; then
    add_result "IOC" "高風險目錄可疑 SUID 檔案 (root)" "共 ${suid_cnt} 個（${suid_hits}）" "FAIL" "在暫存、家目錄或網頁目錄發現 root 擁有的 SUID 檔案，極可能為提權後門，請立即核查"
else
    add_result "IOC" "高風險目錄可疑 SUID 檔案 (root)" "未發現" "OK" ""
fi

# 3. 檢查 crontab 與定期排程目錄中包含遠端下載執行或反彈 Shell 之可疑排程（排除註解行與合法解碼）
cron_targets=()
for ct in /etc/crontab /etc/cron.d /var/spool/cron /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly; do
    [[ -e "$ct" ]] && cron_targets+=("$ct")
done

cron_hits=""
if [[ "${#cron_targets[@]}" -gt 0 ]]; then
    cron_hits="$(grep -RnsE '(curl|wget)[^|]*\|[[:space:]]*(sh|bash)|base64[[:space:]]+-d[^|]*\|[[:space:]]*(sh|bash)|/dev/tcp/' "${cron_targets[@]}" 2>/dev/null | grep -Ev '^[^:]+:[0-9]+:[[:space:]]*#' | head -n 10 || true)"
fi

if [[ -n "$cron_hits" ]]; then
    sample="$(printf '%s\n' "$cron_hits" | head -n 3 | paste -sd ';' -)"
    add_result "IOC" "可疑排程任務 (Crontab)" "$sample" "FAIL" "排程內含疑似下載執行或反彈 Shell 語法，請立即人工複查"
else
    add_result "IOC" "可疑排程任務 (Crontab)" "未發現高風險下載執行特徵" "OK" ""
fi

# 4. 檢查常見網頁目錄近期新增或修改之可執行網頁檔（疑似 WebShell）
web_dirs=(/var/www /usr/share/nginx/html /srv/www)
ws_hits=""
ws_cnt=0
for d in "${web_dirs[@]}"; do
    [[ -d "$d" ]] || continue
    found="$(find "$d" -type f \( -name '*.php' -o -name '*.phtml' -o -name '*.jsp' -o -name '*.jspx' -o -name '*.py' -o -name '*.sh' \) -mtime "-${log_days}" 2>/dev/null | head -n 20 || true)"
    if [[ -n "$found" ]]; then
        while IFS= read -r f; do
            [[ -z "$f" ]] && continue
            ws_cnt=$((ws_cnt + 1))
            if [[ "$ws_cnt" -le 5 ]]; then
                ws_hits="${ws_hits}${f} ; "
            fi
        done <<< "$found"
    fi
done

if [[ "$ws_cnt" -gt 0 ]]; then
    add_result "WebShell" "網頁目錄近期異動檔 (近 ${log_days} 天)" "共 ${ws_cnt} 個（前 5 筆：${ws_hits}）" "WARN" "請比對是否為正常部署作業，並檢查是否含 webshell 後門"
else
    add_result "WebShell" "網頁目錄近期異動檔 (近 ${log_days} 天)" "無" "OK" ""
fi

# 5. 檢查近期 SSH 登入失敗次數（優先讀取 auth.log / secure，無傳統日誌時自動改用 journalctl）
auth_log=""
if [[ -r /var/log/auth.log ]]; then
    auth_log="/var/log/auth.log"
elif [[ -r /var/log/secure ]]; then
    auth_log="/var/log/secure"
fi

if [[ -n "$auth_log" ]]; then
    fail_cnt="$(grep -cE 'Failed password|Invalid user' "$auth_log" 2>/dev/null || true)"
    if [[ "${fail_cnt:-0}" -ge 100 ]]; then
        add_result "Log" "SSH 登入失敗次數 ($auth_log)" "${fail_cnt} 次" "WARN" "偵測到大量 SSH 登入失敗，建議確認已停用密碼登入並限制來源 IP 或啟用 Fail2ban"
    else
        add_result "Log" "SSH 登入失敗次數 ($auth_log)" "${fail_cnt:-0} 次" "INFO" ""
    fi
elif command -v journalctl >/dev/null 2>&1; then
    fail_cnt="$(journalctl -u ssh -u sshd --since "${log_days} days ago" --no-pager 2>/dev/null | grep -cE 'Failed password|Invalid user' || true)"
    if [[ "${fail_cnt:-0}" -ge 100 ]]; then
        add_result "Log" "SSH 登入失敗次數 (journalctl 近 ${log_days} 天)" "${fail_cnt} 次" "WARN" "偵測到大量 SSH 登入失敗，建議確認已停用密碼登入並限制來源 IP 或啟用 Fail2ban"
    else
        add_result "Log" "SSH 登入失敗次數 (journalctl 近 ${log_days} 天)" "${fail_cnt:-0} 次" "INFO" ""
    fi
fi
