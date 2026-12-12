#!/usr/bin/env bash
# 模組名稱：持久化後門、可疑 SUID、WebShell 與異常程序 IOC 檢查
# 功能說明：檢查可疑記憶體／暫存目錄執行程序、近期異常排程任務、網頁目錄近期異動疑似 WebShell，
#          以及近期 SSH 登入失敗暴力破解紀錄。

log_days="${SECCHECK_LOG_DAYS:-14}"

# 1. 檢查由 /tmp、/dev/shm 或已刪除執行檔 (memfd / deleted) 啟動的可疑執行中程序
susp_procs=""
if [[ -d /proc ]]; then
    for p in /proc/[0-9]*; do
        [[ -L "$p/exe" ]] || continue
        exe_target="$(readlink "$p/exe" 2>/dev/null || true)"
        if printf '%s' "$exe_target" | grep -Eq '^(/tmp/|/var/tmp/|/dev/shm/|memfd:)|\(deleted\)$'; then
            # 排除常見系統更新殘留之良性行程（如 systemd / sshd / dockerd）
            if ! printf '%s' "$exe_target" | grep -Eq '/usr/(bin|sbin|lib|libexec)/'; then
                pid="${p#/proc/}"
                cmd="$(tr '\0' ' ' < "$p/cmdline" 2>/dev/null | cut -c1-120 || true)"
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

# 2. 檢查 crontab 中包含遠端下載並直接執行 (curl|sh / wget|bash / base64) 之可疑排程
cron_hits="$(grep -RnsE '(curl|wget)[^|]*\|[[:space:]]*(sh|bash)|base64[[:space:]]+-d|/dev/tcp/' /etc/crontab /etc/cron.d /var/spool/cron 2>/dev/null | head -n 10 || true)"
if [[ -n "$cron_hits" ]]; then
    sample="$(printf '%s\n' "$cron_hits" | head -n 3 | tr '\n' ' ; ')"
    add_result "IOC" "可疑排程任務 (Crontab)" "$sample" "FAIL" "排程內含疑似下載執行或反彈 Shell 語法，請立即人工複查"
else
    add_result "IOC" "可疑排程任務 (Crontab)" "未發現高風險下載執行特徵" "OK" ""
fi

# 3. 檢查常見網頁目錄近期新增或修改之可執行網頁檔（疑似 WebShell）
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

# 4. 檢查近期 SSH 登入失敗次數（暴力破解監測）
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
fi
