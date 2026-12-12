#!/usr/bin/env bash
# 模組名稱：Web 服務、容器、對外監聽埠與防火牆檢查
# 功能說明：盤點 Nginx / Apache / PHP / Docker 服務與版本、檢查對外（0.0.0.0 / ::）監聽之高風險連接埠，
#          並確認本機防火牆（UFW / firewalld / nftables / iptables）運行狀態。

# 1. 常見 Web 與容器服務盤點
if command -v nginx >/dev/null 2>&1; then
    ng_ver="$(nginx -v 2>&1 | head -n1)"
    add_result "Web" "Nginx" "$ng_ver" "INFO" "請確認已關閉 server_tokens 並維持官方安全修補"
fi

if command -v apache2 >/dev/null 2>&1; then
    ap_ver="$(apache2 -v 2>&1 | head -n1)"
    add_result "Web" "Apache HTTP Server" "$ap_ver" "INFO" "請確認已停用不必要模組並維持最新安全修補"
elif command -v httpd >/dev/null 2>&1; then
    ap_ver="$(httpd -v 2>&1 | head -n1)"
    add_result "Web" "Apache HTTP Server (httpd)" "$ap_ver" "INFO" "請確認已停用不必要模組並維持最新安全修補"
fi

if command -v php >/dev/null 2>&1; then
    php_ver="$(php -v 2>/dev/null | head -n1)"
    add_result "Web" "PHP" "$php_ver" "INFO" ""
fi

if command -v docker >/dev/null 2>&1; then
    dk_ver="$(docker --version 2>/dev/null | head -n1)"
    add_result "Container" "Docker" "$dk_ver" "INFO" "請確認未暴露無驗證之 Docker API (2375)"
fi

# 2. 對外監聽連接埠與高風險服務暴露檢查（區分 ss 與 netstat 欄位結構，並正確比對 IPv6 :: 格式）
listen_raw=""
listen_tool=""
if command -v ss >/dev/null 2>&1; then
    listen_raw="$(ss -tulnp 2>/dev/null | tail -n +2 || true)"
    listen_tool="ss"
elif command -v netstat >/dev/null 2>&1; then
    listen_raw="$(netstat -tulnp 2>/dev/null | tail -n +3 || true)"
    listen_tool="netstat"
fi

if [[ -n "$listen_raw" ]]; then
    # 先精準擷取本機監聽位址欄位再比對高危埠，避免合法內網 IPv6 位址誤判為全介面開放
    if [[ "$listen_tool" == "ss" ]]; then
        risky_ports="$(printf '%s\n' "$listen_raw" | awk '$5 ~ /^(0\.0\.0\.0|\*|\[::\]|::):(23|2375|3306|5432|6379|11211|27017)$/{print $1, $5, $7}' | head -n 8 || true)"
    else
        risky_ports="$(printf '%s\n' "$listen_raw" | awk '$4 ~ /^(0\.0\.0\.0|\*|\[::\]|::):(23|2375|3306|5432|6379|11211|27017)$/{print $1, $4, $7}' | head -n 8 || true)"
    fi
    if [[ -n "$risky_ports" ]]; then
        sample="$(printf '%s\n' "$risky_ports" | paste -sd ';' -)"
        add_result "Network" "對外開放之高風險連接埠" "$sample" "FAIL" "偵測到資料庫、快取或明文管理埠綁定於所有介面 (0.0.0.0/::)，建議改綁 127.0.0.1 或以防火牆限制來源 IP"
    else
        add_result "Network" "對外開放之高風險連接埠" "未發現 23/2375/3306/5432/6379/11211/27017 對外全開" "OK" ""
    fi

    open_cnt="$(printf '%s\n' "$listen_raw" | wc -l | tr -d ' ')"
    add_result "Network" "監聽中網路連接埠總數" "${open_cnt} 個" "INFO" ""
fi

# 3. 本機防火牆運行狀態檢查
fw_status="未偵測到啟用中之本機防火牆"
fw_state="WARN"
fw_note="若前端已有雲端安全群組或硬體防火牆，仍建議保留最小化入站控管"

if [[ "$(id -u)" -ne 0 ]]; then
    fw_status="非 root 權限無法完整偵測防火牆狀態"
    fw_state="INFO"
    fw_note="請改以 sudo bash 執行以檢查 UFW / firewalld / nftables / iptables"
elif command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi 'Status: active'; then
    fw_status="UFW 運作中"
    fw_state="OK"
elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state 2>/dev/null | grep -qi 'running'; then
    fw_status="firewalld 運作中"
    fw_state="OK"
elif command -v nft >/dev/null 2>&1 && nft list ruleset 2>/dev/null | grep -qi 'hook input'; then
    fw_status="nftables 已載入入站規則"
    fw_state="OK"
    fw_note="若本機裝有 Docker，請確認 nftables 確實包含主機入站 (input) 限制規則"
elif command -v iptables >/dev/null 2>&1 && (iptables -S INPUT 2>/dev/null | grep -Eq '^-P INPUT (DROP|REJECT)' || [[ "$(iptables -S INPUT 2>/dev/null | wc -l)" -gt 1 ]]); then
    fw_status="iptables INPUT 鏈已載入規則"
    fw_state="OK"
    fw_note="若本機裝有 Docker，請留意 Docker 會直接操作 FORWARD 鏈，建議確認暴露埠控管"
fi

add_result "Firewall" "Linux 本機防火牆" "$fw_status" "$fw_state" "$fw_note"
