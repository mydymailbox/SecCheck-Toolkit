#!/usr/bin/env bash
# 模組名稱：OpenSSH、sudo 與高權限帳號安全檢查
# 功能說明：檢查 OpenSSH 版本與 sshd_config 高風險組態、sudo 版本與免密碼提權設定、
#          UID 0 異常特權帳號及無密碼帳號。

# 1. OpenSSH 版本與設定檢查
if command -v sshd >/dev/null 2>&1 || command -v ssh >/dev/null 2>&1; then
    if command -v ssh >/dev/null 2>&1; then
        ssh_ver="$(ssh -V 2>&1 | head -n1)"
    else
        ssh_ver="$(sshd -V 2>&1 | head -n1)"
    fi
    add_result "SSH" "OpenSSH 版本" "$ssh_ver" "INFO" "請確認已套用發行版最新安全修補（防範遠端記憶體與認證漏洞）"

    # 讀取有效 sshd 設定（優先使用 sshd -T -C 以避開 Match 區塊失敗）
    sshd_dump=""
    if command -v sshd >/dev/null 2>&1; then
        sshd_dump="$(sshd -T -C user=root,host=localhost,addr=127.0.0.1 2>/dev/null || sshd -T 2>/dev/null || true)"
    fi
    if [[ -z "$sshd_dump" && -r /etc/ssh/sshd_config ]]; then
        sshd_dump="$(awk 'BEGIN{IGNORECASE=1} /^[[:space:]]*match[[:space:]]/{exit} !/^[[:space:]]*(#|$)/{print}' /etc/ssh/sshd_config 2>/dev/null || true)"
    fi

    if [[ -n "$sshd_dump" ]]; then
        root_login="$(printf '%s\n' "$sshd_dump" | awk 'tolower($1)=="permitrootlogin"{print tolower($2); exit}')"
        pass_auth="$(printf '%s\n' "$sshd_dump" | awk 'tolower($1)=="passwordauthentication"{print tolower($2); exit}')"
        empty_pw="$(printf '%s\n' "$sshd_dump" | awk 'tolower($1)=="permitemptypasswords"{print tolower($2); exit}')"

        if [[ "$root_login" == "yes" ]]; then
            add_result "SSH" "PermitRootLogin" "yes" "FAIL" "允許 root 直接以密碼 SSH 登入，建議改為 no 或 prohibit-password"
        elif [[ -n "$root_login" ]]; then
            add_result "SSH" "PermitRootLogin" "$root_login" "OK" ""
        fi

        if [[ "$pass_auth" == "yes" ]]; then
            add_result "SSH" "PasswordAuthentication" "yes" "WARN" "啟用密碼登入易受暴力破解，建議改用 SSH 金鑰並搭配 Fail2ban"
        elif [[ -n "$pass_auth" ]]; then
            add_result "SSH" "PasswordAuthentication" "$pass_auth" "OK" ""
        fi

        if [[ "$empty_pw" == "yes" ]]; then
            add_result "SSH" "PermitEmptyPasswords" "yes" "FAIL" "禁止允許空密碼 SSH 登入，請立即設為 no"
        else
            add_result "SSH" "PermitEmptyPasswords" "${empty_pw:-no}" "OK" ""
        fi
    fi
else
    add_result "SSH" "OpenSSH" "未安裝" "INFO" ""
fi

# 2. sudo 版本與 NOPASSWD 規則檢查
if command -v sudo >/dev/null 2>&1; then
    sudo_ver="$(sudo -V 2>/dev/null | head -n1)"
    add_result "Auth" "sudo 版本" "$sudo_ver" "INFO" ""

    if [[ -r /etc/sudoers ]]; then
        # 排除 sudo 規範忽略的 README、含小數點或 ~ 結尾檔案，避免說明文字誤報
        nopw_hits="$(grep -Rns --exclude='README' --exclude='*.*' --exclude='*~' 'NOPASSWD' /etc/sudoers /etc/sudoers.d 2>/dev/null | grep -Ev '^[[:space:]]*#|:[0-9]+:[[:space:]]*#' | head -n 10 || true)"
        if [[ -n "$nopw_hits" ]]; then
            cnt="$(printf '%s\n' "$nopw_hits" | wc -l | tr -d ' ')"
            sample="$(printf '%s\n' "$nopw_hits" | head -n 3 | paste -sd ';' -)"
            add_result "Auth" "sudo NOPASSWD 規則" "發現 ${cnt} 筆（${sample}）" "WARN" "若帳號遭入侵可直接免密提權至 root，請定期檢視最小權限原則"
        else
            add_result "Auth" "sudo NOPASSWD 規則" "未發現" "OK" ""
        fi
    fi
fi

# 3. 檢查非 root 之 UID 0 特權帳號
uid0_users="$(awk -F: '$3==0 && $1!="root"{print $1}' /etc/passwd 2>/dev/null | tr '\n' ',' | sed 's/,$//')"
if [[ -n "$uid0_users" ]]; then
    add_result "Auth" "非 root 之 UID 0 帳號" "$uid0_users" "FAIL" "系統存在 root 以外的最高權限帳號，極可能為後門帳號，請立即核查"
else
    add_result "Auth" "非 root 之 UID 0 帳號" "無" "OK" ""
fi

# 4. 檢查 /etc/shadow 無密碼帳號（需 root 權限）
if [[ -r /etc/shadow ]]; then
    empty_users="$(awk -F: '($2=="" || $2==" "){print $1}' /etc/shadow 2>/dev/null | tr '\n' ',' | sed 's/,$//')"
    if [[ -n "$empty_users" ]]; then
        add_result "Auth" "無密碼本機帳號" "$empty_users" "FAIL" "偵測到空白密碼帳號，請立即鎖定或設定強密碼"
    else
        add_result "Auth" "無密碼本機帳號" "無" "OK" ""
    fi
fi
