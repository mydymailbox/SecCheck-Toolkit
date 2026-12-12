#!/usr/bin/env bash
# 函式庫名稱：Linux 資安檢查報告產生器
# 功能說明：收集各模組回報結果、於終端機彩色輸出，並匯出 UTF-8 編碼之 CSV 與互動式 HTML 報告。

# 以分隔符號暫存所有結果紀錄（欄位：Computer|Category|Item|Value|Status|Note）
SECCHECK_RECORDS_FILE=""
SECCHECK_FAIL_COUNT=0
SECCHECK_WARN_COUNT=0
SECCHECK_OK_COUNT=0
SECCHECK_INFO_COUNT=0

# 初始化暫存結果檔
init_report_store() {
    SECCHECK_RECORDS_FILE="$(mktemp /tmp/seccheck_records.XXXXXX)"
    SECCHECK_FAIL_COUNT=0
    SECCHECK_WARN_COUNT=0
    SECCHECK_OK_COUNT=0
    SECCHECK_INFO_COUNT=0
}

# 清理暫存結果檔
cleanup_report_store() {
    if [[ -n "${SECCHECK_RECORDS_FILE:-}" && -f "$SECCHECK_RECORDS_FILE" ]]; then
        rm -f "$SECCHECK_RECORDS_FILE"
    fi
}

# 去除欄位中的換行與分隔字元，確保匯出格式穩定
sanitize_field() {
    printf '%s' "$1" | tr '\r\n' '  ' | sed 's/|/｜/g'
}

# 供所有檢查模組呼叫的統一結果回報函式
# 參數：類別 項目 數值 狀態(OK/INFO/WARN/FAIL) 備註
add_result() {
    local cat item val st note host
    host="$(hostname 2>/dev/null || echo 'linux-host')"
    cat="$(sanitize_field "${1:-}")"
    item="$(sanitize_field "${2:-}")"
    val="$(sanitize_field "${3:-}")"
    st="${4:-INFO}"
    note="$(sanitize_field "${5:-}")"

    case "$st" in
        FAIL) SECCHECK_FAIL_COUNT=$((SECCHECK_FAIL_COUNT + 1)) ;;
        WARN) SECCHECK_WARN_COUNT=$((SECCHECK_WARN_COUNT + 1)) ;;
        OK)   SECCHECK_OK_COUNT=$((SECCHECK_OK_COUNT + 1)) ;;
        *)    st="INFO"; SECCHECK_INFO_COUNT=$((SECCHECK_INFO_COUNT + 1)) ;;
    esac

    printf '%s|%s|%s|%s|%s|%s\n' "$host" "$cat" "$item" "$val" "$st" "$note" >> "$SECCHECK_RECORDS_FILE"
}

# 將文字進行 CSV 跳脫
csv_escape() {
    local s="$1"
    s="${s//\"/\"\"}"
    printf '"%s"' "$s"
}

# 將文字進行 HTML 實體編碼（使用 sed 以相容 Bash 4.x 至 5.3+，避免 patsub_replacement 導致 & 展開異常）
html_escape() {
    printf '%s' "$1" | sed 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g; s/"/\&quot;/g; s/'"'"'/\&#39;/g'
}

# 輸出主控台彩色摘要與結果明細
print_console_report() {
    local host c_red c_yel c_grn c_gry c_cyn c_rst
    host="$(hostname 2>/dev/null || echo 'linux-host')"
    c_red='\033[0;31m'; c_yel='\033[0;33m'; c_grn='\033[0;32m'
    c_gry='\033[0;90m'; c_cyn='\033[0;36m'; c_rst='\033[0m'

    printf "\n${c_cyn}======================================================================${c_rst}\n"
    printf "${c_cyn} %s${c_rst}\n" "$host"
    printf "${c_cyn}======================================================================${c_rst}\n"

    while IFS='|' read -r _h cat item val st note; do
        local col="$c_rst"
        case "$st" in
            FAIL) col="$c_red" ;;
            WARN) col="$c_yel" ;;
            OK)   col="$c_grn" ;;
            INFO) col="$c_gry" ;;
        esac
        printf "${col}[%-4s] %-16s %s = %s${c_rst}\n" "$st" "$cat" "$item" "$val"
        if [[ -n "$note" && ( "$st" == "FAIL" || "$st" == "WARN" ) ]]; then
            printf "${c_gry}        -> %s${c_rst}\n" "$note"
        fi
    done < "$SECCHECK_RECORDS_FILE"

    local sum_col="$c_grn"
    if [[ "$SECCHECK_FAIL_COUNT" -gt 0 ]]; then
        sum_col="$c_red"
    elif [[ "$SECCHECK_WARN_COUNT" -gt 0 ]]; then
        sum_col="$c_yel"
    fi
    printf "\n${sum_col}  小計：FAIL %d / WARN %d / OK %d / INFO %d${c_rst}\n" \
        "$SECCHECK_FAIL_COUNT" "$SECCHECK_WARN_COUNT" "$SECCHECK_OK_COUNT" "$SECCHECK_INFO_COUNT"
}

# 匯出 CSV 與互動式 HTML 報告
export_reports() {
    local out_dir="$1"
    local run_mode="$2"
    local tool_ver="$3"
    local loaded_mods="$4"
    local host stamp safe_host csv_path html_path

    mkdir -p "$out_dir"
    host="$(hostname 2>/dev/null || echo 'linux-host')"
    safe_host="$(printf '%s' "$host" | sed 's/[^a-zA-Z0-9._-]/_/g')"
    stamp="$(date '+%Y%m%d_%H%M')"

    csv_path="${out_dir}/${safe_host}_SecCheck_Linux_${stamp}.csv"
    html_path="${out_dir}/${safe_host}_SecCheck_Linux_${stamp}.html"

    # 1. 寫入帶 UTF-8 BOM 之 CSV，確保 Excel 直接開啟中文不亂碼
    printf '\xEF\xBB\xBF' > "$csv_path"
    printf '"Computer","Category","Item","Value","Status","Note"\n' >> "$csv_path"
    while IFS='|' read -r h cat item val st note; do
        printf '%s,%s,%s,%s,%s,%s\n' \
            "$(csv_escape "$h")" "$(csv_escape "$cat")" "$(csv_escape "$item")" \
            "$(csv_escape "$val")" "$(csv_escape "$st")" "$(csv_escape "$note")" >> "$csv_path"
    done < "$SECCHECK_RECORDS_FILE"

    # 2. 計算綜合風險等級與標題
    local card_cls="OK" headline="系統安全狀態良好 — 維持定期更新與監控即可"
    if [[ "$SECCHECK_FAIL_COUNT" -gt 0 ]]; then
        card_cls="CRIT"
        headline="高風險：偵測到 ${SECCHECK_FAIL_COUNT} 項嚴重漏洞或安全異常，請立即處理！"
    elif [[ "$SECCHECK_WARN_COUNT" -gt 0 ]]; then
        card_cls="WARN"
        headline="中度風險：偵測到 ${SECCHECK_WARN_COUNT} 項待複查或建議強化項目"
    fi

    # 3. 寫入互動式 HTML 報告（與 Windows 版維持一致視覺風格與篩選功能）
    local now_str
    now_str="$(date '+%Y-%m-%d %H:%M')"
    cat > "$html_path" <<EOF
<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<title>SecCheck-Toolkit Linux 資安漏洞檢查報告</title>
<style>
body{font-family:"Microsoft JhengHei","Noto Sans TC",sans-serif;font-size:13px;margin:20px;line-height:1.55;color:#222}
table{border-collapse:collapse;width:100%}th,td{border:1px solid #ccc;padding:4px 6px;vertical-align:top;word-break:break-word}
th{background:#333;color:#fff;position:sticky;top:0}
td.FAIL{background:#f8d7da;color:#721c24;font-weight:bold}td.WARN{background:#fff3cd;color:#856404;font-weight:bold}
td.OK{background:#d4edda;color:#155724}td.INFO{color:#666}
.meta{color:#455a64;font-size:12.5px;margin-bottom:10px}
.toolbar{margin:10px 0 12px 0;display:flex;gap:8px;align-items:center}
.toolbar button{padding:5px 12px;border:1px solid #888;border-radius:4px;background:#fff;cursor:pointer;font-family:inherit;font-size:13px}
.toolbar button.active{background:#1b3a57;color:#fff;border-color:#1b3a57;font-weight:bold}
.action-card{margin:12px 0;padding:12px 16px;border-radius:6px;border-left:6px solid #2e7d32;background:#f1f8f2}
.action-card.CRIT{border-left-color:#c62828;background:#fdf2f2}
.action-card.WARN{border-left-color:#f9a825;background:#fffdf0}
.action-card h3{margin:0 0 6px 0;font-size:15px}
</style>
</head>
<body>
<h2>SecCheck-Toolkit Linux 資安漏洞檢查報告 (v$(html_escape "$tool_ver"))</h2>
<p class="meta">產生時間：$(html_escape "$now_str")　主機名稱：$(html_escape "$host")　執行模式：$(html_escape "$run_mode")<br/>已載入模組：$(html_escape "$loaded_mods")</p>
<ul><li><b>$(html_escape "$host")</b>：FAIL ${SECCHECK_FAIL_COUNT} / WARN ${SECCHECK_WARN_COUNT} / OK ${SECCHECK_OK_COUNT} / INFO ${SECCHECK_INFO_COUNT}</li></ul>
<div class="action-card ${card_cls}">
  <h3>$(html_escape "$host") — $(html_escape "$headline")</h3>
  <p>請優先篩選「僅看 FAIL」檢視立即修補項目，特別留意 Linux Kernel 漏洞（如 CVE-2026-52910）、SSH 安全設定與異常持久化項目。</p>
</div>
<div class="toolbar">
  <span>快速篩選：</span>
  <button type="button" class="active" onclick="filterRows('ALL',this)">顯示全部</button>
  <button type="button" onclick="filterRows('FAIL',this)">僅看 FAIL</button>
  <button type="button" onclick="filterRows('FW',this)">僅看 FAIL + WARN</button>
</div>
<table>
<thead><tr><th>Computer</th><th>Category</th><th>Item</th><th>Value</th><th>Status</th><th>Note</th></tr></thead>
<tbody>
EOF

    while IFS='|' read -r h cat item val st note; do
        printf '<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td class="%s">%s</td><td>%s</td></tr>\n' \
            "$(html_escape "$h")" "$(html_escape "$cat")" "$(html_escape "$item")" \
            "$(html_escape "$val")" "$(html_escape "$st")" "$(html_escape "$st")" "$(html_escape "$note")" >> "$html_path"
    done < "$SECCHECK_RECORDS_FILE"

    cat >> "$html_path" <<'EOF'
</tbody>
</table>
<script>
function filterRows(mode, btn){
  var btns = document.querySelectorAll('.toolbar button');
  for (var i = 0; i < btns.length; i++) btns[i].classList.remove('active');
  if (btn) btn.classList.add('active');
  var rows = document.querySelectorAll('table tbody tr');
  for (var r = 0; r < rows.length; r++){
    var td = rows[r].cells[4];
    if (!td) continue;
    var st = td.textContent.trim();
    var show = (mode === 'ALL') || (mode === 'FAIL' && st === 'FAIL') || (mode === 'FW' && (st === 'FAIL' || st === 'WARN'));
    rows[r].style.display = show ? '' : 'none';
  }
}
</script>
</body>
</html>
EOF

    SECCHECK_LAST_HTML="$html_path"
    printf '\n\033[0;36m報告已輸出：\033[0m\n'
    printf '  %s\n' "$csv_path"
    printf '  %s\n' "$html_path"
}
