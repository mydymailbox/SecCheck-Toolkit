#!/usr/bin/env bash
# 函式庫名稱：Linux 資安檢查報告產生器
# 功能說明：收集各模組回報結果、於終端機彩色輸出，並匯出 UTF-8 編碼之 CSV 與現代化儀表板互動式 HTML 報告。

# 以分隔符號暫存所有結果紀錄（欄位：Computer|Category|Item|Value|Status|Note）
SECCHECK_RECORDS_FILE=""
SECCHECK_LAST_HTML=""
SECCHECK_FAIL_COUNT=0
SECCHECK_WARN_COUNT=0
SECCHECK_OK_COUNT=0
SECCHECK_INFO_COUNT=0

# 初始化暫存結果檔
init_report_store() {
    SECCHECK_RECORDS_FILE="$(mktemp /tmp/seccheck_records.XXXXXX)"
    SECCHECK_LAST_HTML=""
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

# 匯出 CSV 與現代化儀表板互動式 HTML 報告
export_reports() {
    local out_dir="$1"
    local run_mode="$2"
    local tool_ver="$3"
    local loaded_mods="$4"
    local default_lang="${5:-zh}"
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

    # 2. 計算 KPI 統計數據與安全健康評分 (0~100)
    local total_cnt fw_cnt score score_cls score_lbl card_cls headline now_str
    total_cnt=$((SECCHECK_FAIL_COUNT + SECCHECK_WARN_COUNT + SECCHECK_OK_COUNT + SECCHECK_INFO_COUNT))
    fw_cnt=$((SECCHECK_FAIL_COUNT + SECCHECK_WARN_COUNT))
    score=$((100 - SECCHECK_FAIL_COUNT * 20 - SECCHECK_WARN_COUNT * 5))
    if [[ "$score" -lt 0 ]]; then score=0; fi
    if [[ "$score" -gt 100 ]]; then score=100; fi

    card_cls="OK"
    score_cls="ok"
    score_lbl="良好"
    score_lbl_en="Good"
    headline="系統安全狀態良好 — 維持定期更新與監控即可"
    headline_en="System Security Healthy — Continue Routine Updates & Monitoring"
    if [[ "$SECCHECK_FAIL_COUNT" -gt 0 ]]; then
        card_cls="CRIT"
        score_cls="crit"
        score_lbl="高風險"
        score_lbl_en="High Risk"
        headline="高風險：偵測到 ${SECCHECK_FAIL_COUNT} 項嚴重漏洞或安全異常，請立即處理！"
        headline_en="HIGH RISK: ${SECCHECK_FAIL_COUNT} Critical Vulnerability or Security Anomaly Detected — Immediate Action Required!"
    elif [[ "$SECCHECK_WARN_COUNT" -gt 0 ]]; then
        card_cls="WARN"
        score_cls="warn"
        score_lbl="需複查"
        score_lbl_en="Review Needed"
        headline="中度風險：偵測到 ${SECCHECK_WARN_COUNT} 項待複查或建議強化項目"
        headline_en="MEDIUM RISK: ${SECCHECK_WARN_COUNT} Warning or Hardening Item(s) Need Manual Review"
    fi
    local run_mode_en="Offline Local Mode"
    if printf '%s' "$run_mode" | grep -q '線上'; then
        run_mode_en="Online GitHub Mode"
    fi

    now_str="$(date '+%Y-%m-%d %H:%M')"

    # 組合已載入模組之膠囊標籤與計數
    local mod_badges="" mod_cnt=0
    if [[ -n "$loaded_mods" ]]; then
        local old_ifs="$IFS"
        IFS='、'
        for m in $loaded_mods; do
            [[ -z "$m" ]] && continue
            mod_cnt=$((mod_cnt + 1))
            mod_badges="${mod_badges}<span class='mod-badge tr-cell'>$(html_escape "$m")</span>"
        done
        IFS="$old_ifs"
    fi

    # 組合繁體中文與英文兩份一鍵複製純文字摘要
    local clip_text clip_text_en
    clip_text="$(printf '【SecCheck-Toolkit Linux 資安檢查摘要】(v%s)\n掃描時間：%s | 模式：%s\n主機名稱：%s\n整體統計：健康評分 %d 分（%s）｜FAIL %d / WARN %d / OK %d / 總計 %d 項\n綜合判定：%s' \
        "$tool_ver" "$now_str" "$run_mode" "$host" "$score" "$score_lbl" "$SECCHECK_FAIL_COUNT" "$SECCHECK_WARN_COUNT" "$SECCHECK_OK_COUNT" "$total_cnt" "$headline")"
    clip_text_en="$(printf '[SecCheck-Toolkit Linux Security Audit Summary] (v%s)\nScan Time: %s | Mode: %s\nHost: %s\nSummary: Health Score %d/100 (%s) | FAIL %d / WARN %d / OK %d / Total %d\nAssessment: %s' \
        "$tool_ver" "$now_str" "$run_mode_en" "$host" "$score" "$score_lbl_en" "$SECCHECK_FAIL_COUNT" "$SECCHECK_WARN_COUNT" "$SECCHECK_OK_COUNT" "$total_cnt" "$headline_en")"

    # 3. 寫入現代化儀表板互動式 HTML 報告（與 Windows 版維持一致風格與互動功能）
    cat > "$html_path" <<EOF
<!DOCTYPE html>
<html lang="zh-Hant">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>SecCheck-Toolkit Linux 資安漏洞檢查報告 (v$(html_escape "$tool_ver"))</title>
<style>
:root{
  --bg:#fafafa;--surface:#ffffff;--surface-subtle:#f4f4f5;--ink:#09090b;--ink-2:#3f3f46;--muted:#71717a;
  --border:#e4e4e7;--border-strong:#d4d4d8;
  --red:#b91c1c;--red-dot:#dc2626;--red-bg:#fef2f2;--red-bd:#fecaca;
  --amber:#b45309;--amber-dot:#d97706;--amber-bg:#fffbeb;--amber-bd:#fde68a;
  --green:#15803d;--green-dot:#16a34a;--green-bg:#f0fdf4;--green-bd:#bbf7d0;
  --info:#52525b;--info-dot:#a1a1aa;--info-bg:#f4f4f5;--info-bd:#e4e4e7;
  --mono:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,"Liberation Mono",monospace;
}
*{box-sizing:border-box}
html{-webkit-font-smoothing:antialiased;-moz-osx-font-smoothing:grayscale}
body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","Microsoft JhengHei","Noto Sans TC",sans-serif;font-size:13.5px;margin:0;padding:28px 24px 48px;background:var(--bg);color:var(--ink);line-height:1.55}
.container{max-width:1380px;margin:0 auto}
.header{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:flex-end;gap:16px;padding-bottom:20px;border-bottom:1px solid var(--border)}
.brand-kicker{font-family:var(--mono);font-size:11.5px;font-weight:600;letter-spacing:.06em;text-transform:uppercase;color:var(--muted);margin-bottom:4px}
.header h1{margin:0;font-size:22px;font-weight:700;letter-spacing:-.02em;color:var(--ink);text-wrap:balance}
.header .sub{margin-top:8px;font-size:12.5px;color:var(--muted);display:flex;flex-wrap:wrap;gap:6px 16px;font-variant-numeric:tabular-nums}
.header-actions{display:flex;gap:8px;flex-wrap:wrap}
.btn-top{border:1px solid var(--border-strong);background:var(--surface);color:var(--ink-2);padding:7px 13px;border-radius:6px;cursor:pointer;font-family:inherit;font-size:12.5px;font-weight:600;box-shadow:0 1px 2px rgba(0,0,0,.03);transition-property:background-color,border-color,color,transform;transition-duration:150ms;transition-timing-function:ease-out}
.btn-top:hover{background:var(--surface-subtle);border-color:#a1a1aa;color:var(--ink)}
.btn-top:active{transform:scale(.98)}
.btn-top.copied{background:var(--ink);border-color:var(--ink);color:#fff}
.kpi-grid{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));margin-top:20px;background:var(--surface);border:1px solid var(--border);border-radius:8px;overflow:hidden;box-shadow:0 1px 2px rgba(0,0,0,.02)}
.kpi{padding:16px 20px;border-right:1px solid var(--border)}
.kpi:last-child{border-right:none}
.kpi .label{font-size:12px;color:var(--muted);font-weight:500}
.kpi .num{font-size:26px;font-weight:700;margin-top:4px;line-height:1.15;letter-spacing:-.02em;font-variant-numeric:tabular-nums;color:var(--ink)}
.kpi.crit .num{color:var(--red)}.kpi.warn .num{color:var(--amber)}.kpi.ok .num{color:var(--green)}
.kpi .hint{font-size:11.5px;color:var(--muted);margin-top:4px}
@media(max-width:860px){.kpi-grid{grid-template-columns:repeat(2,minmax(0,1fr))}.kpi{border-bottom:1px solid var(--border)}}
.tabs{display:flex;gap:24px;margin-top:22px;border-bottom:1px solid var(--border)}
.tab-btn{padding:10px 2px;border:none;border-bottom:2px solid transparent;background:transparent;color:var(--muted);cursor:pointer;font-family:inherit;font-size:13.5px;font-weight:600;margin-bottom:-1px;transition-property:color,border-color;transition-duration:150ms;transition-timing-function:ease-out}
.tab-btn:hover{color:var(--ink)}
.tab-btn.active{color:var(--ink);border-bottom-color:var(--ink)}
.tab-pane{display:none}
.tab-pane.active{display:block}
.action-card{margin-top:18px;padding:14px 18px;border-radius:8px;border:1px solid var(--border);border-left:3px solid var(--green-dot);background:var(--surface)}
.action-card.CRIT{border-color:var(--red-bd);border-left-color:var(--red-dot);background:#fffafa}
.action-card.WARN{border-color:var(--amber-bd);border-left-color:var(--amber-dot);background:#fffdf7}
.action-card h3{margin:0 0 6px 0;font-size:14px;font-weight:700;color:var(--ink);text-wrap:balance}
.action-card p{margin:4px 0 0 0;color:var(--ink-2);text-wrap:pretty}
.panel{margin-top:16px;background:var(--surface);border:1px solid var(--border);border-radius:8px;overflow:hidden;box-shadow:0 1px 2px rgba(0,0,0,.02)}
.toolbar{padding:10px 14px;border-bottom:1px solid var(--border);background:var(--surface);display:flex;flex-wrap:wrap;gap:8px;align-items:center;justify-content:space-between}
.tool-group{display:flex;flex-wrap:wrap;gap:6px;align-items:center}
.toolbar button{padding:5px 10px;border:1px solid var(--border);border-radius:6px;background:var(--surface);color:var(--ink-2);cursor:pointer;font-family:inherit;font-size:12px;font-weight:600;font-variant-numeric:tabular-nums;transition-property:background-color,border-color,color,transform;transition-duration:140ms;transition-timing-function:ease-out}
.toolbar button:hover{background:var(--surface-subtle);border-color:var(--border-strong);color:var(--ink)}
.toolbar button:active{transform:scale(.98)}
.toolbar button.active{background:var(--ink);color:#fff;border-color:var(--ink)}
.toolbar input[type="search"],.toolbar select{padding:5px 10px;border:1px solid var(--border);border-radius:6px;font-family:inherit;font-size:12.5px;background:var(--surface);color:var(--ink);transition-property:border-color;transition-duration:140ms}
.toolbar input[type="search"]:focus,.toolbar select:focus{outline:none;border-color:#71717a}
.toolbar input[type="search"]{min-width:220px}
.count-tag{font-size:12px;color:var(--muted);font-variant-numeric:tabular-nums;margin-left:4px}
.table-wrap{overflow-x:auto}
table{border-collapse:collapse;width:100%;font-size:13px}
thead th{background:var(--surface-subtle);color:var(--ink-2);text-align:left;padding:9px 12px;border-bottom:1px solid var(--border);position:sticky;top:0;z-index:2;font-size:12px;font-weight:600;letter-spacing:.01em;white-space:nowrap}
tbody td{border-bottom:1px solid #f1f1f3;padding:9px 12px;vertical-align:top;word-break:break-word;font-variant-numeric:tabular-nums}
tbody tr:last-child td{border-bottom:none}
tbody tr:hover{background:#f9f9fb}
td.col-host{white-space:nowrap;font-family:var(--mono);font-size:12px;font-weight:600;color:var(--ink)}
td.col-cat{white-space:nowrap;color:var(--ink-2);font-weight:600;font-size:12.5px}
td.col-item{min-width:170px;color:var(--ink)}
td.col-val{max-width:460px;color:var(--ink-2)}
td.col-status{white-space:nowrap;text-align:left}
td.col-note{color:var(--muted);min-width:200px;text-wrap:pretty}
.badge{display:inline-flex;align-items:center;gap:5px;padding:2px 8px;border-radius:5px;font-family:var(--mono);font-size:11px;font-weight:700;letter-spacing:.03em;border:1px solid transparent}
.badge::before{content:"";width:6px;height:6px;border-radius:50%;flex-shrink:0}
.badge.FAIL{background:var(--red-bg);color:var(--red);border-color:var(--red-bd)}.badge.FAIL::before{background:var(--red-dot)}
.badge.WARN{background:var(--amber-bg);color:var(--amber);border-color:var(--amber-bd)}.badge.WARN::before{background:var(--amber-dot)}
.badge.OK{background:var(--green-bg);color:var(--green);border-color:var(--green-bd)}.badge.OK::before{background:var(--green-dot)}
.badge.INFO{background:var(--info-bg);color:var(--info);border-color:var(--info-bd)}.badge.INFO::before{background:var(--info-dot)}
.advisory-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(440px,1fr));gap:14px;margin-top:18px}
.adv-card{background:var(--surface);border:1px solid var(--border);border-radius:8px;padding:18px 20px;display:flex;flex-direction:column;gap:8px;box-shadow:0 1px 2px rgba(0,0,0,.02)}
.adv-head{display:flex;justify-content:space-between;align-items:flex-start;gap:10px;flex-wrap:wrap}
.adv-title{margin:0;font-size:14.5px;font-weight:700;color:var(--ink);letter-spacing:-.01em;text-wrap:balance}
.adv-tags{display:flex;flex-wrap:wrap;gap:6px;align-items:center}
.adv-pill{display:inline-block;padding:2px 7px;border-radius:4px;font-family:var(--mono);font-size:11px;font-weight:600}
.adv-pill.sev-CRITICAL{background:var(--red-bg);color:var(--red);border:1px solid var(--red-bd)}
.adv-pill.sev-HIGH{background:#fff7ed;color:#c2410c;border:1px solid #fed7aa}
.adv-pill.sev-BASELINE{background:var(--surface-subtle);color:var(--ink-2);border:1px solid var(--border)}
.adv-pill.kev{background:var(--red);color:#fff}
.adv-pill.date{background:var(--surface);color:var(--muted);border:1px solid var(--border)}
.adv-pill.cve{background:var(--surface-subtle);color:var(--ink);border:1px solid var(--border-strong)}
.adv-sec{font-size:13px;color:var(--ink-2);line-height:1.6;text-wrap:pretty}
.adv-sec b{color:var(--ink);font-weight:600}
.adv-incident{background:var(--bg);border-left:2px solid var(--border-strong);padding:8px 12px;border-radius:0 4px 4px 0;font-size:12.5px;color:var(--ink-2);text-wrap:pretty}
.adv-card.CRITICAL .adv-incident{background:#fffafa;border-left-color:var(--red-dot);color:#7f1d1d}
.lang-en{display:none}
body.is-en .lang-zh{display:none}
body.is-en .lang-en{display:block}
@media print{
  body{background:#fff;padding:0;font-size:11.5px}
  .header-actions,.toolbar,.tabs{display:none!important}
  .tab-pane{display:block!important}
  .kpi,.action-card,.badge,.adv-card,.adv-pill{-webkit-print-color-adjust:exact;print-color-adjust:exact}
  .panel{box-shadow:none;border:1px solid #d4d4d8}
  tr,.adv-card{page-break-inside:avoid}
}
</style>
</head>
<body>
<div class="container">
  <div class="header">
    <div>
      <div class="brand-kicker">SECCHECK-TOOLKIT · LINUX SECURITY AUDIT · v$(html_escape "$tool_ver")</div>
      <h1 data-i18n="title">SecCheck-Toolkit Linux 資安漏洞檢查報告 (v$(html_escape "$tool_ver"))</h1>
      <div class="sub">
        <span><span data-i18n="lblTime">產生時間：</span>$(html_escape "$now_str")</span>
        <span><span data-i18n="lblHost">主機名稱：</span>$(html_escape "$host")</span>
        <span><span data-i18n="lblMode">執行模式：</span><span data-i18n="modeText">$(html_escape "$run_mode")</span></span>
      </div>
    </div>
    <div class="header-actions">
      <button type="button" class="btn-top" data-i18n="btnLang" onclick="toggleLang()">English</button>
      <button type="button" class="btn-top" data-i18n="btnCopy" onclick="copySummary(this)">複製回報摘要</button>
      <button type="button" class="btn-top" data-i18n="btnPrint" onclick="window.print()">列印 / PDF</button>
    </div>
  </div>

  <div class="kpi-grid">
    <div class="kpi ${score_cls}"><div class="label" data-i18n="kpiScore">安全健康評分</div><div class="num">${score} <span style="font-size:14px;font-weight:600">/ 100</span></div><div class="hint" data-i18n="kpiScoreHint">整體評估：${score_lbl}</div></div>
    <div class="kpi crit"><div class="label" data-i18n="kpiFail">FAIL 嚴重異常</div><div class="num">${SECCHECK_FAIL_COUNT}</div><div class="hint" data-i18n="kpiFailHint">建議優先立即處置</div></div>
    <div class="kpi warn"><div class="label" data-i18n="kpiWarn">WARN 警告複查</div><div class="num">${SECCHECK_WARN_COUNT}</div><div class="hint" data-i18n="kpiWarnHint">建議人工核對強化</div></div>
    <div class="kpi ok"><div class="label" data-i18n="kpiOk">OK 通過項目</div><div class="num">${SECCHECK_OK_COUNT}</div><div class="hint" data-i18n="kpiOkHint">符合安全基準</div></div>
    <div class="kpi info"><div class="label" data-i18n="kpiTotal">掃描檢查總數</div><div class="num">${total_cnt}</div><div class="hint" data-i18n="kpiTotalHint">涵蓋 ${mod_cnt} 個模組</div></div>
  </div>

  <div class="tabs">
    <button type="button" class="tab-btn active" data-i18n="tabResults" onclick="switchTab('paneResults',this)">掃描結果明細</button>
    <button type="button" class="tab-btn" data-i18n="tabAdvisories" onclick="switchTab('paneAdvisories',this)">涵蓋漏洞與資安事件 (${mod_cnt})</button>
  </div>

  <div id="paneResults" class="tab-pane active">
  <div class="action-card ${card_cls}">
    <div class="lang-zh">
      <h3>$(html_escape "$host") — $(html_escape "$headline")</h3>
      <p>請優先篩選「僅看 FAIL」檢視立即修補項目，特別留意 Linux Kernel 漏洞（如 CVE-2026-52910）、SSH 安全設定、高風險監聽埠與異常持久化後門。</p>
    </div>
    <div class="lang-en">
      <h3>$(html_escape "$host") — $(html_escape "$headline_en")</h3>
      <p>Filter by FAIL first to prioritize remediation, focusing on Linux Kernel CVEs (e.g. CVE-2026-52910), SSH hardening, exposed ports, and persistence IOCs.</p>
    </div>
  </div>

  <div class="panel">
    <div class="toolbar">
      <div class="tool-group">
        <button type="button" class="st-btn active" data-i18n="btnAll" onclick="setStatusFilter('ALL',this)">全部 (${total_cnt})</button>
        <button type="button" class="st-btn" data-i18n="btnFail" onclick="setStatusFilter('FAIL',this)">僅看 FAIL (${SECCHECK_FAIL_COUNT})</button>
        <button type="button" class="st-btn" data-i18n="btnFw" onclick="setStatusFilter('FW',this)">FAIL + WARN (${fw_cnt})</button>
        <button type="button" class="st-btn" data-i18n="btnWarn" onclick="setStatusFilter('WARN',this)">僅看 WARN (${SECCHECK_WARN_COUNT})</button>
        <button type="button" class="st-btn" data-i18n="btnOk" onclick="setStatusFilter('OK',this)">僅看 OK (${SECCHECK_OK_COUNT})</button>
        <button type="button" id="riskSortBtn" onclick="toggleRiskSort(this)">依風險置頂排序</button>
      </div>
      <div class="tool-group">
        <select id="catFilter" onchange="applyFilters()"><option value="" data-i18n="optAllCats">全部分類</option></select>
        <input type="search" id="searchInput" data-i18n-ph="searchPh" placeholder="搜尋關鍵字（CVE / SSH / SUID...）" oninput="applyFilters()">
        <span class="count-tag" id="visibleCount"></span>
      </div>
    </div>
    <div class="table-wrap">
      <table id="reportTable">
        <thead><tr><th data-i18n="thHost">主機</th><th data-i18n="thCat">分類</th><th data-i18n="thItem">檢查項目</th><th data-i18n="thVal">偵測結果</th><th data-i18n="thStatus">狀態</th><th data-i18n="thNote">說明與處置建議</th></tr></thead>
        <tbody>
EOF

    local row_idx=0
    while IFS='|' read -r h cat item val st note; do
        row_idx=$((row_idx + 1))
        local eh ecat eitem eval_s est enote
        eh="$(html_escape "$h")"
        ecat="$(html_escape "$cat")"
        eitem="$(html_escape "$item")"
        # 將以分號區隔的多筆清單自動斷行，提升報表閱讀清晰度
        eval_s="$(html_escape "$val" | sed 's/[[:space:]]*;[[:space:]]*/<br\/>/g')"
        est="$(html_escape "$st")"
        enote="$(html_escape "$note")"
        printf '<tr data-idx="%d" data-host="%s" data-cat="%s" data-status="%s"><td class="col-host">%s</td><td class="col-cat tr-cell">%s</td><td class="col-item tr-cell">%s</td><td class="col-val tr-cell">%s</td><td class="col-status"><span class="badge %s">%s</span></td><td class="col-note tr-cell">%s</td></tr>\n' \
            "$row_idx" "$eh" "$ecat" "$est" "$eh" "$ecat" "$eitem" "$eval_s" "$est" "$est" "$enote" >> "$html_path"
    done < "$SECCHECK_RECORDS_FILE"

    cat >> "$html_path" <<EOF
        </tbody>
      </table>
    </div>
  </div>
  </div>

  <div id="paneAdvisories" class="tab-pane">
    <div class="advisory-grid">
      <div class="adv-card CRITICAL">
        <div class="lang-zh">
          <div class="adv-head"><h3 class="adv-title">作業系統、核心版本與 Linux 重大 CVE 檢查</h3><div class="adv-tags"><span class="adv-pill sev-CRITICAL">CRITICAL</span><span class="adv-pill kev">CISA KEV 積極利用中</span><span class="adv-pill date">發布：2026-12</span></div></div>
          <div class="adv-tags" style="margin-top:6px"><span class="adv-pill cve">CVE-2026-52910</span></div>
          <div class="adv-sec" style="margin-top:8px"><b>主要問題與檢查範圍：</b>檢查發行版是否已終止支援 (EOL)、Kernel 版本、待重開機狀態、kernel.unprivileged_bpf_disabled 緩解開關與待安裝安全套件。</div>
          <div class="adv-incident"><b>資安事件背景：</b>CVE-2026-52910 為 Linux Kernel BPF reuseport 競爭條件（UAF）本機提權漏洞，已遭野外積極利用（含 AI 輔助攻擊活動鎖定 Ubuntu 企業主機）並於 2026 年 12 月列入 CISA KEV。</div>
        </div>
        <div class="lang-en">
          <div class="adv-head"><h3 class="adv-title">OS Lifecycle, Kernel &amp; Critical Linux CVEs</h3><div class="adv-tags"><span class="adv-pill sev-CRITICAL">CRITICAL</span><span class="adv-pill kev">CISA KEV Exploited</span><span class="adv-pill date">Released: 2026-12</span></div></div>
          <div class="adv-tags" style="margin-top:6px"><span class="adv-pill cve">CVE-2026-52910</span></div>
          <div class="adv-sec" style="margin-top:8px"><b>Core Issue &amp; Scope:</b> Checks OS EOL status, running kernel version, pending reboot flags, unprivileged_bpf_disabled mitigation, and pending security updates.</div>
          <div class="adv-incident"><b>Incident Context:</b> CVE-2026-52910 is a Linux Kernel BPF reuseport UAF local privilege escalation flaw actively exploited in the wild and added to CISA KEV in Dec 2026.</div>
        </div>
      </div>
      <div class="adv-card HIGH">
        <div class="lang-zh">
          <div class="adv-head"><h3 class="adv-title">OpenSSH、sudo 與高權限帳號安全檢查</h3><div class="adv-tags"><span class="adv-pill sev-HIGH">HIGH</span><span class="adv-pill date">發布：常駐基線</span></div></div>
          <div class="adv-sec" style="margin-top:8px"><b>主要問題與檢查範圍：</b>檢查 OpenSSH 版本與 sshd_config（PermitRootLogin、PasswordAuthentication、空密碼）、sudo NOPASSWD 免密提權規則、非 root UID 0 帳號與無密碼帳號。</div>
          <div class="adv-incident"><b>資安事件背景：</b>SSH 暴力破解、過舊 OpenSSH 遠端漏洞及過度寬鬆的 sudo 免密規則為 Linux 伺服器遭入侵與提權之頭號管道。</div>
        </div>
        <div class="lang-en">
          <div class="adv-head"><h3 class="adv-title">OpenSSH, sudo &amp; Privileged Account Audit</h3><div class="adv-tags"><span class="adv-pill sev-HIGH">HIGH</span><span class="adv-pill date">Released: Baseline</span></div></div>
          <div class="adv-sec" style="margin-top:8px"><b>Core Issue &amp; Scope:</b> Audits OpenSSH version &amp; sshd_config (PermitRootLogin, PasswordAuthentication, empty passwords), sudo NOPASSWD rules, non-root UID 0, and passwordless accounts.</div>
          <div class="adv-incident"><b>Incident Context:</b> SSH brute-force, unpatched OpenSSH remote flaws, and permissive sudo NOPASSWD rules remain the top Linux compromise and escalation vectors.</div>
        </div>
      </div>
      <div class="adv-card HIGH">
        <div class="lang-zh">
          <div class="adv-head"><h3 class="adv-title">Web 服務、容器、對外監聽埠與防火牆檢查</h3><div class="adv-tags"><span class="adv-pill sev-HIGH">HIGH</span><span class="adv-pill date">發布：常駐基線</span></div></div>
          <div class="adv-sec" style="margin-top:8px"><b>主要問題與檢查範圍：</b>盤點 Nginx / Apache / PHP / Docker 版本，偵測綁定於 0.0.0.0 / :: 之高風險管理或資料庫埠（23/2375/3306/5432/6379/11211/27017）與防火牆狀態。</div>
          <div class="adv-incident"><b>資安事件背景：</b>無驗證對外暴露的 Docker API (2375)、Redis (6379) 與資料庫連接埠常在數分鐘內遭自動化掃描器植入挖礦木馬與勒索腳本。</div>
        </div>
        <div class="lang-en">
          <div class="adv-head"><h3 class="adv-title">Web Services, Containers, Exposed Ports &amp; Firewall</h3><div class="adv-tags"><span class="adv-pill sev-HIGH">HIGH</span><span class="adv-pill date">Released: Baseline</span></div></div>
          <div class="adv-sec" style="margin-top:8px"><b>Core Issue &amp; Scope:</b> Inventories Nginx/Apache/PHP/Docker, detects high-risk ports (23/2375/3306/5432/6379/11211/27017) bound to 0.0.0.0/::, and verifies host firewall status.</div>
          <div class="adv-incident"><b>Incident Context:</b> Exposed Docker API (2375), Redis (6379), and database ports are routinely compromised within minutes by automated botnets deploying miners or ransomware.</div>
        </div>
      </div>
      <div class="adv-card CRITICAL">
        <div class="lang-zh">
          <div class="adv-head"><h3 class="adv-title">持久化後門、可疑 SUID、WebShell 與異常程序 IOC 檢查</h3><div class="adv-tags"><span class="adv-pill sev-CRITICAL">CRITICAL</span><span class="adv-pill date">發布：常駐獵捕</span></div></div>
          <div class="adv-sec" style="margin-top:8px"><b>主要問題與檢查範圍：</b>獵捕 /tmp、/dev/shm 與 memfd 無檔案執行程序、高風險目錄 root SUID 檔案、異常下載執行 crontab、網頁目錄近期異動疑似 WebShell 與 SSH 暴破紀錄。</div>
          <div class="adv-incident"><b>資安事件背景：</b>現代 Linux 攻擊鏈偏好利用 memfd 無檔案執行與排程下載腳本躲避傳統檔案防毒，需透過即時程序與排程異常特徵主動獵捕。</div>
        </div>
        <div class="lang-en">
          <div class="adv-head"><h3 class="adv-title">Persistence, Suspicious SUID, WebShell &amp; IOC Hunting</h3><div class="adv-tags"><span class="adv-pill sev-CRITICAL">CRITICAL</span><span class="adv-pill date">Released: Threat Hunt</span></div></div>
          <div class="adv-sec" style="margin-top:8px"><b>Core Issue &amp; Scope:</b> Hunts /tmp, /dev/shm, and memfd fileless processes, suspicious root SUID binaries, malicious cron download-exec commands, recent web file changes, and SSH brute-force logs.</div>
          <div class="adv-incident"><b>Incident Context:</b> Modern Linux intrusions heavily rely on memfd fileless execution and cron downloaders to evade signature-based AV, requiring proactive behavioral hunting.</div>
        </div>
      </div>
    </div>
  </div>
  <textarea id="summaryClipboard_zh" style="display:none">$(html_escape "$clip_text")</textarea>
  <textarea id="summaryClipboard_en" style="display:none">$(html_escape "$clip_text_en")</textarea>
</div>
<script>
var currentStatus = 'ALL';
var riskSorted = false;
var currentLang = '${default_lang}';
var I18N = {
  zh: {
    title: 'SecCheck-Toolkit Linux 資安漏洞檢查報告 (v$(html_escape "$tool_ver"))',
    lblTime: '產生時間：', lblHost: '主機名稱：', lblMode: '執行模式：', modeText: '$(html_escape "$run_mode")',
    btnCopy: '複製回報摘要', btnCopied: '已複製摘要', btnPrint: '列印 / PDF', btnLang: 'English',
    kpiScore: '安全健康評分', kpiScoreHint: '整體評估：${score_lbl}',
    kpiFail: 'FAIL 嚴重異常', kpiFailHint: '建議優先立即處置',
    kpiWarn: 'WARN 警告複查', kpiWarnHint: '建議人工核對強化',
    kpiOk: 'OK 通過項目', kpiOkHint: '符合安全基準',
    kpiTotal: '掃描檢查總數', kpiTotalHint: '涵蓋 ${mod_cnt} 個模組',
    tabResults: '掃描結果明細', tabAdvisories: '涵蓋漏洞與資安事件 (${mod_cnt})',
    btnAll: '全部 (${total_cnt})', btnFail: 'FAIL (${SECCHECK_FAIL_COUNT})', btnFw: 'FAIL + WARN (${fw_cnt})', btnWarn: 'WARN (${SECCHECK_WARN_COUNT})', btnOk: 'OK (${SECCHECK_OK_COUNT})',
    btnSortOff: '依風險置頂', btnSortOn: '已依風險置頂',
    optAllCats: '全部分類', searchPh: '搜尋關鍵字（CVE / SSH / SUID...）',
    thHost: '主機', thCat: '分類', thItem: '檢查項目', thVal: '偵測結果', thStatus: '狀態', thNote: '說明與處置建議',
    visPrefix: '顯示 ', visSuffix: ' 筆'
  },
  en: {
    title: 'SecCheck-Toolkit Linux Security Report (v$(html_escape "$tool_ver"))',
    lblTime: 'Generated: ', lblHost: 'Host: ', lblMode: 'Mode: ', modeText: '${run_mode_en}',
    btnCopy: 'Copy Summary', btnCopied: 'Copied', btnPrint: 'Print / PDF', btnLang: '繁體中文',
    kpiScore: 'Security Health Score', kpiScoreHint: 'Status: ${score_lbl_en}',
    kpiFail: 'Critical (FAIL)', kpiFailHint: 'Immediate remediation required',
    kpiWarn: 'Warnings (WARN)', kpiWarnHint: 'Manual review recommended',
    kpiOk: 'Passed (OK)', kpiOkHint: 'Meets security baseline',
    kpiTotal: 'Total Checks', kpiTotalHint: 'Across ${mod_cnt} module(s)',
    tabResults: 'Scan Findings', tabAdvisories: 'Covered CVEs & Advisories (${mod_cnt})',
    btnAll: 'All (${total_cnt})', btnFail: 'FAIL (${SECCHECK_FAIL_COUNT})', btnFw: 'FAIL + WARN (${fw_cnt})', btnWarn: 'WARN (${SECCHECK_WARN_COUNT})', btnOk: 'OK (${SECCHECK_OK_COUNT})',
    btnSortOff: 'Sort by Risk', btnSortOn: 'Sorted by Risk',
    optAllCats: 'All Categories', searchPh: 'Search keyword (CVE / SSH / SUID...)',
    thHost: 'Host', thCat: 'Category', thItem: 'Check Item', thVal: 'Detected Value', thStatus: 'Status', thNote: 'Notes & Remediation',
    visPrefix: 'Showing ', visSuffix: ' item(s)'
  }
};
var TR_RULES = [
  ['作業系統、核心版本與 Linux 重大 CVE (含 CVE-2026-52910) 檢查', 'OS, Kernel & Linux Critical CVEs (incl. CVE-2026-52910)'],
  ['OpenSSH、sudo 與高權限帳號安全檢查', 'OpenSSH, sudo & Privileged Account Audit'],
  ['Web 服務、容器、對外監聽埠與防火牆檢查', 'Web Services, Containers, Exposed Ports & Firewall'],
  ['持久化後門、可疑 SUID、WebShell 與異常程序 IOC 檢查', 'Persistence, Suspicious SUID, WebShell & IOC Check'],
  ['作業系統發行版', 'OS Distribution'],
  ['系統生命週期 (EOL)', 'OS End-of-Life (EOL)'],
  ['目前運行核心版本', 'Running Kernel Version'],
  ['待重新開機', 'Pending Reboot'],
  ['BPF 緩解 (unprivileged_bpf_disabled)', 'BPF Mitigation (unprivileged_bpf_disabled)'],
  ['待安裝安全更新', 'Pending Security Updates'],
  ['OpenSSH 版本', 'OpenSSH Version'],
  ['sudo 版本', 'sudo Version'],
  ['sudo NOPASSWD 規則', 'sudo NOPASSWD Rules'],
  ['非 root 之 UID 0 帳號', 'Non-root UID 0 Accounts'],
  ['無密碼本機帳號', 'Passwordless Local Accounts'],
  ['對外開放之高風險連接埠', 'Exposed High-Risk Listening Ports'],
  ['監聽中網路連接埠總數', 'Total Listening Ports'],
  ['Linux 本機防火牆', 'Linux Host Firewall'],
  ['異常路徑或無檔案執行程序', 'Suspicious Temp/Fileless Processes'],
  ['高風險目錄可疑 SUID 檔案 (root)', 'Suspicious Root SUID Files in High-Risk Dirs'],
  ['可疑排程任務 (Crontab)', 'Suspicious Cron Jobs'],
  ['網頁目錄近期異動檔', 'Recently Modified Web Files'],
  ['SSH 登入失敗次數', 'SSH Failed Login Attempts'],
  ['已限制非特權 BPF', 'Unprivileged BPF Restricted'],
  ['允許非特權 BPF', 'Unprivileged BPF Allowed'],
  ['快取中無待安裝安全更新', 'No pending security updates in cache'],
  ['快取中無待安裝安全公告', 'No pending security advisories in cache'],
  ['未發現高風險下載執行特徵', 'No suspicious download-exec patterns found'],
  ['未發現', 'None Found'],
  ['未安裝', 'Not Installed'],
  ['運作中', 'Active'],
  ['運行時間：', 'Uptime: ']
];
function translateHtmlToEn(zhHtml){
  if (!zhHtml) return zhHtml;
  var s = zhHtml;
  s = s.replace(/\(近\s*(\d+)\s*天\)/g, '(Last $1 days)');
  s = s.replace(/(\d+)\s*個安全套件待更新/g, '$1 security package(s) pending');
  s = s.replace(/(\d+)\s*筆安全公告待更新/g, '$1 security advisory(ies) pending');
  s = s.replace(/(\d+)\s*個/g, '$1');
  s = s.replace(/(\d+)\s*次/g, '$1');
  for (var i = 0; i < TR_RULES.length; i++){
    if (s.indexOf(TR_RULES[i][0]) !== -1) s = s.split(TR_RULES[i][0]).join(TR_RULES[i][1]);
  }
  if (s === '否') s = 'No';
  if (s === '是') s = 'Yes';
  if (s === '無') s = 'None';
  return s;
}
function applyLang(lang){
  currentLang = (lang === 'en') ? 'en' : 'zh';
  var d = I18N[currentLang];
  document.documentElement.lang = (currentLang === 'en') ? 'en' : 'zh-Hant';
  document.title = d.title;
  if (currentLang === 'en') { document.body.classList.add('is-en'); } else { document.body.classList.remove('is-en'); }
  var els = document.querySelectorAll('[data-i18n]');
  for (var i = 0; i < els.length; i++){
    var k = els[i].getAttribute('data-i18n');
    if (d[k] !== undefined) els[i].textContent = d[k];
  }
  var phs = document.querySelectorAll('[data-i18n-ph]');
  for (var j = 0; j < phs.length; j++){
    var pk = phs[j].getAttribute('data-i18n-ph');
    if (d[pk] !== undefined) phs[j].setAttribute('placeholder', d[pk]);
  }
  var cells = document.querySelectorAll('.tr-cell');
  for (var c = 0; c < cells.length; c++){
    var el = cells[c];
    if (!el.hasAttribute('data-zh-html')) {
      var zhH = el.innerHTML;
      el.setAttribute('data-zh-html', zhH);
      el.setAttribute('data-en-html', translateHtmlToEn(zhH));
    }
    el.innerHTML = (currentLang === 'en') ? el.getAttribute('data-en-html') : el.getAttribute('data-zh-html');
  }
  var sortBtn = document.getElementById('riskSortBtn');
  if (sortBtn) sortBtn.textContent = riskSorted ? d.btnSortOn : d.btnSortOff;
  applyFilters();
}
function toggleLang(){ applyLang(currentLang === 'zh' ? 'en' : 'zh'); }
function switchTab(tabId, btn){
  var panes = document.querySelectorAll('.tab-pane');
  for (var i = 0; i < panes.length; i++) panes[i].classList.remove('active');
  var btns = document.querySelectorAll('.tab-btn');
  for (var j = 0; j < btns.length; j++) btns[j].classList.remove('active');
  var target = document.getElementById(tabId);
  if (target) target.classList.add('active');
  if (btn) btn.classList.add('active');
}
(function initDashboard(){
  var rows = document.querySelectorAll('#reportTable tbody tr');
  var cats = {};
  for (var i = 0; i < rows.length; i++){
    var c = rows[i].getAttribute('data-cat');
    if (c) cats[c] = true;
  }
  var catSel = document.getElementById('catFilter');
  Object.keys(cats).forEach(function(c){
    var opt = document.createElement('option'); opt.value = c; opt.textContent = c;
    catSel.appendChild(opt);
  });
  applyLang(currentLang);
})();
function setStatusFilter(mode, btn){
  currentStatus = mode;
  var btns = document.querySelectorAll('.st-btn');
  for (var i = 0; i < btns.length; i++) btns[i].classList.remove('active');
  if (btn) btn.classList.add('active');
  applyFilters();
}
function applyFilters(){
  var kw = (document.getElementById('searchInput').value || '').trim().toLowerCase();
  var cat = document.getElementById('catFilter').value;
  var rows = document.querySelectorAll('#reportTable tbody tr');
  var shown = 0;
  for (var i = 0; i < rows.length; i++){
    var r = rows[i];
    var st = r.getAttribute('data-status') || '';
    var rCat = r.getAttribute('data-cat') || '';
    var okSt = (currentStatus === 'ALL') || (currentStatus === 'FW' && (st === 'FAIL' || st === 'WARN')) || (st === currentStatus);
    var okCat = (!cat || rCat === cat);
    var okKw = (!kw || r.textContent.toLowerCase().indexOf(kw) !== -1);
    var show = okSt && okCat && okKw;
    r.style.display = show ? '' : 'none';
    if (show) shown++;
  }
  var d = I18N[currentLang] || I18N.zh;
  document.getElementById('visibleCount').textContent = d.visPrefix + shown + ' / ' + rows.length + d.visSuffix;
}
function toggleRiskSort(btn){
  var tbody = document.querySelector('#reportTable tbody');
  var rows = Array.prototype.slice.call(tbody.querySelectorAll('tr'));
  var rank = { FAIL: 0, WARN: 1, OK: 2, INFO: 3 };
  var d = I18N[currentLang] || I18N.zh;
  riskSorted = !riskSorted;
  if (riskSorted) {
    rows.sort(function(a, b){
      var ra = rank[a.getAttribute('data-status')]; if (ra === undefined) ra = 9;
      var rb = rank[b.getAttribute('data-status')]; if (rb === undefined) rb = 9;
      if (ra !== rb) return ra - rb;
      return parseInt(a.getAttribute('data-idx'), 10) - parseInt(b.getAttribute('data-idx'), 10);
    });
    btn.classList.add('active'); btn.textContent = d.btnSortOn;
  } else {
    rows.sort(function(a, b){ return parseInt(a.getAttribute('data-idx'), 10) - parseInt(b.getAttribute('data-idx'), 10); });
    btn.classList.remove('active'); btn.textContent = d.btnSortOff;
  }
  rows.forEach(function(r){ tbody.appendChild(r); });
}
function copySummary(btn){
  var elId = (currentLang === 'en') ? 'summaryClipboard_en' : 'summaryClipboard_zh';
  var txt = document.getElementById(elId).value;
  var d = I18N[currentLang] || I18N.zh;
  var done = function(){
    btn.classList.add('copied'); btn.textContent = d.btnCopied;
    setTimeout(function(){ btn.classList.remove('copied'); btn.textContent = (I18N[currentLang] || I18N.zh).btnCopy; }, 2000);
  };
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(txt).then(done).catch(function(){ fallbackCopy(txt, done); });
  } else { fallbackCopy(txt, done); }
}
function fallbackCopy(txt, cb){
  var ta = document.createElement('textarea');
  ta.value = txt; ta.style.position = 'fixed'; ta.style.opacity = '0';
  document.body.appendChild(ta); ta.select();
  try { document.execCommand('copy'); } catch(e) {}
  document.body.removeChild(ta);
  if (cb) cb();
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
