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
    headline="系統安全狀態良好 — 維持定期更新與監控即可"
    if [[ "$SECCHECK_FAIL_COUNT" -gt 0 ]]; then
        card_cls="CRIT"
        score_cls="crit"
        score_lbl="高風險"
        headline="高風險：偵測到 ${SECCHECK_FAIL_COUNT} 項嚴重漏洞或安全異常，請立即處理！"
    elif [[ "$SECCHECK_WARN_COUNT" -gt 0 ]]; then
        card_cls="WARN"
        score_cls="warn"
        score_lbl="需複查"
        headline="中度風險：偵測到 ${SECCHECK_WARN_COUNT} 項待複查或建議強化項目"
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
            mod_badges="${mod_badges}<span class='mod-badge'>$(html_escape "$m")</span>"
        done
        IFS="$old_ifs"
    fi

    # 組合一鍵複製純文字摘要
    local clip_text
    clip_text="$(printf '【SecCheck-Toolkit Linux 資安檢查摘要】(v%s)\n掃描時間：%s | 模式：%s\n主機名稱：%s\n整體統計：健康評分 %d 分（%s）｜FAIL %d / WARN %d / OK %d / 總計 %d 項\n綜合判定：%s' \
        "$tool_ver" "$now_str" "$run_mode" "$host" "$score" "$score_lbl" "$SECCHECK_FAIL_COUNT" "$SECCHECK_WARN_COUNT" "$SECCHECK_OK_COUNT" "$total_cnt" "$headline")"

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
  --bg:#f4f6f9;--card:#ffffff;--text:#1f2937;--muted:#64748b;--border:#e2e8f0;
  --navy:#0f2942;--navy2:#1e40af;--red:#dc2626;--red-bg:#fef2f2;--red-bd:#fecaca;
  --amber:#d97706;--amber-bg:#fffbeb;--amber-bd:#fde68a;
  --green:#16a34a;--green-bg:#f0fdf4;--green-bd:#bbf7d0;
  --info:#475569;--info-bg:#f1f5f9;--info-bd:#cbd5e1;
}
*{box-sizing:border-box}
body{font-family:"Microsoft JhengHei","Noto Sans TC","Segoe UI",sans-serif;font-size:13.5px;margin:0;padding:20px;background:var(--bg);color:var(--text);line-height:1.55}
.container{max-width:1460px;margin:0 auto}
.header{background:linear-gradient(135deg,#0f2942 0%,#1d4e89 100%);color:#fff;padding:20px 24px;border-radius:12px;box-shadow:0 4px 14px rgba(15,41,66,.15);display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:14px}
.header h1{margin:0;font-size:21px;font-weight:700}
.header .sub{margin-top:6px;font-size:12.5px;color:#cbd5e1;display:flex;flex-wrap:wrap;gap:14px}
.header-actions{display:flex;gap:8px;flex-wrap:wrap}
.btn-top{border:1px solid rgba(255,255,255,.35);background:rgba(255,255,255,.12);color:#fff;padding:7px 14px;border-radius:7px;cursor:pointer;font-family:inherit;font-size:13px;font-weight:600;transition:all .15s}
.btn-top:hover{background:rgba(255,255,255,.24)}
.btn-top.copied{background:#16a34a;border-color:#16a34a}
.kpi-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(175px,1fr));gap:12px;margin-top:16px}
.kpi{background:var(--card);border:1px solid var(--border);border-radius:10px;padding:14px 18px;box-shadow:0 1px 3px rgba(0,0,0,.04);position:relative;overflow:hidden}
.kpi::before{content:"";position:absolute;left:0;top:0;bottom:0;width:4px;background:var(--navy2)}
.kpi.crit::before{background:var(--red)}.kpi.warn::before{background:var(--amber)}.kpi.ok::before{background:var(--green)}.kpi.info::before{background:var(--muted)}
.kpi .label{font-size:12px;color:var(--muted);font-weight:600}
.kpi .num{font-size:26px;font-weight:700;margin-top:4px;line-height:1.1}
.kpi.crit .num{color:var(--red)}.kpi.warn .num{color:var(--amber)}.kpi.ok .num{color:var(--green)}
.kpi .hint{font-size:11.5px;color:var(--muted);margin-top:3px}
.mod-wrap{margin-top:12px;background:var(--card);border:1px solid var(--border);border-radius:10px;padding:8px 14px}
.mod-wrap summary{cursor:pointer;font-size:12.5px;color:var(--muted);font-weight:600;user-select:none}
.mod-badges{display:flex;flex-wrap:wrap;gap:6px;margin-top:8px}
.mod-badge{background:#eef2f7;color:#334155;border:1px solid #d5e0ec;padding:2px 9px;border-radius:999px;font-size:12px}
.action-card{margin-top:14px;padding:14px 18px;border-radius:10px;border:1px solid var(--green-bd);border-left:5px solid var(--green);background:var(--green-bg);box-shadow:0 1px 3px rgba(0,0,0,.04)}
.action-card.CRIT{border-color:var(--red-bd);border-left-color:var(--red);background:var(--red-bg)}
.action-card.WARN{border-color:var(--amber-bd);border-left-color:var(--amber);background:var(--amber-bg)}
.action-card h3{margin:0 0 6px 0;font-size:15px;color:#111827}
.action-card p{margin:4px 0 0 0}
.panel{margin-top:16px;background:var(--card);border:1px solid var(--border);border-radius:12px;box-shadow:0 2px 8px rgba(0,0,0,.04);overflow:hidden}
.toolbar{padding:12px 16px;border-bottom:1px solid var(--border);background:#f8fafc;display:flex;flex-wrap:wrap;gap:8px;align-items:center;justify-content:space-between}
.tool-group{display:flex;flex-wrap:wrap;gap:6px;align-items:center}
.toolbar button{padding:6px 11px;border:1px solid #cbd5e1;border-radius:6px;background:#fff;color:#334155;cursor:pointer;font-family:inherit;font-size:12.5px;font-weight:600;transition:all .12s}
.toolbar button:hover{border-color:#94a3b8;background:#f1f5f9}
.toolbar button.active{background:var(--navy);color:#fff;border-color:var(--navy)}
.toolbar input[type="search"],.toolbar select{padding:6px 10px;border:1px solid #cbd5e1;border-radius:6px;font-family:inherit;font-size:12.5px;background:#fff;color:var(--text)}
.toolbar input[type="search"]{min-width:210px}
.count-tag{font-size:12px;color:var(--muted);font-weight:600;margin-left:4px}
.table-wrap{overflow-x:auto}
table{border-collapse:collapse;width:100%;font-size:13px}
thead th{background:#1e293b;color:#f8fafc;text-align:left;padding:9px 10px;position:sticky;top:0;z-index:2;font-weight:600;white-space:nowrap}
tbody td{border-bottom:1px solid #edf2f7;padding:8px 10px;vertical-align:top;word-break:break-word}
tbody tr:nth-child(even){background:#fafcff}
tbody tr:hover{background:#eff6ff}
td.col-host{white-space:nowrap;font-weight:600;color:#0f2942}
td.col-cat{white-space:nowrap;color:#334155;font-weight:600}
td.col-item{min-width:170px}
td.col-val{max-width:460px}
td.col-status{white-space:nowrap;text-align:center}
td.col-note{color:#475569;min-width:200px}
.badge{display:inline-block;padding:2px 10px;border-radius:999px;font-size:11.5px;font-weight:700;letter-spacing:.4px;border:1px solid transparent}
.badge.FAIL{background:var(--red-bg);color:var(--red);border-color:var(--red-bd)}
.badge.WARN{background:var(--amber-bg);color:#b45309;border-color:var(--amber-bd)}
.badge.OK{background:var(--green-bg);color:var(--green);border-color:var(--green-bd)}
.badge.INFO{background:var(--info-bg);color:var(--info);border-color:var(--info-bd)}
@media print{
  body{background:#fff;padding:0;font-size:11.5px}
  .header-actions,.toolbar,.mod-wrap{display:none!important}
  .header,.kpi,.action-card,.badge{-webkit-print-color-adjust:exact;print-color-adjust:exact}
  .panel{box-shadow:none;border:1px solid #cbd5e1}
  tr{page-break-inside:avoid}
}
</style>
</head>
<body>
<div class="container">
  <div class="header">
    <div>
      <h1>SecCheck-Toolkit Linux 資安漏洞檢查報告 (v$(html_escape "$tool_ver"))</h1>
      <div class="sub">
        <span>產生時間：$(html_escape "$now_str")</span>
        <span>主機名稱：$(html_escape "$host")</span>
        <span>執行模式：$(html_escape "$run_mode")</span>
      </div>
    </div>
    <div class="header-actions">
      <button type="button" class="btn-top" onclick="copySummary(this)">複製回報摘要</button>
      <button type="button" class="btn-top" onclick="window.print()">列印 / 匯出 PDF</button>
    </div>
  </div>

  <div class="kpi-grid">
    <div class="kpi ${score_cls}"><div class="label">安全健康評分</div><div class="num">${score} <span style="font-size:14px;font-weight:600">/ 100</span></div><div class="hint">整體評估：${score_lbl}</div></div>
    <div class="kpi crit"><div class="label">FAIL 嚴重異常</div><div class="num">${SECCHECK_FAIL_COUNT}</div><div class="hint">建議優先立即處置</div></div>
    <div class="kpi warn"><div class="label">WARN 警告複查</div><div class="num">${SECCHECK_WARN_COUNT}</div><div class="hint">建議人工核對強化</div></div>
    <div class="kpi ok"><div class="label">OK 通過項目</div><div class="num">${SECCHECK_OK_COUNT}</div><div class="hint">符合安全基準</div></div>
    <div class="kpi info"><div class="label">掃描檢查總數</div><div class="num">${total_cnt}</div><div class="hint">涵蓋 ${mod_cnt} 個模組</div></div>
  </div>

  <details class="mod-wrap">
    <summary>已載入 ${mod_cnt} 個檢查模組（點擊展開清單）</summary>
    <div class="mod-badges">${mod_badges}</div>
  </details>

  <div class="action-card ${card_cls}">
    <h3>$(html_escape "$host") — $(html_escape "$headline")</h3>
    <p>請優先篩選「僅看 FAIL」檢視立即修補項目，特別留意 Linux Kernel 漏洞（如 CVE-2026-52910）、SSH 安全設定、高風險監聽埠與異常持久化後門。</p>
  </div>

  <div class="panel">
    <div class="toolbar">
      <div class="tool-group">
        <button type="button" class="st-btn active" onclick="setStatusFilter('ALL',this)">全部 (${total_cnt})</button>
        <button type="button" class="st-btn" onclick="setStatusFilter('FAIL',this)">僅看 FAIL (${SECCHECK_FAIL_COUNT})</button>
        <button type="button" class="st-btn" onclick="setStatusFilter('FW',this)">FAIL + WARN (${fw_cnt})</button>
        <button type="button" class="st-btn" onclick="setStatusFilter('WARN',this)">僅看 WARN (${SECCHECK_WARN_COUNT})</button>
        <button type="button" class="st-btn" onclick="setStatusFilter('OK',this)">僅看 OK (${SECCHECK_OK_COUNT})</button>
        <button type="button" onclick="toggleRiskSort(this)">依風險置頂排序</button>
      </div>
      <div class="tool-group">
        <select id="catFilter" onchange="applyFilters()"><option value="">全部分類</option></select>
        <input type="search" id="searchInput" placeholder="搜尋關鍵字（CVE / SSH / SUID...）" oninput="applyFilters()">
        <span class="count-tag" id="visibleCount"></span>
      </div>
    </div>
    <div class="table-wrap">
      <table id="reportTable">
        <thead><tr><th>主機</th><th>分類</th><th>檢查項目</th><th>偵測結果</th><th>狀態</th><th>說明與處置建議</th></tr></thead>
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
        printf '<tr data-idx="%d" data-host="%s" data-cat="%s" data-status="%s"><td class="col-host">%s</td><td class="col-cat">%s</td><td class="col-item">%s</td><td class="col-val">%s</td><td class="col-status"><span class="badge %s">%s</span></td><td class="col-note">%s</td></tr>\n' \
            "$row_idx" "$eh" "$ecat" "$est" "$eh" "$ecat" "$eitem" "$eval_s" "$est" "$est" "$enote" >> "$html_path"
    done < "$SECCHECK_RECORDS_FILE"

    cat >> "$html_path" <<EOF
        </tbody>
      </table>
    </div>
  </div>
  <textarea id="summaryClipboard" style="display:none">$(html_escape "$clip_text")</textarea>
</div>
<script>
var currentStatus = 'ALL';
var riskSorted = false;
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
  applyFilters();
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
  document.getElementById('visibleCount').textContent = '顯示 ' + shown + ' / ' + rows.length + ' 筆';
}
function toggleRiskSort(btn){
  var tbody = document.querySelector('#reportTable tbody');
  var rows = Array.prototype.slice.call(tbody.querySelectorAll('tr'));
  var rank = { FAIL: 0, WARN: 1, OK: 2, INFO: 3 };
  riskSorted = !riskSorted;
  if (riskSorted) {
    rows.sort(function(a, b){
      var ra = rank[a.getAttribute('data-status')]; if (ra === undefined) ra = 9;
      var rb = rank[b.getAttribute('data-status')]; if (rb === undefined) rb = 9;
      if (ra !== rb) return ra - rb;
      return parseInt(a.getAttribute('data-idx'), 10) - parseInt(b.getAttribute('data-idx'), 10);
    });
    btn.classList.add('active'); btn.textContent = '✓ 已依風險置頂';
  } else {
    rows.sort(function(a, b){ return parseInt(a.getAttribute('data-idx'), 10) - parseInt(b.getAttribute('data-idx'), 10); });
    btn.classList.remove('active'); btn.textContent = '依風險置頂排序';
  }
  rows.forEach(function(r){ tbody.appendChild(r); });
}
function copySummary(btn){
  var txt = document.getElementById('summaryClipboard').value;
  var done = function(){
    btn.classList.add('copied'); var orig = btn.textContent; btn.textContent = '✓ 已複製摘要！';
    setTimeout(function(){ btn.classList.remove('copied'); btn.textContent = orig; }, 2000);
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
