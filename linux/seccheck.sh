#!/usr/bin/env bash
# 腳本名稱：SecCheck-Toolkit Linux 資安漏洞唯讀檢查主入口腳本
# 功能說明：
#   支援「GitHub 線上即時執行」與「離線本機執行」雙模式，
#   自動載入 linux/manifest.txt 所定義之所有檢查模組，
#   並匯出 CSV 與互動式 HTML 報告（純唯讀，不修改任何系統設定）。
#
# 使用範例：
#   1. 線上版一鍵執行：
#      curl -fsSL https://raw.githubusercontent.com/mydymailbox/SecCheck-Toolkit/main/linux/seccheck.sh | sudo bash
#
#   2. 線上版指定報告輸出目錄：
#      curl -fsSL https://raw.githubusercontent.com/mydymailbox/SecCheck-Toolkit/main/linux/seccheck.sh | sudo bash -s -- --output /tmp/SecCheck_Report
#
#   3. 離線本機執行：
#      sudo bash ./linux/seccheck.sh

set -u

TOOL_VERSION="2.4.0"
REPO_BASE_URL="${REPO_BASE_URL:-https://raw.githubusercontent.com/mydymailbox/SecCheck-Toolkit/main}"
OUTPUT_DIR=""
FORCE_ONLINE=0
NO_OPEN_REPORT=0
DEFAULT_LANG="zh"
LOG_DAYS=14

# 解析命令列參數（檢查參數值存在，避免缺值時 shift 2 造成無窮迴圈）
while [[ $# -gt 0 ]]; do
    case "$1" in
        -o|--output)
            if [[ $# -lt 2 || -z "${2:-}" ]]; then
                echo "[錯誤] 參數 $1 必須指定輸出目錄路徑。" >&2
                exit 1
            fi
            OUTPUT_DIR="$2"
            shift 2
            ;;
        --days)
            if [[ $# -lt 2 || ! "${2:-}" =~ ^[0-9]+$ || "${2:-0}" -le 0 ]]; then
                echo "[錯誤] 參數 --days 必須為正整數（例如 --days 14）。" >&2
                exit 1
            fi
            LOG_DAYS="$2"
            shift 2
            ;;
        --repo)
            if [[ $# -lt 2 || -z "${2:-}" ]]; then
                echo "[錯誤] 參數 --repo 必須指定網址。" >&2
                exit 1
            fi
            REPO_BASE_URL="$2"
            shift 2
            ;;
        --force-online)
            FORCE_ONLINE=1
            shift
            ;;
        --no-open)
            NO_OPEN_REPORT=1
            shift
            ;;
        --lang)
            if [[ $# -lt 2 || ! "${2:-}" =~ ^(zh|en)$ ]]; then
                echo "[錯誤] 參數 --lang 僅支援 zh 或 en。" >&2
                exit 1
            fi
            DEFAULT_LANG="$2"
            shift 2
            ;;
        -h|--help)
            echo "用法：sudo bash seccheck.sh [-o|--output 輸出目錄] [--days 回溯天數] [--lang zh|en] [--repo 來源網址] [--force-online] [--no-open]"
            exit 0
            ;;
        *)
            shift
            ;;
    esac
done

# 判斷目前為離線本機模式或線上 GitHub 模式
SCRIPT_DIR=""
if [[ -n "${BASH_SOURCE[0]:-}" && -f "${BASH_SOURCE[0]}" ]]; then
    SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" 2>/dev/null && pwd || true)"
fi

USE_LOCAL=0
if [[ "$FORCE_ONLINE" -eq 0 && -n "$SCRIPT_DIR" && -f "${SCRIPT_DIR}/manifest.txt" ]]; then
    USE_LOCAL=1
    RUN_MODE="離線本機模式"
else
    RUN_MODE="線上 GitHub 模式"
fi

printf '\033[0;36m=== SecCheck-Toolkit Linux 資安漏洞檢查工具 (%s) ===\033[0m\n' "$RUN_MODE"

if [[ "$(id -u)" -ne 0 ]]; then
    printf '\033[0;33m[警告] 目前非 root 權限執行，部分項目（如 /etc/shadow、sshd_config、系統日誌、防火牆）可能無法完整讀取。\033[0m\n'
fi

# 建立執行期暫存目錄存放下載之模組，結束時自動清理
WORK_TMP="$(mktemp -d /tmp/seccheck_work.XXXXXX)"
cleanup_all() {
    if declare -F cleanup_report_store >/dev/null 2>&1; then
        cleanup_report_store
    fi
    rm -rf "$WORK_TMP"
}
trap cleanup_all EXIT

# 統一資源讀取函式：依據模式由本機或 GitHub 下載檔案
fetch_asset() {
    local rel_path="$1"
    local dest_file="$2"
    if [[ "$USE_LOCAL" -eq 1 ]]; then
        local repo_root
        repo_root="$(cd "${SCRIPT_DIR}/.." 2>/dev/null && pwd)"
        if [[ -f "${repo_root}/${rel_path}" ]]; then
            cp "${repo_root}/${rel_path}" "$dest_file"
            return 0
        fi
        return 1
    else
        local url="${REPO_BASE_URL%/}/${rel_path#/}"
        if command -v curl >/dev/null 2>&1; then
            curl -fsSL "$url" -o "$dest_file"
        elif command -v wget >/dev/null 2>&1; then
            wget -qO "$dest_file" "$url"
        else
            echo "[錯誤] 系統找不到 curl 或 wget，無法使用線上模式，請改用離線包執行。" >&2
            return 1
        fi
    fi
}

# 1. 載入報告產生器函式庫
REPORT_LIB="${WORK_TMP}/report.sh"
if ! fetch_asset "linux/lib/report.sh" "$REPORT_LIB"; then
    echo "[錯誤] 無法載入報告函式庫 (linux/lib/report.sh)" >&2
    exit 1
fi
# shellcheck source=/dev/null
source "$REPORT_LIB"
init_report_store

# 2. 載入 Linux 模組清單
MANIFEST_FILE="${WORK_TMP}/manifest.txt"
if ! fetch_asset "linux/manifest.txt" "$MANIFEST_FILE"; then
    echo "[錯誤] 無法載入模組清單 (linux/manifest.txt)" >&2
    exit 1
fi

# 3. 依序載入並執行每個模組
LOADED_MOD_NAMES=""
export SECCHECK_LOG_DAYS="$LOG_DAYS"

while IFS='|' read -r mod_path mod_name || [[ -n "${mod_path:-}" ]]; do
    # 略過註解與空白行
    [[ -z "$mod_path" || "$mod_path" =~ ^[[:space:]]*# ]] && continue
    printf '  \033[0;90m執行模組：%s (%s)\033[0m\n' "$mod_name" "$mod_path"

    mod_local="${WORK_TMP}/$(basename "$mod_path")"
    if fetch_asset "$mod_path" "$mod_local"; then
        if [[ -z "$LOADED_MOD_NAMES" ]]; then
            LOADED_MOD_NAMES="$mod_name"
        else
            LOADED_MOD_NAMES="${LOADED_MOD_NAMES}、${mod_name}"
        fi
        # 在當前環境載入模組以便共用 add_result 函式
        # shellcheck source=/dev/null
        if ! source "$mod_local"; then
            add_result "ModuleError" "$mod_name" "模組執行回傳非零狀態" "WARN" "請檢視目標主機權限或系統相容性"
        fi
    else
        add_result "ModuleError" "$mod_name" "模組載入失敗" "WARN" "無法取得 $mod_path"
    fi
done < "$MANIFEST_FILE"

# 4. 決定報告輸出目錄（若目前目錄不可寫入則自動退回 /tmp/SecCheck_Report）
if [[ -z "$OUTPUT_DIR" ]]; then
    if [[ "$USE_LOCAL" -eq 1 ]]; then
        OUTPUT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)/SecCheck_Report"
    else
        if [[ -w "$(pwd)" ]]; then
            OUTPUT_DIR="$(pwd)/SecCheck_Report"
        else
            OUTPUT_DIR="/tmp/SecCheck_Report"
        fi
    fi
fi

# 5. 輸出主控台摘要並匯出 CSV / HTML 報告
print_console_report
export_reports "$OUTPUT_DIR" "$RUN_MODE" "$TOOL_VERSION" "$LOADED_MOD_NAMES" "$DEFAULT_LANG"

# 6. 若本機具備圖形桌面環境且未停用自動開啟，則自動以預設瀏覽器開啟 HTML 報告
if [[ "$NO_OPEN_REPORT" -eq 0 && -n "${SECCHECK_LAST_HTML:-}" && -f "$SECCHECK_LAST_HTML" ]]; then
    if [[ -n "${DISPLAY:-}" || -n "${WAYLAND_DISPLAY:-}" ]]; then
        if command -v xdg-open >/dev/null 2>&1; then
            printf '\033[0;32m正在自動開啟 HTML 檢查報告...\033[0m\n'
            nohup xdg-open "$SECCHECK_LAST_HTML" >/dev/null 2>&1 &
        fi
    fi
fi
