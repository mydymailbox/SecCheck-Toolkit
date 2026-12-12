#!/usr/bin/env bash
# 模組名稱：Linux 新漏洞檢查範本（複製後請重新命名，例如 05-cve-2026-xxxxx.sh）
# 功能說明：示範如何撰寫新的 Linux 唯讀漏洞檢查模組，寫完後請在 linux/manifest.txt 登錄。
# 使用規範：
#   1. 僅進行唯讀檢查，切勿修改目標主機設定或檔案。
#   2. 透過 add_result "類別" "檢查項目" "數值" "OK|INFO|WARN|FAIL" "建議說明" 回報結果。

# 範例：檢查特定套件或設定檔是否存在風險（實際撰寫時請替換為新漏洞檢查邏輯）
# if grep -q '危險設定' /etc/example.conf 2>/dev/null; then
#     add_result "CVE-2026-XXXXX" "漏洞組態檢查" "偵測到風險設定" "FAIL" "請套用官方修補或停用該設定"
# else
#     add_result "CVE-2026-XXXXX" "漏洞組態檢查" "未發現風險" "OK" ""
# fi
