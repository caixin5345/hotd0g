#!/bin/bash
# ============================================================
# hotd0g macOS/Linux 签名脚本（zsign）
# 用法: 改下面 4 个变量后 bash 02-sign-ipa.sh
# zsign 安装: brew install zsign  (或 github.com/zhlynn/zsign 下载)
# ============================================================
set -euo pipefail
cd "$(dirname "$0")"

ZSIGN="zsign"                    # zsign 可执行文件（在 PATH 里）
P12="/path/to/证书.p12"
P12_PASS="证书密码"
MP="/path/to/描述文件.mobileprovision"

IN_IPA="$PWD/output/hotd0g-unsigned.ipa"
OUT_IPA="$PWD/output/hotd0g-signed.ipa"

[ -f "$IN_IPA" ] || { echo "!! 找不到 $IN_IPA"; exit 1; }
[ -f "$P12" ]   || { echo "!! 找不到 p12"; exit 1; }
[ -f "$MP" ]    || { echo "!! 找不到 mobileprovision"; exit 1; }

"$ZSIGN" -k "$P12" -p "$P12_PASS" -m "$MP" -z 9 -o "$OUT_IPA" "$IN_IPA"
echo "OK -> $OUT_IPA"
