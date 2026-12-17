#!/bin/bash
# ============================================================
# hotd0g 一键编译脚本（在 macOS 上运行）
# 产出: output/hotd0g-unsigned.ipa（未签名，可拿去任意平台签）
# 用法: bash 01-build-unsigned-ipa.sh
# ============================================================
set -euo pipefail
cd "$(dirname "$0")"
ROOT="$(pwd)"
SRC="$ROOT/../hotd0g-src/poc"
OUT="$ROOT/output"
rm -rf "$OUT"; mkdir -p "$OUT"

echo "[1/3] xcodebuild archive (Release, iphoneos) ..."
cd "$SRC"
xcodebuild -project hotd0g.xcodeproj -scheme hotd0g -configuration Release \
  -sdk iphoneos \
  -archivePath "$OUT/hotd0g.xcarchive" \
  CODE_SIGNING_ALLOWED=NO CODE_SIGN_IDENTITY="" CODE_SIGNING_REQUIRED=NO \
  archive

APP="$OUT/hotd0g.xcarchive/Products/Applications/hotd0g.app"
if [ ! -d "$APP" ]; then
  echo "!! 找不到 hotd0g.app，编译失败（Xcode 版本需 16.3+，建议最新版）" >&2
  exit 1
fi

echo "[2/3] 打包 Payload/ ..."
rm -rf "$OUT/Payload"; mkdir -p "$OUT/Payload"
cp -R "$APP" "$OUT/Payload/"

echo "[3/3] 压缩为 IPA ..."
cd "$OUT"
zip -qry hotd0g-unsigned.ipa Payload
rm -rf "$OUT/Payload"
echo ""
echo "OK -> $OUT/hotd0g-unsigned.ipa"
echo "下一步（任选其一）:"
echo "  A) Windows: 用 Sideloadly / 爱思助手 / 02-sign-ipa.ps1(zsign) 签名安装"
echo "  B) macOS:   bash 02-sign-ipa.sh"
