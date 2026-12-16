#!/bin/bash
# macOS 一键：编译注入 dylib → 给 FileHound IPA 打补丁 → 输出 FileHound-hotd0g.ipa
# 用法: ./build_and_patch.sh [input.ipa] [output.ipa]
set -euo pipefail
cd "$(dirname "$0")"

IPA_IN="${1:-FileHound-1.2.ipa}"
IPA_OUT="${2:-FileHound-hotd0g.ipa}"

echo "[1/2] 编译 HotdogTweak.dylib (arm64) ..."
xcodebuild -project HotdogTweak/HotdogTweak.xcodeproj \
  -scheme HotdogTweak \
  -configuration Release \
  -sdk iphoneos \
  -derivedDataPath HotdogTweak/build \
  CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO CODE_SIGN_IDENTITY="" \
  build

DYLIB="$(find HotdogTweak/build/Build/Products/Release-iphoneos -name '*.dylib' | head -1)"
if [ -z "$DYLIB" ]; then
  echo "找不到编译产物 dylib" >&2
  exit 1
fi
echo "dylib: $DYLIB"

echo "[2/2] 注入并重新打包 ..."
python3 patch_ipa.py "$IPA_IN" "$DYLIB" "$IPA_OUT"

echo ""
echo "完成: $IPA_OUT"
echo "安装: 把 IPA 拖进 TrollStore（自动签名），或 Sideloadly/AltStore 用 Apple ID 签名安装。"
