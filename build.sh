#!/bin/bash
# 构建 unsigned IPA（macOS + Xcode 15+）
set -euo pipefail
cd "$(dirname "$0")"

xcodebuild -project HotdogApp.xcodeproj \
  -scheme HotdogApp \
  -configuration Release \
  -sdk iphoneos \
  -derivedDataPath build \
  CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO CODE_SIGN_IDENTITY="" build

APP="build/Build/Products/Release-iphoneos/HotdogApp.app"
rm -rf dist
mkdir -p dist/Payload
cp -R "$APP" dist/Payload/
(cd dist && zip -qry HotdogApp.ipa Payload)
echo "unsigned IPA: dist/HotdogApp.ipa"
