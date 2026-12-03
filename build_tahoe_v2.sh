#!/bin/bash
set -euo pipefail
ROOT="/Users/huangjianfeng/Doubao/chats/2026-11-19/new-chat/itlwm-2.7.0"
cd "$ROOT"
echo "=== xcodebuild Release Tahoe ==="
xcodebuild -scheme AirportItlwm-Tahoe -configuration Release build
DD=$(find ~/Library/Developer/Xcode/DerivedData -maxdepth 3 -type d -path '*Build/Products/Release/Tahoe' 2>/dev/null | head -1)
echo "DerivedData Tahoe: $DD"
mkdir -p "$ROOT/build/Release/Tahoe"
rm -rf "$ROOT/build/Release/Tahoe/AirportItlwm.kext" "$ROOT/build/Release/Tahoe/AirportItlwm.kext.dSYM"
cp -R "$DD/AirportItlwm.kext" "$ROOT/build/Release/Tahoe/"
cp -R "$DD/AirportItlwm.kext.dSYM" "$ROOT/build/Release/Tahoe/" 2>/dev/null || true
BIN="$ROOT/build/Release/Tahoe/AirportItlwm.kext/Contents/MacOS/AirportItlwm"
echo "=== result ==="
ls -la "$BIN"
shasum -a 256 "$BIN"
echo "BUILD_V2_DONE"

