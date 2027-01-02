#!/usr/bin/env bash
# Swift KAT を iOS シミュレータで実行し、実機向けのリンクも確認する。
# 先に ./build-xcframework.sh を実行しておくこと。
#
#   ./test-ios.sh                      # 使える iPhone シミュレータを自動で選ぶ
#   IOS_SIMULATOR_ID=<UDID> ./test-ios.sh
#
# `swift test` はホスト（macOS）でしか動かないため、xcodebuild を使う。
# KAT は #filePath でホスト上の kat/ を読むので、実機での実行には対応していない。
set -euo pipefail

cd "$(dirname "$0")/bindings/swift/ClipySiCore"
SCHEME="ClipySiCore"

SIMULATOR_ID="${IOS_SIMULATOR_ID:-}"
if [ -z "$SIMULATOR_ID" ]; then
  # simctl ではなく -showdestinations を使い、この Xcode で実際に使える端末だけから選ぶ。
  DESTINATIONS="$(xcodebuild -showdestinations -scheme "$SCHEME" 2>&1)"
  SIMULATOR_ID="$(awk '/platform:iOS Simulator/ && /name:iPhone/ && !found {
    if (match($0, /id:[0-9A-Fa-f-]+/)) { print substr($0, RSTART + 3, RLENGTH - 3); found = 1 }
  }' <<<"$DESTINATIONS")"
  if [ -z "$SIMULATOR_ID" ]; then
    echo "error: 使える iPhone シミュレータが見つかりません" >&2
    echo "$DESTINATIONS" >&2
    exit 1
  fi
fi

echo "==> Swift KAT on iOS simulator ($SIMULATOR_ID)"
xcodebuild test -scheme "$SCHEME" -destination "platform=iOS Simulator,id=$SIMULATOR_ID"

echo "==> Linking the test bundle for iOS device (unsigned, not run)"
xcodebuild build-for-testing -scheme "$SCHEME" -destination 'generic/platform=iOS' \
  CODE_SIGNING_ALLOWED=NO
