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
  # xcodebuild -showdestinations は、CoreSimulator の起動直後だと実在する端末を返さないことが
  # あるため、simctl から選ぶ。この Xcode の SDK より新しいランタイムは使えないので除く。
  SDK_VERSION="$(xcrun --sdk iphonesimulator --show-sdk-version)"
  DEVICES_JSON="$(xcrun simctl list devices available --json)"
  SIMULATOR_ID="$(SDK_VERSION="$SDK_VERSION" python3 -c '
import json, os, re, sys
sdk = tuple(map(int, os.environ["SDK_VERSION"].split(".")[:2]))
found = []
for runtime, devices in json.load(sys.stdin)["devices"].items():
    m = re.search(r"\.iOS-(\d+)-(\d+)", runtime)
    if not m:
        continue
    version = (int(m[1]), int(m[2]))
    if (17, 0) <= version <= sdk:
        found += [(version, d["udid"]) for d in devices if d["name"].startswith("iPhone")]
print(max(found, key=lambda f: f[0])[1] if found else "")
' <<<"$DEVICES_JSON")"
  if [ -z "$SIMULATOR_ID" ]; then
    echo "error: iOS 17.0 から $SDK_VERSION までの iPhone シミュレータが見つかりません" >&2
    xcrun simctl list devices available >&2
    exit 1
  fi
fi

echo "==> Swift KAT on iOS simulator ($SIMULATOR_ID)"
# 起動が終わるまで待ってからテストする（起動済みならそのまま進む）。
xcrun simctl bootstatus "$SIMULATOR_ID" -b
xcodebuild test -scheme "$SCHEME" -destination "platform=iOS Simulator,id=$SIMULATOR_ID"

echo "==> Linking the test bundle for iOS device (unsigned, not run)"
xcodebuild build-for-testing -scheme "$SCHEME" -destination 'generic/platform=iOS' \
  CODE_SIGNING_ALLOWED=NO
