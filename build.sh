#!/bin/zsh
set -euo pipefail
cd "$(dirname "$0")"
out="${1:-$HOME/Applications/直连清单.app}"
if [[ -e "$out" ]]; then
    echo "目标已存在，请指定新的输出路径：$out" >&2
    exit 1
fi
scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT
bundle="$scratch/直连清单.app"
mkdir -p "$bundle/Contents/MacOS" "$bundle/Contents/Resources" "$scratch/AppIcon.iconset"
plutil -lint Info.plist
cp Info.plist "$bundle/Contents/"
cp Routes.rb "$bundle/Contents/Resources/"
swift Icon.swift "$scratch/AppIcon.iconset"
iconutil -c icns "$scratch/AppIcon.iconset" -o "$bundle/Contents/Resources/AppIcon.icns"
swiftc -O -parse-as-library -target arm64-apple-macosx13.0 Direct.swift -o "$bundle/Contents/MacOS/ClashDirect"
codesign -s - --force --timestamp=none "$bundle"
codesign --verify --strict "$bundle"
mkdir -p "$(dirname "$out")"
mv "$bundle" "$out"
echo "$out"
