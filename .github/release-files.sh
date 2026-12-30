#!/usr/bin/env bash
# Gom bộ cài đã dựng vào một thư mục với tên thống nhất, kèm SHA256SUMS.
# Dùng: release-files.sh <thư mục artifact> <thư mục đích> <phiên bản>
set -euo pipefail
in=$1 out=$2 v=$3
mkdir -p "$out"

take() { # <mẫu đường dẫn> <tên đích>: phải khớp đúng một tệp
  local found
  mapfile -t found < <(find "$in" -type f -path "$1")
  [ "${#found[@]}" = 1 ] || { echo "Cần đúng 1 tệp khớp $1, tìm thấy ${#found[@]}" >&2; exit 1; }
  cp "${found[0]}" "$out/$2"
}

p="hitechcloud-waf-$v"
take "*_${v}_x64-setup.exe" "$p-windows-x64-setup.exe"
take "*_${v}_universal.dmg" "$p-macos-universal.dmg"
take "*_${v}_amd64.deb" "$p-linux-amd64.deb"
take "*-${v}-1.x86_64.rpm" "$p-linux-x86_64.rpm"
take "*_${v}_amd64.AppImage" "$p-linux-x86_64.AppImage"
if [ -n "$(find "$in" -name '*-ky-thu.apk')" ]; then
  # Chưa có khoá phát hành: bỏ .aab vì tệp chưa ký không nộp lên CH Play được.
  take "*/hitechcloud-waf-android-ky-thu.apk" "$p-android-ky-thu.apk"
else
  take "*/app-universal-release.apk" "$p-android.apk"
  take "*/app-universal-release.aab" "$p-android.aab"
fi
take "*/hitechcloud-waf-ios-simulator.zip" "$p-ios-simulator.zip"
take "*/hitechcloud-waf-unsigned.hap" "$p-harmonyos-unsigned.hap"
take "*/server.tar.gz" "$p-server-linux-x86_64.tar.gz"
cp docs/openapi.json LICENSE "$out/"
(cd "$out" && sha256sum -- * > SHA256SUMS)
