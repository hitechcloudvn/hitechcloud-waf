#!/usr/bin/env bash
# Dựng tệp .hap chưa ký bằng SDK OpenHarmony công khai, không cần DevEco Studio.
#
#   OHOS_BASE_SDK_HOME=<thư mục chứa 20/{ets,js,toolchains,native,previewer}> \
#   HVIGOR_HOME=<thư mục đã npm install @ohos/hvigor và @ohos/hvigor-ohos-plugin> \
#   app/harmony/build-openharmony.sh <tệp đích>
#
# Bản phát hành lên AppGallery dựng bằng DevEco Studio với product `default` và chứng chỉ của công ty.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$(realpath -m "${1:-$here/hitechcloud-waf-unsigned.hap}")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
test -f "$here/../../web/dist/index.html" || { echo "Chưa có web/dist, hãy chạy npm run build trong web/" >&2; exit 1; }
tar -C "$here" --exclude build --exclude .hvigor --exclude oh_modules -cf - . | tar -C "$work" -xf -
rm -rf "$work/entry/src/main/resources/rawfile/web"
mkdir -p "$work/entry/src/main/resources/rawfile"
cp -r "$here/../../web/dist" "$work/entry/src/main/resources/rawfile/web"
cp "$here/../../LICENSE" "$work/entry/src/main/resources/rawfile/LICENSE"
# SDK công khai không khai báo loại thiết bị "phone" (chỉ có trong SDK của Huawei).
sed -i 's/"phone"/"default"/' "$work/entry/src/main/module.json5"
cd "$work"
NODE_PATH="$HVIGOR_HOME/node_modules" node "$HVIGOR_HOME/node_modules/@ohos/hvigor/bin/hvigor.js" --mode module \
  -p product=openharmony -p module=entry@default -p buildMode=release assembleHap --no-daemon </dev/null
cp "$(find entry/build -name '*.hap' | head -n 1)" "$out"
echo "Đã tạo $out"
