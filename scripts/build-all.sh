#!/usr/bin/env bash
# 一把打 3 个客户端包: Mac 芯片(arm64) / Mac Intel(amd64) / Windows(amd64)，带 wxbot 图标。
# frp 客户端已编译进程序本身(third_party/frp)，不再附带 / 释放任何 frpc 可执行文件。
#
# 可用环境变量覆盖:
#   API_URL  发码后端地址(编译期注入，客户端开箱即用，无需 config.json)。必须是 https://。
#            打包时需明确提供自有后端地址。
#   VERSION  客户端版本号(显示在界面/诊断信息里，并随发码请求上报；也写进 Windows 的版本信息)。
#            ★发新版必须改它: 客户端靠它和服务器上的 client/latest.json 比较来提示更新。
#   UPDATE_URL 发布清单地址(编译期注入, 客户端每 6 小时查一次, 有新版在界面顶部提示)。
#            默认留空，关闭更新检查。
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$(pwd)"

API_URL="${API_URL:?请设置自有后端的 HTTPS 地址}"
VERSION="${VERSION:-}"
# 版本号必须显式给: 客户端靠它和 client/latest.json 比较, 默认值一不小心就会打出「版本号不对」的发布包
[[ "$VERSION" =~ ^[0-9]{1,6}(\.[0-9]{1,6}){0,3}$ ]] || { echo "✗ 请指定版本号: VERSION=2.0.1 OUT=\$PWD/dist/v2.0.1 $0 (当前: '$VERSION')" >&2; exit 1; }
UPDATE_URL="${UPDATE_URL:-}"
# 发码地址必须是 https:// (审查 SEC-2: 请求里有本机 ID = 线路口令, 响应里有 frp token / socks5 口令 / leaseToken;
# 客户端对非 https 地址直接拒绝发码)。本机回环 http 只给测试用。
case "$API_URL" in
  https://*|http://127.*|http://localhost[:/]*|http://\[::1\]*) ;;
  *) echo "✗ API_URL 必须是 https:// (当前: $API_URL)。" >&2; exit 1 ;;
esac

APP_NAME="wxbot本地代理"
BIN="wxbot"
case "$UPDATE_URL" in
  https://*|"") ;;
  *) echo "✗ UPDATE_URL 必须是 https:// (当前: $UPDATE_URL)" >&2; exit 1 ;;
esac
LD="-w -s -X juheproxy/internal/proxy.defaultAPIURL=$API_URL -X juheproxy/internal/proxy.defaultUpdateURL=$UPDATE_URL -X main.version=$VERSION"
ICNS="$ROOT/build/icons/wxbot.icns"
OUT="${OUT:-$ROOT/dist}"  # 可用 OUT=... 指定输出目录, 避免覆盖已发布的老版本产物

# macOS 代码签名身份:
#   有 Developer ID Application 证书 → 用它签 → 用户下载双击可走「仍要打开」(未识别开发者路径)。
#   没有 → 回退 adhoc(当前行为)→ Apple Silicon 上被隔离后会报「已损坏/无法打开」死胡同,无「仍要打开」。
#   可用 SIGN_ID="Developer ID Application: xxx (TEAMID)" 显式指定; 留空则自动从钥匙串找。
#   ★注意: Apple Development 证书不行(Gatekeeper 分发只认 Developer ID), 自动探测特意排除它。
SIGN_ID="${SIGN_ID:-$(security find-identity -v -p codesigning 2>/dev/null | grep "Developer ID Application" | head -1 | sed -E 's/^[[:space:]]*[0-9]+\) [0-9A-F]+ "(.*)"$/\1/')}"
if [ -n "$SIGN_ID" ]; then
  echo "==> 代码签名: Developer ID → 「$SIGN_ID」(用户可走「仍要打开」)"
else
  echo "==> ⚠ 未找到 Developer ID Application 证书 → 回退 adhoc 签名"
  echo "     用户下载后在 Apple Silicon 上会报「已损坏/无法打开」, 没有「仍要打开」。"
  echo "     建证书: Xcode→Settings→Accounts→选账号→Manage Certificates→左下 +→Developer ID Application"
fi

echo "==> 后端: $API_URL"
echo "==> 版本: $VERSION"
echo "==> 更新清单: ${UPDATE_URL:-(不检查更新)}"
echo "==> 构建前端"
( cd frontend && npm run build >/dev/null )

# 组装一个 macOS .app
make_mac_app() {
  local arch="$1" suffix="$2"
  local app="$OUT/${APP_NAME}-${suffix}.app"
  echo "==> [mac/$arch] 编译"
  rm -rf "$app"; mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
  GOOS=darwin GOARCH="$arch" CGO_ENABLED=1 \
    CGO_LDFLAGS="-framework UniformTypeIdentifiers" \
    go build -trimpath -tags production -ldflags "$LD -X main.buildStamp=wxbot-proxy-build/v$VERSION/darwin-$arch" -o "$app/Contents/MacOS/$BIN" . 2>&1 | grep -vE 'deprecat|NSToolbar|note:' || true
  [ -x "$app/Contents/MacOS/$BIN" ] || { echo "  ✗ 编译失败"; return 1; }
  cp "$ICNS" "$app/Contents/Resources/wxbot.icns"
  cat > "$app/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleName</key><string>${APP_NAME}</string>
  <key>CFBundleExecutable</key><string>${BIN}</string>
  <key>CFBundleIdentifier</key><string>com.wxbot.localproxy</string>
  <key>CFBundleVersion</key><string>${VERSION}</string>
  <key>CFBundleShortVersionString</key><string>${VERSION}</string>
  <key>CFBundleIconFile</key><string>wxbot.icns</string>
  <key>LSMinimumSystemVersion</key><string>10.15.0</string>
  <key>NSHighResolutionCapable</key><true/>
</dict></plist>
PLIST
  if [ -n "$SIGN_ID" ]; then
    # Developer ID 签名。--options runtime(硬化运行时)+ --timestamp(安全时间戳, 需联网):
    #   二者都是日后做公证的前提; 现在不公证也无害, 一步到位。
    #   若将来某 Go 依赖在硬化运行时下崩溃, 去掉 --options runtime 即可(不公证时它不是必须的)。
    if ! codesign --force --deep --options runtime --timestamp -s "$SIGN_ID" "$app"; then
      echo "  ✗ Developer ID 签名失败(时间戳需联网?)。先修好再发, 别发 adhoc 包。"; return 1
    fi
    codesign -v --verbose=2 "$app" >/dev/null 2>&1 && echo "  ✓ 已用 Developer ID 签名"
  else
    codesign --force --deep -s - "$app" 2>/dev/null || true   # 回退 adhoc
  fi
  # 使用 ditto 保留签名与扩展属性。
  rm -f "$OUT/${APP_NAME}-${suffix}.zip"
  ( cd "$OUT" && ditto -c -k --sequesterRsrc --keepParent "${APP_NAME}-${suffix}.app" "${APP_NAME}-${suffix}.zip" )
  echo "  ✓ $app ($(du -sh "$app"|cut -f1)) + .zip"
}

make_mac_app arm64 "AppleSilicon"
make_mac_app amd64 "Intel"

# Windows 资源 (图标 + VERSIONINFO + manifest，审查 W1): 按本次版本号重新生成 rsrc_windows_amd64.syso。
# 生成器是独立 module (scripts/winres)，只用本机模块缓存；生成失败直接退出 (否则 exe 的版本信息对不上)。
echo "==> [windows] 生成资源(图标/版本信息/清单) v$VERSION"
( cd scripts/winres && GOFLAGS=-mod=mod go run . -version "$VERSION" -out "$ROOT/rsrc_windows_amd64.syso" ) ||
  { echo "  ✗ Windows 资源生成失败" >&2; exit 1; }

# Windows 单文件: 图标由 rsrc_windows_amd64.syso 自动嵌入。产物就一个 .exe，运行时不释放任何文件。
echo "==> [windows/amd64] 编译(单文件)"
WINEXE="$OUT/${APP_NAME}.exe"
rm -f "$WINEXE"
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 \
  go build -trimpath -tags production -ldflags "$LD -X main.buildStamp=wxbot-proxy-build/v$VERSION/windows-amd64 -H windowsgui" -o "$WINEXE" .
echo "  ✓ $WINEXE ($(du -h "$WINEXE"|cut -f1))"

echo; echo "=== 产物 ==="; ls -la "$OUT"
echo
echo "发布前 (Windows, 审查 W1): 代码签名；在干净的 Win10/Win11 上用 Defender (MpCmdRun -Scan -ScanType 3 -File <exe>)、360、火绒"
echo "各扫一遍并开着实时防护运行一次；被报毒先提交误报申诉再发布。不要加壳/混淆。"
