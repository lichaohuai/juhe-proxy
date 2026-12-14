#!/usr/bin/env bash
# 打包本机架构的 macOS 客户端 .app(后端地址编译期注入；frp 客户端已编译进程序，无需附带 frpc)。
# 三个平台一起打请用 scripts/build-all.sh(带图标)。
# 用法: API_URL=https://proxy.example.com/api/provision VERSION=2.0.0 ./scripts/build-mac-app.sh
set -euo pipefail

cd "$(dirname "$0")/.."

API_URL="${API_URL:?请设置自有后端的 HTTPS 地址}"
# 发码地址必须是 https:// (审查 SEC-2: 请求里有本机 ID = 线路口令, 响应里有 frp token / socks5 口令 / leaseToken;
# 客户端对非 https 地址直接拒绝发码)。本机回环 http 只给测试用。
case "$API_URL" in
  https://*|http://127.*|http://localhost[:/]*|http://\[::1\]*) ;;
  *) echo "✗ API_URL 必须是 https:// (当前: $API_URL)。" >&2; exit 1 ;;
esac

VERSION="${VERSION:-2.0.0}"
APP_NAME="wxbot本地代理"
BIN_NAME="wxbot"
OUT="dist"
APP="$OUT/$APP_NAME.app"

echo "==> 后端地址: $API_URL"
echo "==> 版本: $VERSION"

echo "==> 构建前端"
( cd frontend && npm run build >/dev/null )

echo "==> 编译二进制 (production + 注入 apiURL / 版本号)"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
CGO_ENABLED=1 CGO_LDFLAGS="-framework UniformTypeIdentifiers" go build -tags production \
  -ldflags "-w -s -X juheproxy/internal/proxy.defaultAPIURL=$API_URL -X main.version=$VERSION" \
  -o "$APP/Contents/MacOS/$BIN_NAME" .

echo "==> 写 Info.plist"
cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleName</key><string>$APP_NAME</string>
  <key>CFBundleExecutable</key><string>$BIN_NAME</string>
  <key>CFBundleIdentifier</key><string>com.wxbot.localproxy</string>
  <key>CFBundleVersion</key><string>$VERSION</string>
  <key>CFBundleShortVersionString</key><string>$VERSION</string>
  <key>LSMinimumSystemVersion</key><string>10.15.0</string>
  <key>NSHighResolutionCapable</key><true/>
</dict></plist>
PLIST

echo "==> ad-hoc 签名 (去掉 Gatekeeper 的 quarantine 报错)"
codesign --force --deep -s - "$APP" 2>/dev/null || echo "  (codesign 跳过)"

echo "==> 完成: $APP"
du -sh "$APP"
