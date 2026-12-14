# wxbot 本地代理

这是一个基于 Go 和 Wails 的桌面代理客户端。仓库包含客户端、发码服务、配置示例和测试。使用前请配置自己的 HTTPS 后端。示例地址只用于说明，客户端默认不检查更新。

本质是一个 frp 客户端(tcp 代理 + `socks5` 插件)套了 GUI 壳。**frp 客户端直接编译在程序里**(`third_party/frp`,frp v0.53.2 + 竞态补丁,见其 `PATCHES.md`),不再附带、释放或拉起外部 `frpc` 可执行文件,也不往磁盘写任何带口令的配置。

## 数据流向

```
[云端 wxbot] --SOCKS5--> [VPS frps 公网端口] ==frp 隧道==> [本工具(进程内 frp 客户端)] --你家宽带--> [微信服务器]
       ↑                                                          │
  粘贴「登录代码」                          启动时向发码后端(provisiond)换取线路参数 + 代码
```

| 组件 | 说明 |
|---|---|
| **frps(VPS)** | 代理服务。示例配置见 [deploy/frps.toml](deploy/frps.toml) |
| **provisiond(VPS)** | 发码后端 `cmd/provisiond`:`POST /api/provision` 下发 frp 参数和登录代码 |
| **本工具** | 自动建隧道、断线自动重连、显示/复制代码 |
| **wxbot** | 把代码解成上游 SOCKS5。参考 `examples/wxbot_proxy.go`(`//go:build ignore`) |

## 使用

1. 打开程序。已编译进后端地址的正式包会**自动启动**,几秒后显示「已连接 · 出口为本机网络」,并自动把代码复制到剪贴板(每次运行只自动复制一次)。
2. 把代码粘到 wxbot「获取二维码」处。
3. **保持程序运行**(可以最小化,不要关)。关窗口时如果隧道还在工作会弹确认;关掉后隧道立即断开。

### 状态与自动恢复

| 状态 | 界面 | 说明 |
|---|---|---|
| 获取线路 / 连接中 | 黄点 | 一般几秒 |
| 已连接 | 绿点 | 每秒读 frp 状态,每 30s 从外面走一遍 SOCKS5 认证做端到端探测;休眠唤醒后立即探测 |
| 自动重连 | 黄点 + 倒计时 | 断网、服务器重启、发码后端连不上……都在后台带退避(1,2,4…60s,±20% 抖动)**一直重试**,恢复后自动可用,代码不变,不用重新粘贴 |
| 等待释放上次的连接 | 黄点 | 上次异常退出/休眠留下的注册还没过期,等它过期(约 1–2 分钟),必要时自动换一次端口 |
| 出错 | 红点 + 「重试」 | 只有重试也修不好的才停下来:授权无效(HTTP 401/403)或后端明确拒绝分配(`ok:false`)、未配置后端地址、换过端口仍被占 |

界面底部「复制诊断信息」会复制版本、状态变化记录和最近 100 行日志(frp + 守护),**已打码**(不含 frp token、SOCKS5 口令、租约令牌、代码本身和完整本机 ID),可直接发给技术支持。

同一台电脑只能运行一个实例(第二个会提示「本软件已在运行」后退出)。

## 固定代码(粘性租约)

每台电脑有一个本机 ID(`installId`,32 位随机 hex),保存在:

| 系统 | 位置 |
|---|---|
| Windows | `%LOCALAPPDATA%\wxbot-proxy\client.json`(不随域漫游配置同步到其他电脑) |
| macOS | `~/Library/Application Support/wxbot-proxy/client.json` |
| Linux | `$XDG_CONFIG_HOME/wxbot-proxy/client.json` 或 `~/.config/wxbot-proxy/client.json` |

同目录还有单实例锁 `instance.lock`。`client.json` 里**只有 ID,没有任何口令**;frp token、SOCKS5 口令只在内存里。

后端按 `installId` 分配**粘性租约**:同一台电脑 → 同一个端口 / 账号 / 口令 / 代码(字符串逐字节相同),重开软件、重启电脑都不变,所以代码粘一次就一直能用。

- 文件损坏会重新生成(旧文件留作 `client.json.bak`),读不了(权限等)不会覆盖,本次用临时 ID 并在界面提示。
  读 / 写被杀毒软件短暂占用时会先重试约 1 秒。
- 本机 ID 没能保存(临时 ID)时**不带 installId 发码**(按老客户端方式,代码每次会变):否则每次启动都会在服务端多占一个端口。
- 把这个目录复制到另一台电脑同时运行,两边会抢同一个端口:客户端会等旧连接过期,仍被占就请求后端换端口(`rotate`,账号口令 / 租约令牌一并换新、代码会变,界面会提示重新粘贴)。
- 老版本后端不认 `installId`,每次随机分配端口:客户端照常工作,只是重开软件后代码会变(界面有提示)。

启动时还会尽力清理旧版(外置 frpc 方案)遗留的 `wxbot-frpc*.exe`、`*.part` 和临时目录里写着口令的 `wxbot-frpc-*.toml`;用户自己放在程序目录的 `frpc.exe` 不会动。

## 与发码后端的协议

`POST <apiURL>`,JSON:

```json
{"license":"", "client":"<主机名 sha1 前 12 位,仅供排查>", "installId":"<32 位小写 hex>",
 "rotate":false, "clientVersion":"2.0.0", "os":"windows", "arch":"amd64"}
```

响应:

```json
{"ok":true, "error":"", "code":"WXP1:…",
 "frpc":{"serverAddr":"…","serverPort":7000,"token":"…","remotePort":16xxx,
         "socks5User":"…","socks5Pass":"…","leaseToken":"<32 hex,粘性租约才有>"},
 "lease":{"sticky":true,"new":false,"portBusy":false}}
```

- 代理名固定为 `wxbot-socks5-<remotePort>`;`leaseToken` 非空时放进 frp 代理元数据 `metadatas["lease"]`,供 frps 的 NewProxy 插件校验端口归属。
- `rotate:true` 只有当前端口在服务端确实被占时才会换端口(账号口令 / 租约令牌一并换新),否则返回 `ok:false` 说明原因。
- 错误分类:HTTP 401/403 → 授权无效(停下等用户);网络错误、超时、5xx、408、429、返回非 JSON → 自动重试。
  服务端带了说明的 5xx / 429(端口池满、限流)显示为「发码服务器繁忙」,不会让用户去查本机网络。
- **只走 https**:发码请求里有本机 ID(相当于线路口令),响应里有线路口令。`apiURL` 不是 `https://`(本机回环 http 除外,仅测试)
  时客户端直接报「后端地址不是 https」,不发任何请求。
- 代码格式:`WXP1:` 开头为网关公钥密封(只有网关能解),否则为老的 `base64(socks5://user:pass@host:port)`,wxbot 端两种都兼容。

## 配置

客户端按以下顺序读取后端地址，优先使用排在前面的配置。

1. 环境变量 `JUHE_API_URL`
2. 由 `JUHE_CONFIG` 指定的配置文件，或程序目录下的 `config.json`。格式见 [config.example.json](config.example.json)。
3. 编译时通过 `API_URL` 注入的地址。打包脚本要求显式设置此变量。可选的 `UPDATE_URL` 用于指定 HTTPS 更新清单，留空会关闭更新检查。

测试 / 冒烟用:`JUHE_STATE_DIR` 改本机状态目录,`JUHE_INSTALL_ID` 直接指定 installId。

## 构建

需要 Go(本机 go1.26)、Node/npm;macOS 包需要 Xcode 命令行工具(cgo)。

```bash
# 一次打 3 个包:dist/wxbot本地代理-AppleSilicon.app、-Intel.app、wxbot本地代理.exe
# 将示例域名替换为自己的服务地址。
export API_URL=https://proxy.example.com/api/provision
export VERSION=2.0.0
./scripts/build-all.sh

# 只打本机架构的 .app(无图标)
./scripts/build-mac-app.sh
```

Windows 资源(图标 + VERSIONINFO + 与 `wails build` 相同的清单)在 `rsrc_windows_amd64.syso`,由 `scripts/winres`
(独立小 module,离线用本机模块缓存)生成,`build-all.sh` 会按 `VERSION` 重新生成。

**发布前检查(Windows)**:frp 客户端编进主程序后,杀软的静态特征直接落在主 exe 上(以前在压缩包里的 frpc.exe 上)。
发布前必须:代码签名(最好 EV);在干净的 Win10 / Win11 虚拟机上用 Defender(`MpCmdRun -Scan -ScanType 3 -File <exe>`)、
360、火绒 各扫一遍,并开着实时防护实际运行一次;被报毒先向微软 WDSI / 360 / 火绒 提交误报再发布。不要加壳或混淆(只会更糟)。
不要把含正式发码地址的 exe 传到 VirusTotal 之类的公开平台。

手动构建(先 `cd frontend && npm install && npm run build`,`frontend/dist` 会被嵌入程序):

```bash
LD="-w -s -X juheproxy/internal/proxy.defaultAPIURL=$API_URL -X main.version=$VERSION"
# macOS
CGO_ENABLED=1 CGO_LDFLAGS='-framework UniformTypeIdentifiers' go build -tags production -ldflags "$LD" -o wxbot .
# Windows(单文件,图标来自 rsrc_windows_amd64.syso)
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -tags production -ldflags "$LD -H windowsgui" -o wxbot本地代理.exe .
```

## 测试

```bash
go vet ./...
go test ./...                     # 单元测试 + App 接线测试(假发码后端)
# 回环测试:真实 frps 子进程 + 进程内 frp 客户端,只连 127.0.0.1
JUHE_FRPS_BIN=/abs/path/to/frps-0.53.2 go test -race -tags loopback ./...
# 冒烟:连真实后端跑一个 Session,打印状态变化(口令打码)
JUHE_API_URL=https://host/api/provision go run ./cmd/smoke -dur 60s
# 端到端兼容性(部署前闸门,两个都要过;只用本机):
# (1) macOS 原生:frps 0.53.2 + 插件 → 新 provisiond(audit→enforce),老客户端(外置 frpc 0.68.1 + 旧 TOML)/
#     新客户端(cmd/smoke)/ 抢注者 / provisiond 宕机 / 插件口被占 / 刷租约限流
JUHE_FRPS_BIN=/abs/path/to/frps-0.53.2 OLD_FRPC=/abs/path/to/frpc-0.68.1 ./scripts/e2e-compat.sh
# (2) Linux 容器(/proc 真实可读)+ baseline 老 app 真代码:隔离 / 预留 / 睡眠唤醒 / 撞租约自动换端口
OLD_FRPC=/abs/path/to/frpc-0.68.1 ./scripts/e2e-compat-linux.sh
```

## 安全提示

- VPS 上是一个**带账号口令的公网 SOCKS5**。口令随机、按电脑固定;端口归属由 `leaseToken` + frps 插件校验。
- 这台电脑会成为微信流量的出口,等于把你家网络借给云端 bot 用,请确认信任链。
- 请仅使用自己信任的 HTTPS 发码服务。请勿提交本机配置、租约数据或凭据。
- 二进制需自行签名/公证,否则首次运行 macOS Gatekeeper 会拦;Windows 建议代码签名,降低杀软误报。
