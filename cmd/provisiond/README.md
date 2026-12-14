# provisiond —— 发码后端

客户端(wxbot 本地代理)打开时 `POST /api/provision`,拿到 frp 参数 + 出口 SOCKS5 凭据 + 贴进 wxbot 的「代码」。

- **新客户端**带 `installId` → **粘性租约**:同一台机器永远拿到同一个端口、同一组凭据、同一个 `leaseToken`、
  **字节级相同**的代码(跨客户端重启、跨 provisiond 重启)。wxbot 里存的代码一直有效。
- **老客户端**(只发 `client`=主机名哈希前 12 位)→ 跟以前一样每次随机端口 + 随机凭据,但只从空闲集合里挑:
  不会拿到别人的租约端口、`reservedPorts`、正在监听的端口;刚发出去的端口 2 分钟内不会再发给别人。
- 另起只听回环的插件口(`pluginListen`)给 frps 当 **NewProxy 插件**:租约端口只允许带对 `leaseToken`
  的客户端注册(防客户离线时被抢注),并拒掉客户端从不会发的形态(非 tcp / `remote_port` 0 / 代理名不对)。
  **默认 `pluginMode:"audit"`**:只记「将拒绝」日志、一律放行;确认没有误报后改 `enforce`,只重启 provisiond。
- **老客户端端口隔离**:老客户端用过的端口(看到在监听 / 作为临时端口发出过)`legacyQuarantineDays`(默认 **30**)
  天内尽量不分配成新租约端口 —— 老客户端睡醒/断网/frps 重启后会拿原端口重新注册,不能让它撞上别人的租约。
  30 天覆盖国庆(10/1-10/8)级别的长假休眠;7 天太短(审查 COMPAT-3)。
- **防刷池**(开放模式下谁都能编 installId):新租约永远给老客户端留 `legacyReservePorts` 个可用端口(默认池子的 10%);
  从没上过线的租约 1 小时后可被新租约挤掉;发码接口按来源 IP 限流(`rateLimit`)。刷满租约也挤不死老客户端
  (以前老客户端会一律 503,审查 COMPAT-1 / SEC-1)。
- **可用性优先**:插件口 / 公网口绑不上都**不退出**(后台重试,`/api/health` 回 503);租约库打不开时进入**降级模式**
  (插件照常应答但不校验租约,发码 503)—— frps 挂着插件时 provisiond 不在 = 所有新注册(含老客户端重连)被拒。
  配置写错仍直接退出:**改配置 / 重启前先跑 `provisiond -check -c <配置>`**(只读,不碰任何文件和端口)。
  手动跑,别配成 systemd `ExecStartPre`:租约库坏了时 `-check` 会失败,`ExecStartPre` 会让进程根本起不来,
  反而丢掉降级模式(插件照常应答)。

```sh
go test -race ./internal/lease ./internal/proxycode ./cmd/provisiond
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o provisiond_linux ./cmd/provisiond
./provisiond -check -c ./provisiond-config.json   # 只读自检, 通过才重启
./provisiond -c ./provisiond-config.json
# 部署前闸门 (都只用本机, 不碰线上):
JUHE_FRPS_BIN=/path/frps-0.53.2 scripts/e2e-compat.sh   # macOS 原生: 插件 audit→enforce / 新老客户端 / 限流 / 插件口被占
scripts/e2e-compat-linux.sh                             # Linux 容器 + baseline 老 app 真代码: /proc 相关的隔离/预留保护
```

provisiond 只依赖标准库 + `golang.org/x/crypto`(代码编码在 `internal/proxycode`),**不链接客户端的 frp**:
`go list -deps ./cmd/provisiond | grep fatedier` 应为空。

## 配置 (`provisiond-config.example.json`)

| 字段 | 默认 | 说明 |
|---|---|---|
| `listen` | `:8088` | 公网发码接口 |
| `frpServerAddr` / `frpServerPort` | 必填 / – | 下发给客户端的 frps 地址;也写进代码 |
| `frpToken` | 必填 | frps `auth.token`(会下发给所有客户端,日志里不打) |
| `portStart` / `portEnd` | 16000 / 16999 | 出口端口池(应与 frps `allowPorts` 一致) |
| `requireLicense` / `licensesFile` | false / `licenses.json` | 授权码模式(`licensesFile` 相对工作目录) |
| `proxyCodeSealPubKey` | 空 | 网关公钥(base64, 32B)。配了发加密版 `WXP1:` 代码;留空发老明文版。**配了但解不开会拒绝启动**(以前是静默退回明文) |
| `leasesFile` | 配置文件同目录 `leases.json` | 租约库。相对路径按**配置文件目录**解析。0600,原子写,旧版本滚成 `.bak` |
| `reservedPorts` | `[]` | 池内永不分配的端口。根据本机其他服务已占用的端口设置。 |
| `leaseSoftTTLDays` | 30 | 闲置超过它的租约,**仅在端口池满时**可被挤掉(端口在监听的绝不挤) |
| `leaseHardTTLDays` | 180 | 闲置超过它且端口不在监听 → sweeper(每分钟跑,落盘 1h 节流)删除 |
| `pluginListen` | `127.0.0.1:8089` | frps NewProxy 插件监听;`""` = 关闭。非回环地址会告警。**绑不上不退出**(以前会退出,连带公网 :8088 一起停,审查 COMPAT-4):每 3s 重试、日志告警、`/api/health` 回 503 `"plugin":"down"`。frps 挂着插件时插件不通 = 所有新注册被拒,务必盯住 |
| `pluginMode` | `audit` | `audit`:照常判定,要拒的只打 `frps 插件[audit]: 将拒绝` 日志,一律放行;`enforce`:真拒。其它值拒绝启动 |
| `legacyQuarantineDays` | 30 | 老客户端端口隔离期(天);`0` = 关闭(启动告警),负数拒绝启动 |
| `legacyQuarantineSeedPorts` | `[]` | 可选:已知老客户端在用的端口(例如 wxbot 里已存代码的端口)。按「开始记录的时间」打戳,只在头一个隔离期内生效,重启不会延长 |
| `legacyReservePorts` | `-1`(自动) | 新粘性租约永远给老客户端留着的可用端口数。`-1` = 池内可分配端口的 10%(至少 1);`0` = 不留 |
| `rateLimit` | 见右 | `{"perIPPerMinute":60,"newLeasesPerIPPerHour":10,"newLeasesPerHour":60}`:每来源 IP 每分钟发码次数、每 IP 每小时新建租约数、全局每小时新建租约数;超了回 **429**(新客户端自动退避重试)。某项写负数 = 不限;`{"disabled":true}` 全关。来源 IP 只在对端是本机回环(nginx 反代)时才采信 `X-Real-IP` |

租约库是关键状态:丢了等于所有客户换端口、wxbot 里存的代码全部失效。

- 主文件坏了 → 自动用 `.bak`,坏文件挪成 `leases.json.corrupt-<ts>` 留证;主文件不见了但 `.bak` 在 → 用 `.bak`。
- **主文件和 `.bak` 都坏 → 绝不空库发码**:进入降级模式(插件不校验租约、发码 503、health 503,日志「降级模式」),
  修好文件后重启。`provisiond -check` 能提前发现(只读,不会挪走坏文件)。
- 落盘节流(审查 SEC-5):只有新租约 / 换端口 / 重新封码 / 挤掉 / 删除才立即落盘;老租约命中的记账和老客户端端口痕迹
  只改内存,由每分钟的 sweeper 合并写一次,SIGTERM 退出前也会写。刷接口不会变成刷磁盘。
- 启动时只有老客户端痕迹需要写而磁盘写不进去(满了 / 只读) → 告警后照常启动,sweeper 继续重试(以前直接拒绝启动,审查 F1)。
- 端口出了池 / 被列为保留的租约**暂存**在文件里不生效,配置改回来重启即恢复(防手滑抹掉租约)。
- 建议把 `leases.json` 加进每日备份(同 wxbot-db-backup 的 cron)。
- 「端口是否在监听」读的是本机 `/proc/net/tcp{,6}`,**要求 frps 与 provisiond 同机**;读不到会在启动日志告警。

### 老客户端端口隔离 (`legacyPorts`)

老客户端(外置 frpc)只看 frpc 输出的第一行状态;之后 frpc 自己断线重连时会拿**原来的端口**重新注册。
如果这期间那个端口成了别人的粘性租约,enforce 插件会拒它,老 app 不会有任何提示,隧道静默死掉直到用户重开软件。所以:

- sweeper 每分钟、以及每次发码时,记下**在监听且不属于任何生效租约**的池端口;每次给老客户端发临时端口也记一笔。
  记录写在 `leases.json` 的 `legacyPorts` 字段里(同一个文件,同样原子写 / 0600 / `.bak`),重启不丢;时间戳精度 1h。
- 新租约 / rotate 选端口:优先从「隔离期内没有任何痕迹」的空闲端口里随机挑。
  池子真不够时依次(每一步都打告警):挤掉**从没上过线且建了 1 小时以上**的租约、再挤超过 `leaseSoftTTLDays` 的闲置租约
  → **只作为临时端口发出过、从没见过在监听**的端口(发出最早的先用)→ 刚发给老客户端、还在 2 分钟 hold 里的端口
  (hold 只是礼让,审查 SEC-6)→ 最后才用**见过在监听**的端口里监听历史最短的(多半是一闪而过的抢注,审查 SEC-4:
  以前这里 503,有人在所有空闲端口上注册几秒就能让新客户 7 天拿不到租约)。
- 除「挤掉租约」外,每一步都不能把老客户端的可用端口压到 `legacyReservePorts` 以下,到了就 503。
- 老客户端的临时端口也优先挑没有痕迹的端口(少撞睡着的老客户端),实在没有才复用。
- 首次上线时历史是空的:启动时立即观察一次在监听的端口;已知但此刻不在线的老客户端端口可放进 `legacyQuarantineSeedPorts`。

## 线协议

请求 `POST /api/provision`:

```json
{"license":"", "client":"<12hex 主机名哈希,仅排查>", "installId":"<32 位小写 hex,也接受带横线 UUID>",
 "rotate":false, "clientVersion":"x.y.z", "os":"windows", "arch":"amd64"}
```

响应(老客户端忽略新字段):

```json
{"ok":true, "error":"", "code":"WXP1:...",
 "frpc":{"serverAddr","serverPort","token","remotePort","socks5User","socks5Pass","leaseToken"},
 "lease":{"sticky":true, "new":false, "portBusy":false}}
```

- `leaseToken`:粘性租约的端口令牌(老客户端为空)。客户端必须放进 frp 代理的 `metadatas["lease"]`;代理名保持 `wxbot-socks5-<remotePort>`。
- `lease.new`:端口/代码跟这台机器之前拿到的不同(首次 或 rotate)→ 提示用户去 wxbot 重贴代码。
- `lease.portBusy`:端口此刻已在监听,多半是本机上次的僵尸隧道(≤~70s 释放)→ 原地等(frp 每 30s 自动重试),**别急着 rotate**。
- `rotate:true`:只有服务端确认端口**确实被占**才换新端口,**user/pass/leaseToken 一并换新**、代码变(审查 SEC-3:
  wxbot 里的旧代码还会拿旧口令去连旧端口,而旧端口换走后谁都能注册);否则 HTTP 409 + `ok:false`。
  没有租约的 installId 带 rotate 直接发新租约;老客户端的 rotate 被忽略。
- 错误:403 授权码、409 rotate 被拒、429 限流(带 `Retry-After`)、503 端口池满 / 降级模式、500 租约落盘失败(不会发出没存住的租约)。
- `GET /api/health`:一切正常时 200 `{"ok":true}`(与旧版逐字节相同);插件口没在监听或租约库降级时 503
  `{"ok":false,"plugin":"up|down|off","leases":"ok|degraded","pluginMode":"..."}`。

## frps NewProxy 插件

`frps.toml`(同机,只走回环):

```toml
[[httpPlugins]]
name = "wxbot-lease"
addr = "127.0.0.1:8089"
path = "/frps/handler"
ops = ["NewProxy"]
```

判定(`enforce` 真拒;`audit` 只记日志、一律放行):

| 情况 | 结果 |
|---|---|
| `proxy_type` 不是 `tcp` | 拒 `proxy type "..." not allowed` |
| `remote_port` = 0 | 拒 `remote_port 0 not allowed`(否则拿着共享 token 就能随机占池端口) |
| `remote_port` 属于粘性租约,`metas["lease"]` 缺失/不等(常量时间比较) | 拒 `port already used: ... (missing lease token / lease token mismatch)` |
| `proxy_name` ≠ `wxbot-socks5-<remote_port>` | 拒 `proxy name ... not allowed`(frps 先查重名再绑端口,否则能拿别人的代理名占位) |
| 其余(老客户端:tcp + 固定端口 + 标准代理名 + 非租约端口;新客户端:再加对的 leaseToken) | 放行 |

- 只要涉及租约端口,拒绝原因一律以 `port already used` 开头(老 juhe-proxy 客户端见到它会自动换端口重试,最多 3 次)。
- **每一个响应都是 HTTP 200 + JSON + `"unchange":true`**,包括请求解析失败(enforce 拒 / audit 放行)、未知 op(放行)、
  方法或路径不对。frps 对非 200 当插件出错一律拒注册;缺 `"unchange":true` 时 frps 会注册出一个无名代理(已实测)。
  有单测逐项锁住。
- 每次判定打一行日志(`frps 插件[audit|enforce]: 放行/将拒绝/拒绝 proxy=... type=... port=... leased=... run=<8位> reqid=...`),
  不含令牌/口令/installId。

插件不可达时(已对照 frp v0.53.2 源码,并用 frps 0.53.2 + frpc 0.68.1 实测):

- frps 对**新注册**失败即拒绝(`send NewProxy request to plugin error`),老客户端也一样,audit 模式也救不了(判定在 frps 里,
  没走到 provisiond);**已在线的隧道不受影响**。
- 已在跑、恰好此刻断线重连的隧道:frpc 每 30s 自动重发(实测 provisiond 恢复后 ~27s 自愈)。
- **老客户端的首次启动恰好落在「领完参数 → frpc 注册」这 0.5-3s 里会失败且不自愈**(审查 COMPAT-2):老 app 只看 frpc
  第一条状态行,看到 `start error` 就报错并杀掉 frpc,用户要再点一次「启动」(Linux e2e 场景 G 用老 app 真代码复现)。
  所以 **provisiond 的每次重启(含 audit→enforce 切换)都放在业务低峰,重启前先 `-check`**。
- frps 调插件无超时、且在该客户端控制连接里同步执行 → 插件只做内存查表,不拿锁、不碰磁盘。
- frps 只在启动时加载插件:**先上线新 provisiond 并确认插件口可用,再给 frps 加插件并重启 frps**(会断开全部隧道,frpc 自动重连)。
- 请按自己的网络环境配置 `allowPorts` 和 `reservedPorts`，并保持服务端与配置示例中的端口范围一致。

## HTTPS 入口

客户端使用自有 HTTPS 入口。示例文件中的域名、地址和凭据均为占位值。请单独保管实际配置和租约文件。
