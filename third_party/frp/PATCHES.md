# third_party/frp —— 本地补丁说明

来源：`github.com/fatedier/frp v0.53.2`（Go module cache，`h1:rbNcXJyKLrEnvurRfGDhSG3BERH7cfv1XRjIs6MSY4s=`），
与线上 frps 0.53.2 同版本；客户端上报的版本号仍是 `0.53.2`（`pkg/util/version`），frps 看到的与官方 frpc 一致。

主模块通过 `go.mod` 引用：

```
replace github.com/fatedier/frp => ./third_party/frp
replace github.com/hashicorp/yamux => github.com/fatedier/yamux v0.0.0-20230628132301-7aca4898904d
```

第二行照抄自 frp 自己的 go.mod：replace 只对主模块生效，不写的话 tcpMux 会悄悄用上游 yamux v0.1.1。

## 删掉的目录

`test/`（e2e，ginkgo）、`doc/`、`web/`（dashboard 前端源码）。本应用用到的 `client/...`、`pkg/...`
都不依赖它们；`assets/` 保留（`pkg/util/http` 引用它，`cmd/frps` 也需要，便于从这份源码编 frps 做测试）。
除此之外的文件与上游逐字节相同（`diff -r` 可验证），修改的只有下面两个文件。

## 修改 1：`client/service.go`

改动都带 `juhe-proxy patch` 注释，共 4 处 + 1 个辅助函数。背景：本应用把 frp 客户端跑在 GUI 进程里，
frp 内部 goroutine 的 panic 会直接带崩整个程序（recover 兜不住），而用户随时可能点「停止」。

| # | 位置（打补丁后行号） | 上游写法 | 改成 | 原因 |
|---|---|---|---|---|
| 1 | `keepControllerWorking` 开头，189–194 | `<-svr.ctl.Done()` | 在 `ctlMu` 下取 `ctl`，为 nil 直接 return，再 `<-ctl.Done()` | `stop()`（Run 的 goroutine）在 `ctlMu` 下把 `svr.ctl` 置 nil，这里却无锁读：数据竞争；Stop 恰好撞上首登成功时，这个 goroutine 读到 nil 会空指针 panic |
| 2 | `keepControllerWorking` 循环内，204–205 | `if svr.ctl != nil { <-svr.ctl.Done() }` | `if ctl := svr.getCtl(); ctl != nil { <-ctl.Done() }` | 同上：先判断后使用的两次无锁读，中间被 `stop()` 置 nil 就 panic |
| 3 | `login()` 末尾，281–287 | 每次登录成功都 `svr.runID = ...; xl.AddPrefix(runID)` | 只有 RunID 真的变化时才赋值并 AddPrefix | `xl` 是整个 Service 共用的 `*xlog.Logger`（非并发安全）。重连登录时旧 Control 的 goroutine 还在用它打日志，AddPrefix 同时重写 prefixes/prefixString：数据竞争。frps 会原样回显客户端带上的 RunID（`server/service.go` RegisterControl），所以首登之后它不会再变，行为不变 |
| 4 | `loopLoginUntilSuccess` 的 loginFunc，334–341 | 登录成功后直接 `svr.ctl = ctl` | 在 `ctlMu` 下先检查 `svr.ctx.Err()`，Service 已停止就 `ctl.Close()` 并结束重试 | 僵尸 Control：重连登录进行中用户点了停止，`stop()` 已经执行完（或只关掉了旧的死 Control），迟到的登录成功后把新 Control 装进已停止的 Service，再也没人关它——代理在 frps 上重新注册、公网端口一直开着，而调用方以为已经停了。检查放在与 `stop()` 同一把锁里，两者无论谁先都不会漏关 |
| 5 | 新增 `getCtl()`，394–399 | — | `ctlMu.RLock` 下返回 `svr.ctl` | 给 1、2 用 |

首次登录路径（Run 里的 `loopLoginUntilSuccess` + `if svr.ctl == nil`）没有并发写者，未改。
Service 在首登完成前被取消时 Run 仍返回上游那句 `login to the server failed: <nil>...`，调用方应先看 ctx.Err()。

## 修改 2：`pkg/plugin/client/socks5.go`（审查 F2）

上游 `Socks5Plugin.Close()` 是空函数，而 go-socks5 在客户端一侧流 EOF 时只对目标连接做 `CloseWrite()`，
然后一直等目标先说话 / 先关（go-socks5 request.go `proxy()` / `handleConnect`）。外置 frpc 时代「停止」= 杀进程，
所有目标 socket 随进程关闭；进程内跑 frp 之后，每次「停止」/ Session 重建 / frp 内部重连都会留下
「handleConnect goroutine + 目标 socket」直到 wxbot 那头的远端说话或关闭。

改法（带 `juhe-proxy patch` 注释）：给 go-socks5 配一个 `Dial`（行为同默认的 `net.Dial`），把拨出的目标连接记进
插件的集合（包一层 `trackedConn`，`Close` 时摘掉，保留 `CloseWrite` 以免改变半关语义）；`Close()` 关掉集合里
全部目标连接，之后再拨号直接失败。frp 在代理关闭时调用插件 `Close()`（client/proxy/proxy.go `BaseProxy.Close`）。

回归测试：`internal/proxy/hardening_test.go` `TestSocks5PluginCloseClosesTargetConns`（不需要 frps；
上游写法下目标连接 2s 内读不到 EOF、handler goroutine 不退出）。

## 验证

`internal/proxy/frp_race_loopback_test.go`（build tag `loopback`，frps 0.53.2 以子进程运行）：

- `TestLoopbackFrpStopDuringLoginAndReconnect`：45 轮，分别在首登中、掐断连接后的重连登录中、刚上线时停止 Service。
- `TestLoopbackFrpNoZombieControlAfterStop`：用 ConnectorCreator 把重连登录卡住，停止 Service 后再放行，
  断言公网端口不会被迟到的登录重新打开（必现，不靠运气）。

```
JUHE_FRPS_BIN=/path/to/frps-0.53.2 go test -race -tags loopback -run LoopbackFrp -v ./internal/proxy/
```

- 未打补丁（上游原样）：`--- FAIL` ×2。-race 报 3 处 `DATA RACE`：
  `service.go:189`（读）/`:199`（读） vs `:372`（`stop()` 写 `svr.ctl=nil`），以及 `service.go:277`（`AddPrefix` 写）vs `control.go:146`（旧 Control 打日志读）；
  僵尸用例报 `zombie: remote port … is listening again after the Service was stopped`。
- 打补丁后：同一命令 `-count=3` 全部 PASS，无任何 race 报告。

## 升级 frp 时

换版本前先看上游是否已修（已核对：v0.68.1 的 `client/service.go:276`、`:286-287` 仍是同样的无锁读）。
重新 vendor 后按上表逐条重放（含 socks5.go），并跑上面的回环测试和 `TestSocks5PluginCloseClosesTargetConns` 确认。
