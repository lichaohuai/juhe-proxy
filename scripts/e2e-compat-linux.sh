#!/usr/bin/env bash
# 老客户端兼容性 e2e —— Linux 版 (部署前闸门, 与 scripts/e2e-compat.sh 一起跑; 只用本机, 不碰任何线上服务器)。
#
# 为什么还要这个: e2e-compat.sh 在 macOS 上原生跑 provisiond, 读不到 /proc/net/tcp{,6}, 所以「端口在监听」相关的
# 保护 (避开忙端口 / 见过在监听的老客户端端口隔离 / sweeper 观察) 全都没被测到; 老客户端也只是裸 frpc + grep。
# 这里:
#   - frps 0.53.2 + 新 provisiond 跑在本地 Linux 容器里 (/proc 真实可读; 默认用本机已有的 redis:6-alpine 镜像
#     当通用 Linux, 绝不 pull);
#   - 宿主机上跑【baseline 老 app 的真代码】: git archive 2c2288f 取出 baseline 源码, 编 scripts/testdata/oldapp
#     (逐字复刻老 app.go StartProxy: proxy.Provision + proxy.StartTunnel + 'port already used' 重试 3 次,
#     只看 frpc 第一条状态行) + 外置 frpc 0.68.1 (线上老客户端的版本)。
#
# 场景: A 老 app 首次启动 / B 重开换端口 / C sweeper 记下在监听 / D 撞租约端口 → 自动换端口 /
#       E 睡眠(暂停 frpc) + frps 重启 + 期间新客户分端口 → 醒来隧道恢复 / F 刷满租约 → 老 app 仍拿得到端口 (预留) /
#       G provisiond 恰在发码后重启 → 老 app 首次启动报错 (已知限制 COMPAT-2, 记录现状)。
# 只打印非机密结果 (token/口令/代码只落 0600 文件)。约 4-5 分钟 (等 sweeper 1 分钟 + hold 2 分钟)。
#
# 用法:
#   [OLD_FRPC=/opt/homebrew/bin/frpc] [E2E_IMAGE=redis:6-alpine] [JUHE_FRPS_LINUX_BIN=...] scripts/e2e-compat-linux.sh
# 对照实验: MODE=audit|enforce (默认 enforce); QDAYS=0 RESERVE=0 (关掉隔离与预留, 预期 E/F 出现老问题)。
# E2E_BASE (默认 32000; 占用 BASE..BASE+5 做端口池, BASE+88/89/443); E2E_KEEP=1 保留工作目录。
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
FRPC="${OLD_FRPC:-/opt/homebrew/bin/frpc}"
IMAGE="${E2E_IMAGE:-redis:6-alpine}"
BASE=${E2E_BASE:-32000}
POOL_START=$BASE
POOL_END=$((BASE + 5))
PROV_PORT=$((BASE + 88))
PLUG_PORT=$((BASE + 89))
FRPS_PORT=$((BASE + 443))
QDAYS=${QDAYS:-30}
RESERVE=${RESERVE:-2}
MODE=${MODE:-enforce}
CNAME=juhe-compat-e2e-$BASE
W="$(mktemp -d "${TMPDIR:-/tmp}/juhe-e2e-linux.XXXXXX")"
chmod 700 "$W"
PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); echo "  PASS  $*"; }
bad() { FAIL=$((FAIL + 1)); echo "  FAIL  $*"; }
check() { if eval "$1"; then ok "$2"; else bad "$2"; fi; }
section() { echo; echo "== $*"; }
cleanup() {
	for p in $(cat "$W/.hpids" 2>/dev/null); do [ -n "$p" ] && kill -INT "$p" 2>/dev/null; done
	sleep 1
	pkill -CONT -f "$W/wxbot-frpc" 2>/dev/null
	docker rm -f "$CNAME" >/dev/null 2>&1
	wait 2>/dev/null
	if [ "${E2E_KEEP:-0}" = 1 ]; then echo "工作目录保留在 $W"; else rm -rf "$W"; fi
}
trap cleanup EXIT

# ---------- 构建 ----------
section "构建 (全部离线, 只用本机模块缓存)"
command -v docker >/dev/null && docker image inspect "$IMAGE" >/dev/null 2>&1 || { echo "需要 docker 且本机已有镜像 $IMAGE (本脚本不 pull)"; exit 2; }
[ "$("$FRPC" -v 2>&1)" = "0.68.1" ] || { echo "OLD_FRPC 必须是 frpc 0.68.1 (线上老客户端版本)"; exit 2; }
ARCH=$(docker version --format '{{.Server.Arch}}')
(cd "$ROOT" && GOOS=linux GOARCH="$ARCH" CGO_ENABLED=0 go build -o "$W/provisiond" ./cmd/provisiond) || { echo "provisiond 构建失败"; exit 2; }
if [ -n "${JUHE_FRPS_LINUX_BIN:-}" ]; then
	cp "$JUHE_FRPS_LINUX_BIN" "$W/frps"
else # third_party/frp 的服务端代码与官方 v0.53.2 逐字相同 (补丁只在客户端), 与线上 frps 同版本
	(cd "$ROOT/third_party/frp" && GOOS=linux GOARCH="$ARCH" CGO_ENABLED=0 go build -trimpath -o "$W/frps" ./cmd/frps) || { echo "frps 构建失败"; exit 2; }
fi
# baseline 源码: 默认取 git 2c2288f; 原目录不在 git 里时用改造前的备份 tar (JUHE_BASELINE_TAR, 顶层目录 juhe-proxy/)
extract_baseline() {
	if [ -n "${JUHE_BASELINE_TAR:-}" ]; then
		tar -xzf "$JUHE_BASELINE_TAR" -C "$W/base" --strip-components=1 --exclude='*/node_modules' --exclude='*/dist'
	else
		git -C "$ROOT" archive 2c2288f | tar -x -C "$W/base"
	fi
}
mkdir -p "$W/base" && extract_baseline && mkdir -p "$W/base/cmd/oldapp" &&
	cp "$ROOT/scripts/testdata/oldapp/main.go" "$W/base/cmd/oldapp/" &&
	(cd "$W/base" && go build -o "$W/oldapp" ./cmd/oldapp) || { echo "老 app (baseline 2c2288f) 构建失败"; exit 2; }
OLDAPP="$W/oldapp"
echo "  provisiond/frps: linux/$ARCH  老 app: baseline 2c2288f + frpc $("$FRPC" -v)"

export TMPDIR=$W # 老 app 的临时 frpc toml 落这里
TOKEN=$(head -c 16 /dev/urandom | xxd -p)
read -r SEAL_PUB SEAL_PRIV < <("$OLDAPP" -keygen)
export SEAL_PRIV_B64=$SEAL_PRIV
cat >"$W/prov.json" <<EOF
{"listen":"0.0.0.0:$PROV_PORT","frpServerAddr":"127.0.0.1","frpServerPort":$FRPS_PORT,"frpToken":"$TOKEN",
 "portStart":$POOL_START,"portEnd":$POOL_END,"proxyCodeSealPubKey":"$SEAL_PUB",
 "pluginListen":"127.0.0.1:$PLUG_PORT","pluginMode":"$MODE","legacyQuarantineDays":$QDAYS,"legacyReservePorts":$RESERVE,
 "rateLimit":{"newLeasesPerIPPerHour":100}}
EOF
cat >"$W/frps.toml" <<EOF
bindAddr = "0.0.0.0"
bindPort = $FRPS_PORT
auth.method = "token"
auth.token = "$TOKEN"
log.level = "info"
allowPorts = [{ start = $POOL_START, end = $POOL_END }]

[[httpPlugins]]
name = "wxbot-lease"
addr = "127.0.0.1:$PLUG_PORT"
path = "/frps/handler"
ops = ["NewProxy"]
EOF
chmod 600 "$W/prov.json" "$W/frps.toml"

docker rm -f "$CNAME" >/dev/null 2>&1
docker run -d --pull=never --name "$CNAME" --entrypoint sh -v "$W:/w" \
	-p "127.0.0.1:$POOL_START-$POOL_END:$POOL_START-$POOL_END" -p "127.0.0.1:$PROV_PORT:$PROV_PORT" -p "127.0.0.1:$FRPS_PORT:$FRPS_PORT" \
	"$IMAGE" -c 'sleep 100000' >/dev/null || { echo "docker run 失败"; exit 2; }

dx() { docker exec -w /w "$CNAME" sh -c "$1"; }
start_prov() {
	dx '(nohup /w/provisiond -c /w/prov.json >>/w/prov.log 2>&1 &)'
	for _ in $(seq 1 50); do curl --noproxy '*' -sf "http://127.0.0.1:$PROV_PORT/api/health" >/dev/null 2>&1 && return 0; sleep 0.2; done
	return 1
}
start_frps() {
	dx 'L=$(grep -c "has been registered" frps.log 2>/dev/null); echo "${L:-0}" > .frps_regs; (nohup /w/frps -c /w/frps.toml >>/w/frps.log 2>&1 &)'
	for _ in $(seq 1 50); do dx '[ "$(grep -c "has been registered" frps.log)" -gt "$(cat .frps_regs)" ]' 2>/dev/null && return 0; sleep 0.2; done
	return 1
}
stop_frps() { dx 'pkill -f "/w/frps -c"; sleep 0.5'; }
provision() { # BODY OUTFILE -> http code
	curl --noproxy '*' -s -o "$2" -w '%{http_code}' -X POST -H 'Content-Type: application/json' -d "$1" "http://127.0.0.1:$PROV_PORT/api/provision"
	chmod 600 "$2" 2>/dev/null
}
jf() { python3 - "$@" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
for k in sys.argv[2:]:
    d = d[k]
print(str(d).lower() if isinstance(d, bool) else d)
PY
}
socks_health() { # PARAMSFILE (FrpcParams json) → 经这条 SOCKS5 出口访问 provisiond /api/health
	python3 - "$1" "$PROV_PORT" <<'PY'
import json, sys, subprocess
p = json.load(open(sys.argv[1]))
r = subprocess.run(["curl", "--noproxy", "", "-s", "--max-time", "5", "--socks5-hostname",
    "%s:%s@127.0.0.1:%d" % (p["socks5User"], p["socks5Pass"], p["remotePort"]),
    "http://127.0.0.1:%s/api/health" % sys.argv[2]], capture_output=True, text=True)
print(r.stdout.strip())
PY
}
# oldapp_start TAG [args...] → 跑老 app 直到打出 RESULT; 返回 pid (输出 oldapp-TAG.log)
oldapp_start() {
	local tag=$1
	shift
	"$OLDAPP" -api "http://127.0.0.1:$PROV_PORT/api/provision" -frpc "$FRPC" -params-out "$W/oldapp-$tag.params" "$@" >"$W/oldapp-$tag.log" 2>&1 &
	local pid=$!
	echo "$pid" >>"$W/.hpids"
	for _ in $(seq 1 250); do grep -q '^RESULT' "$W/oldapp-$tag.log" 2>/dev/null && break; sleep 0.2; done
	echo "$pid"
}
res() { grep -m1 '^RESULT' "$W/oldapp-$1.log" | sed -E 's/[0-9a-f]{32}/<32hex>/g'; }
oport() { grep -m1 -oE '^RESULT: ok port=[0-9]+' "$W/oldapp-$1.log" | grep -oE '[0-9]+$'; }

section "环境: Linux 容器 frps 0.53.2 + provisiond ($MODE, 隔离 $QDAYS 天, 老客户端预留 $RESERVE, 池 $POOL_START-$POOL_END 共 6 口)"
check 'start_prov' "provisiond 起来"
check 'start_frps' "frps 起来并注册插件"
check 'dx "grep -q \"frps 插件模式: $MODE\" prov.log"' "provisiond 模式 $MODE"
check '! dx "grep -q 读不到 prov.log"' "容器内 /proc/net/tcp6 可读 (没有「读不到」告警)"
check '[ "$(curl --noproxy "*" -s -o /dev/null -w "%{http_code}" http://127.0.0.1:$PROV_PORT/api/health)" = 200 ]' "health 200 (插件口在监听)"

section "A. 老 app 首次启动 (无 installId), 响应由老 api.go 解析, 代码按 wxbot 网关逻辑解开"
A_PID=$(oldapp_start A -client 425fd6813423)
check '[[ "$(res A)" == "RESULT: ok port="* ]]' "老 app: $(res A)"
check 'grep -q "^CODE: format=sealed decodes=true match=true" $W/oldapp-A.log' "代码(WXP1 密封)用网关同款解法解开且与 frpc 参数一致"
check '[ "$(socks_health $W/oldapp-A.params)" = "{\"ok\":true}" ]' "SOCKS5 经老客户端隧道可用"
PA=$(oport A)

section "B. 重开老 app → 新随机端口"
kill -INT "$A_PID"; wait "$A_PID" 2>/dev/null
sleep 1
B_PID=$(oldapp_start B -client 425fd6813423)
PB=$(oport B)
check '[[ "$(res B)" == "RESULT: ok port="* ]] && [ "$PB" != "$PA" ]' "重开后: $(res B) (上次 $PA)"
check '[ "$(socks_health $W/oldapp-B.params)" = "{\"ok\":true}" ]' "SOCKS5 可用"

section "C. 等 sweeper (每分钟) 记下老客户端端口在监听, 并合并落盘"
sleep 65
if [ "$QDAYS" -gt 0 ]; then
	check 'python3 -c "import json,sys; d=json.load(open(\"$W/leases.json\")); e=d[\"legacyPorts\"][\"ports\"].get(\"$PB\") or {}; sys.exit(0 if e.get(\"listening\") else 1)"' \
		"leases.json legacyPorts[$PB].listening 已记录 (Linux /proc 观察 + sweep 落盘生效)"
else
	echo "  info  (对照: 隔离关闭) 不记录老客户端端口"
fi

section "D. 撞租约端口: 先发一条新租约, 再让老 app 第一次拿到这个端口 (MITM 改 remotePort) → 应自动换端口"
IID1=$(head -c 16 /dev/urandom | xxd -p)
provision "{\"installId\":\"$IID1\"}" "$W/lease1.json" >/dev/null
NP=$(jf "$W/lease1.json" frpc remotePort)
check '[ "$NP" != "$PB" ]' "新租约端口 $NP 避开了在线老客户端的 $PB"
D_PID=$(oldapp_start D -client 425fd6813423 -force-port "$NP")
if [ "$MODE" = enforce ]; then
	check 'grep -q "^RETRY after: .*start error: port already used: port $NP is leased" $W/oldapp-D.log' \
		"老 app 第 1 次: $(grep -m1 '^RETRY' "$W/oldapp-D.log" | cut -c1-120)"
	check '[[ "$(res D)" == "RESULT: ok port="*"attempt=1" ]]' "老 app 自动换端口后成功: $(res D)"
else
	check '[[ "$(res D)" == "RESULT: ok port=$NP attempt=0" ]]' "audit: 老 app 直接占用了租约端口 $NP: $(res D)"
fi
kill -INT "$D_PID"; wait "$D_PID" 2>/dev/null

section "E. 睡眠: 老客户端 B 的 frpc 暂停 → frps 重启 (端口全部释放) → 期间新客户分端口 → frpc 恢复, 拿原端口 $PB 重新注册"
B_FRPC=$(pgrep -P "$B_PID" -f frpc)
kill -STOP "$B_FRPC"
stop_frps
check 'start_frps' "frps 重启"
sleep 1
LP=""
for i in 2 3 4 5 6 7; do
	ST=$(provision "{\"installId\":\"$(head -c 16 /dev/urandom | xxd -p)\"}" "$W/fill$i.json")
	if [ "$ST" = 200 ]; then LP="$LP $(jf "$W/fill$i.json" frpc remotePort)"; else LP="$LP [$ST]"; fi
done
echo "  info  睡眠期间新租约分到的端口:$LP"
if [ "$QDAYS" -gt 0 ]; then
	check '! echo " $LP " | grep -q " $PB "' "睡着的老客户端端口 $PB 没被分成新租约"
else
	check 'echo " $LP " | grep -q " $PB "' "(对照: 隔离与预留关闭) 睡着的老客户端端口 $PB 被分成了新租约"
fi
kill -CONT "$B_FRPC"
REC=""
for s in $(seq 1 45); do
	if [ "$(socks_health "$W/oldapp-B.params")" = '{"ok":true}' ]; then REC=$s; break; fi
	sleep 1
done
if [ "$QDAYS" -gt 0 ] || [ "$MODE" = audit ]; then
	check '[ -n "$REC" ]' "老客户端醒来后 ${REC:-?}s 内隧道恢复 (SOCKS5 可用)"
else
	check '[ -z "$REC" ]' "(对照) 老客户端醒来后被插件拒, 隧道静默不通 (老 app 仍显示运行中)"
fi

section "F. 等 hold (2min) 过期, 再用新 installId 刷 → 老 app 首次启动仍拿得到端口 (COMPAT-1/SEC-1: 给老客户端的预留)"
sleep 125
LP2=""
for i in 8 9 10 11 12 13; do
	ST=$(provision "{\"installId\":\"$(head -c 16 /dev/urandom | xxd -p)\"}" "$W/fill$i.json")
	if [ "$ST" = 200 ]; then LP2="$LP2 $(jf "$W/fill$i.json" frpc remotePort)"; else LP2="$LP2 [$ST]"; fi
done
echo "  info  第二轮新租约:$LP2"
F_PID=$(oldapp_start F -client 425fd6813423)
if [ "$RESERVE" != 0 ]; then
	check '[[ "$(res F)" == "RESULT: ok port="* ]]' "刷满租约后老 app 仍能启动: $(res F)"
	check '[ "$(socks_health $W/oldapp-F.params)" = "{\"ok\":true}" ]' "SOCKS5 可用"
else
	check '[[ "$(res F)" == "RESULT: provision-error "* ]]' "(对照: 不留预留) 老 app 拿不到端口: $(res F)"
fi
kill -INT "$F_PID" 2>/dev/null; wait "$F_PID" 2>/dev/null
if [ "$QDAYS" = 0 ] || [ "$RESERVE" = 0 ]; then echo; echo "== 结果 (对照实验): PASS $PASS  FAIL $FAIL"; [ "$FAIL" = 0 ]; exit; fi

section "G. provisiond 在发码后、frpc 注册前恰好重启 (systemd restart 窗口), 老 app 首次启动 —— 已知限制 COMPAT-2"
kill -INT "$B_PID"; wait "$B_PID" 2>/dev/null # 腾一个口
G_PID=$(oldapp_start G -client 425fd6813423 -hook "docker exec $CNAME sh -c 'pkill -f \"/w/provisiond -c\"; sleep 0.5; pgrep -f \"/w/provisiond -c\" || echo provisiond-stopped'")
check '[[ "$(res G)" == "RESULT: error"*"send NewProxy request to plugin error"* ]]' \
	"老 app 首次启动报错且不会自愈 (老 app 见第一条 start error 就杀掉 frpc; 需用户再点启动): $(res G | cut -c1-90)"
check 'start_prov' "provisiond 回来"
G2_PID=$(oldapp_start G2 -client 425fd6813423)
check '[[ "$(res G2)" == "RESULT: ok port="* ]]' "用户再点一次启动即恢复: $(res G2)"
kill -INT "$G2_PID" 2>/dev/null; wait "$G2_PID" 2>/dev/null

echo
echo "== 结果: PASS $PASS  FAIL $FAIL"
dx "grep -E '插件\[|legacy|sticky|告警' prov.log" | sed -E 's/[0-9a-f]{32}/<32hex>/g' >"$W/prov-decisions.txt"
[ "$FAIL" = 0 ]
