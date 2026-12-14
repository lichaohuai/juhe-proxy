#!/usr/bin/env bash
# 新客户端专用 frps + stickyOnly provisiond 的端到端测试 (本机, 只用 127.0.0.1, 不碰任何线上服务器)。
#
#   (a) 老式发码 (无 installId) → 400, 不下发任何线路参数
#   (b) 新客户端 cmd/smoke 上线; 重启后同端口同代码; 经隧道的 SOCKS5 (租约口令) 走通, 错误口令 / 无口令连不上
#   (c) 抢注: 外置 frpc 0.68.1 注册别人的租约端口 (不带 lease 元数据) → 插件拒 "port already used ... missing lease token"
#   (d) 注册池内没有租约的端口 → 插件拒 "has no wxbot-proxy lease" (新客户端见到它会重新发码, 不会进冲突/换端口分支)
#   (e) 注册池外端口 → 被拒 (frps 先调插件再按 allowPorts 绑端口, 所以通常是插件以「无租约」先拒; allowPorts 是插件降级时的兜底)
#   (f) 日志里没有 token / 口令 / leaseToken / 代码
#
# 用法: JUHE_FRPS_BIN=/path/to/frps-0.53.2 [OLD_FRPC=/opt/homebrew/bin/frpc] [E2E_BASE=28000] scripts/e2e-stickyonly.sh
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
FRPS="${JUHE_FRPS_BIN:?请设置 JUHE_FRPS_BIN=frps 0.53.2 可执行文件}"
FRPC="${OLD_FRPC:-/opt/homebrew/bin/frpc}"
BASE="${E2E_BASE:-28000}"
POOL_START=$BASE
POOL_END=$((BASE + 9))
PROV_PORT=$((BASE + 88))
PLUG_PORT=$((BASE + 89))
FRPS_PORT=$((BASE + 443))
WORK="$(mktemp -d "${TMPDIR:-/tmp}/juhe-e2e-so.XXXXXX")"
chmod 700 "$WORK"
PASS=0
FAIL=0
PIDS=()
cleanup() {
	for p in "${PIDS[@]:-}"; do [ -n "$p" ] && kill "$p" 2>/dev/null; done
	wait 2>/dev/null
	if [ "${E2E_KEEP:-0}" = 1 ]; then echo "工作目录保留在 $WORK"; else rm -rf "$WORK"; fi
}
trap cleanup EXIT
ok() { PASS=$((PASS + 1)); echo "  PASS  $*"; }
bad() { FAIL=$((FAIL + 1)); echo "  FAIL  $*"; }
check() { if eval "$1"; then ok "$2"; else bad "$2"; fi; }
section() { echo; echo "== $*"; }
wait_grep() { for _ in $(seq 1 $(($3 * 10))); do grep -qE "$2" "$1" 2>/dev/null && return 0; sleep 0.1; done; return 1; }
jf() { python3 - "$@" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
for k in sys.argv[2:]:
    d = d[k]
print(str(d).lower() if isinstance(d, bool) else d)
PY
}

section "环境"
[ "$("$FRPS" -v 2>&1)" = "0.53.2" ] || { echo "需要 frps 0.53.2"; exit 2; }
[ "$("$FRPC" -v 2>&1)" = "0.68.1" ] || { echo "OLD_FRPC 必须是 frpc 0.68.1"; exit 2; }
for p in $(seq "$POOL_START" "$POOL_END") "$PROV_PORT" "$PLUG_PORT" "$FRPS_PORT"; do
	if (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null; then echo "端口 $p 已被占用, 换 E2E_BASE"; exit 2; fi
done
(cd "$ROOT" && CGO_ENABLED=0 go build -o "$WORK/provisiond" ./cmd/provisiond && go build -o "$WORK/smoke" ./cmd/smoke) || { echo "构建失败"; exit 2; }
TOKEN=$(head -c 32 /dev/urandom | xxd -p | tr -d '\n')
cd "$WORK"
cat >prov.json <<EOF
{"listen":"127.0.0.1:$PROV_PORT","frpServerAddr":"127.0.0.1","frpServerPort":$FRPS_PORT,"frpToken":"$TOKEN",
 "portStart":$POOL_START,"portEnd":$POOL_END,"pluginListen":"127.0.0.1:$PLUG_PORT","pluginMode":"enforce","stickyOnly":true,
 "leasesFile":"$WORK/state/leases.json"}
EOF
cat >frps.toml <<EOF
bindAddr = "127.0.0.1"
bindPort = $FRPS_PORT
proxyBindAddr = "127.0.0.1"
auth.method = "token"
auth.token = "$TOKEN"
allowPorts = [{ start = $POOL_START, end = $POOL_END }]
log.to = "$WORK/frps.log"
log.level = "info"

[[httpPlugins]]
name = "wxbot-lease"
addr = "127.0.0.1:$PLUG_PORT"
path = "/frps/handler"
ops = ["NewProxy"]
EOF
chmod 600 prov.json frps.toml
mkdir -m 700 state

section "启动 provisiond (stickyOnly, enforce) + frps 0.53.2 (allowPorts + 插件)"
"$WORK/provisiond" -c prov.json >>prov.log 2>&1 &
PIDS+=($!)
check 'for _ in $(seq 1 50); do [ "$(curl --noproxy "*" -s http://127.0.0.1:$PROV_PORT/api/health)" = "{\"ok\":true}" ] && break; sleep 0.1; done; [ "$(curl --noproxy "*" -s http://127.0.0.1:$PROV_PORT/api/health)" = "{\"ok\":true}" ]' "provisiond 健康"
check 'grep -q "只服务新客户端 (stickyOnly)" prov.log' "provisiond 以 stickyOnly 启动"
"$FRPS" -c frps.toml >/dev/null 2>&1 &
PIDS+=($!)
check 'wait_grep frps.log "plugin \[wxbot-lease\] has been registered" 5' "frps 注册了插件"

provision() { curl --noproxy '*' -s -o "$2" -w '%{http_code}' -X POST -H 'Content-Type: application/json' -d "$1" "http://127.0.0.1:$PROV_PORT/api/provision"; chmod 600 "$2" 2>/dev/null; }

section "(a) 老式发码 → 400"
LEGACY_BODY='{"license":"","client":"425fd6813423"}'
LC=$(provision "$LEGACY_BODY" legacy.json)
LERR=$(python3 -c 'import json;print(json.load(open("legacy.json")).get("error",""))' 2>/dev/null)
check '[ "$LC" = 400 ] && [ "$(jf legacy.json ok)" = false ] && ! grep -q frpc legacy.json' "老客户端形态 HTTP $LC, 无线路参数 ($LERR)"

INSTALL_ID=$(head -c 16 /dev/urandom | xxd -p)
socks() { # RESPFILE [PASS] → provisiond /api/health 经 SOCKS5 出口 (--noproxy '' 防 NO_PROXY 让 curl 绕过 socks)
	curl --noproxy '' -s --max-time 5 --socks5-hostname "$(jf "$1" frpc socks5User):${2:-$(jf "$1" frpc socks5Pass)}@127.0.0.1:$(jf "$1" frpc remotePort)" \
		"http://127.0.0.1:$PROV_PORT/api/health"
}
run_smoke() { # TAG [RESPFILE]
	JUHE_API_URL="http://127.0.0.1:$PROV_PORT/api/provision" JUHE_STATE_DIR="$WORK/state-client" \
		"$WORK/smoke" -dur 60s -install-id "$INSTALL_ID" >"smoke-$1.log" 2>&1 &
	local pid=$! rc
	PIDS+=("$pid")
	wait_grep "smoke-$1.log" '^CODE:' 30
	rc=$?
	sleep 1
	if [ -n "${2:-}" ]; then
		socks "$2" >"smoke-$1.socks" 2>/dev/null
		socks "$2" wrong-pass >"smoke-$1.bad" 2>/dev/null
	fi
	kill -INT "$pid" 2>/dev/null
	wait "$pid" 2>/dev/null
	return $rc
}
smoke_port() { grep -m1 -oE 'running=true .*port=[0-9]+' "smoke-$1.log" | grep -oE '[0-9]+$'; }
smoke_code() { grep -m1 '^CODE:' "smoke-$1.log" | sed -E 's/^CODE: ([^ ]+).*/\1/'; }

section "(b) 新客户端上线 / 重启同端口同代码 / SOCKS5 经隧道"
check 'run_smoke 1' "新客户端上线"
P1=$(smoke_port 1)
check '[ -n "$P1" ] && [ "$P1" -ge $POOL_START ] && [ "$P1" -le $POOL_END ]' "端口 $P1 在池内"
SAME_BODY="{\"installId\":\"$INSTALL_ID\",\"client\":\"425fd6813423\",\"clientVersion\":\"2.0.0\"}"
SC=$(provision "$SAME_BODY" same.json)
check '[ "$SC" = 200 ] && [ "$(jf same.json frpc remotePort)" = "$P1" ]' "同一 installId 再发码: HTTP $SC, 同端口"
check 'run_smoke 2 same.json' "新客户端重启后再次上线"
check '[ "$(smoke_port 2)" = "$P1" ] && [ "$(smoke_code 1)" = "$(smoke_code 2)" ]' "重启前后同端口、同代码"
check '[ "$(cat smoke-2.socks)" = "{\"ok\":true}" ]' "经隧道的 SOCKS5 (租约口令) 走通"
check '[ -z "$(cat smoke-2.bad)" ]' "错误口令连不上"

TOKEN_TOML() { # PORT NAME → 外置 frpc 配置 (不带 lease 元数据, 用共享 token)
	cat <<EOF
serverAddr = "127.0.0.1"
serverPort = $FRPS_PORT
auth.method = "token"
auth.token = "$TOKEN"
loginFailExit = false
log.to = "console"
[[proxies]]
name = "wxbot-socks5-$1"
type = "tcp"
remotePort = $1
[proxies.plugin]
type = "socks5"
username = "squatter"
password = "squatter"
EOF
}
squat() { # PORT → frpc 第一条关键行
	TOKEN_TOML "$1" >"sq-$1.toml"
	chmod 600 "sq-$1.toml"
	"$FRPC" -c "sq-$1.toml" >"sq-$1.log" 2>&1 &
	local pid=$!
	PIDS+=("$pid")
	wait_grep "sq-$1.log" 'start proxy success|start error|port already used|port not allowed|lease' 10
	kill "$pid" 2>/dev/null
	wait "$pid" 2>/dev/null
	grep -m1 -oE 'start proxy success|start error.*|port not allowed.*' "sq-$1.log" | head -1
}

section "(c)(d)(e) 抢注 / 无租约端口 / 池外端口 (外置 frpc 0.68.1, 共享 token, 无 lease 元数据)"
R=$(squat "$P1")
check '[[ "$R" == *"port already used"* && "$R" == *"missing lease token"* ]]' "(c) 抢别人的租约端口 → 拒 ($R)"
FREE=$POOL_START
[ "$FREE" = "$P1" ] && FREE=$((POOL_START + 1))
R=$(squat "$FREE")
check '[[ "$R" == *"has no wxbot-proxy lease"* && "$R" != *"port already used"* && "$R" != *"port not allowed"* ]]' "(d) 池内无租约端口 → 拒 ($R)"
R=$(squat $((POOL_END + 1)))
# frps 先调插件再按 allowPorts 绑端口, 所以池外端口通常先被插件以「无租约」拒掉; 两道任一拒绝都算对
check '[[ "$R" == *"start error"* && "$R" != *"start proxy success"* ]]' "(e) 池外端口 → 拒 ($R)"

section "(f) 日志里没有机密"
SECRETS=$(python3 - same.json "$TOKEN" <<'PY'
import json, sys
d = json.load(open(sys.argv[1])); f = d["frpc"]
print("\n".join(x for x in (sys.argv[2], f["socks5Pass"], f["leaseToken"], d["code"]) if x))
PY
)
check '! grep -rqF -f <(echo "$SECRETS") prov.log frps.log smoke-*.log' "provisiond / frps / 客户端日志里没有 token / 口令 / leaseToken / 代码"
echo; echo "  插件判定: 放行 $(grep -c '插件\[enforce\]: 放行' prov.log)  拒绝 $(grep -c '插件\[enforce\]: 拒绝' prov.log)"
echo; echo "== 结果: PASS $PASS  FAIL $FAIL"
[ "$FAIL" = 0 ]
