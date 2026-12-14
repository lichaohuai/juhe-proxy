#!/usr/bin/env bash
# 端到端兼容性测试 (本机, 只用 127.0.0.1, 不碰任何线上服务器)。
#
# 拓扑: frps 0.53.2 (allowPorts + [[httpPlugins]]) → 本仓库的新 provisiond (pluginListen 回环)
#       先 audit 再 enforce, 每个模式下跑:
#   (i)   老客户端: 外置 frpc 0.68.1 + 旧 TOML 模板 (与 baseline 2c2288f internal/proxy/frpc.go 逐字相同)
#         + 老式发码请求 {"license":"","client":"<12hex>"} (无 installId) → 必须 start proxy success, SOCKS5 鉴权可用;
#   (ii)  新客户端: cmd/smoke (进程内 frp, 带 installId + leaseToken) → 在线, 重启前后同端口 + 同代码;
#   (iii) 抢注者: frpc 注册别人的租约端口但不带对的 lease 元数据 → audit 放行(并记「将拒绝」), enforce 拒;
#   (iv)  provisiond 停掉 → 新注册失败 → provisiond 回来 → 已在线、断线重连的老客户端 ~35s 内自愈;
#         恰好在停机窗口里【首次启动】的老客户端: 老 app 见到第一条 start error 就判失败 (COMPAT-2, 已知限制);
#   (v)   插件口被占 → provisiond 不退出: 公网发码照常, /api/health 503 plugin=down (COMPAT-4);
#   (vi)  编 installId 刷租约 → 按 IP 限流 429, 老客户端照常 200 (COMPAT-1 / SEC-1)。
# 只打印非机密结果 (frp token / socks5 口令 / leaseToken / installId / 代码 一律不打印, 且每次随机生成)。
#
# ★本脚本在 macOS 上原生跑 provisiond, 读不到 /proc/net/tcp{,6}: 「端口在监听」相关的保护 (忙端口 / 见过在监听的
#   老客户端端口隔离 / sweeper) 在这里测不到, 老客户端也只是裸 frpc。部署前还必须跑 scripts/e2e-compat-linux.sh
#   (Linux 容器 + baseline 老 app 真代码)。
#
# 用法:
#   JUHE_FRPS_BIN=/path/to/frps-0.53.2 [OLD_FRPC=/opt/homebrew/bin/frpc] [JUHE_BASELINE_TAR=改造前备份.tar.gz] scripts/e2e-compat.sh
# 可选: E2E_BASE (默认 27000; 占用 BASE..BASE+19 做端口池, BASE+87/88/89/443 做第二个 provisiond/provisiond/插件/frps)
#       E2E_KEEP=1 保留工作目录 (日志) 方便排查。
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
FRPS="${JUHE_FRPS_BIN:?请设置 JUHE_FRPS_BIN=frps 0.53.2 可执行文件}"
FRPC="${OLD_FRPC:-/opt/homebrew/bin/frpc}"
BASE="${E2E_BASE:-27000}"
POOL_START=$BASE
POOL_END=$((BASE + 19))
RESERVED=$((BASE + 7))
PROV2_PORT=$((BASE + 87))
PROV_PORT=$((BASE + 88))
PLUG_PORT=$((BASE + 89))
FRPS_PORT=$((BASE + 443))
LEGACY_CLIENT_ID="425fd6813423" # 老客户端: 主机名哈希前 12 位

WORK="$(mktemp -d "${TMPDIR:-/tmp}/juhe-e2e.XXXXXX")"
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

# ---------- 准备 ----------
section "环境"
echo "  frps : $("$FRPS" -v 2>&1)  ($FRPS)"
echo "  frpc : $("$FRPC" -v 2>&1)  ($FRPC, 老客户端所用版本)"
[ "$("$FRPS" -v 2>&1)" = "0.53.2" ] || { echo "需要 frps 0.53.2"; exit 2; }
for p in $(seq "$POOL_START" "$POOL_END") "$PROV2_PORT" "$PROV_PORT" "$PLUG_PORT" "$FRPS_PORT"; do
	if (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null; then echo "端口 $p 已被占用, 换 E2E_BASE"; exit 2; fi
done
(cd "$ROOT" && CGO_ENABLED=0 go build -o "$WORK/provisiond" ./cmd/provisiond && go build -o "$WORK/smoke" ./cmd/smoke) || {
	echo "构建失败"
	exit 2
}
echo "  构建: provisiond + smoke → $WORK"

TOKEN=$(head -c 16 /dev/urandom | xxd -p)
cd "$WORK"

write_prov_cfg() { # $1=pluginMode
	cat >prov.json <<EOF
{"listen":"127.0.0.1:$PROV_PORT","frpServerAddr":"127.0.0.1","frpServerPort":$FRPS_PORT,"frpToken":"$TOKEN",
 "portStart":$POOL_START,"portEnd":$POOL_END,"reservedPorts":[$RESERVED],
 "pluginListen":"127.0.0.1:$PLUG_PORT","pluginMode":"$1","legacyQuarantineDays":30}
EOF
	chmod 600 prov.json
}
cat >frps.toml <<EOF
bindAddr = "127.0.0.1"
bindPort = $FRPS_PORT
proxyBindAddr = "127.0.0.1"
auth.method = "token"
auth.token = "$TOKEN"
log.level = "info"
allowPorts = [{ start = $POOL_START, end = $((RESERVED - 1)) }, { start = $((RESERVED + 1)), end = $POOL_END }]

[[httpPlugins]]
name = "wxbot-lease"
addr = "127.0.0.1:$PLUG_PORT"
path = "/frps/handler"
ops = ["NewProxy"]
EOF
chmod 600 frps.toml

PROV_PID=""
start_prov() {
	"$WORK/provisiond" -c prov.json >>prov.log 2>&1 &
	PROV_PID=$!
	PIDS+=("$PROV_PID")
	for _ in $(seq 1 50); do
		curl --noproxy '*' -sf "http://127.0.0.1:$PROV_PORT/api/health" >/dev/null 2>&1 && return 0
		sleep 0.1
	done
	return 1
}
stop_prov() { kill "$PROV_PID" 2>/dev/null; wait "$PROV_PID" 2>/dev/null; PROV_PID=""; }
FRPS_PID=""
start_frps() {
	"$FRPS" -c frps.toml >>frps.log 2>&1 &
	FRPS_PID=$!
	PIDS+=("$FRPS_PID")
	for _ in $(seq 1 50); do
		(exec 3<>"/dev/tcp/127.0.0.1/$FRPS_PORT") 2>/dev/null && return 0
		sleep 0.1
	done
	return 1
}

# provision BODY OUTFILE → HTTP 状态码 (响应体只落盘 0600, 不打印)
provision() {
	curl --noproxy '*' -s -o "$2" -w '%{http_code}' -X POST -H 'Content-Type: application/json' -d "$1" "http://127.0.0.1:$PROV_PORT/api/provision"
	chmod 600 "$2" 2>/dev/null
}
# jf FILE KEY... → JSON 取值 (例: jf r.json frpc remotePort)
jf() { python3 - "$@" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
for k in sys.argv[2:]:
    d = d[k]
print(str(d).lower() if isinstance(d, bool) else d)
PY
}
sha() { python3 -c 'import hashlib,sys; print(hashlib.sha256(sys.stdin.read().encode()).hexdigest()[:12])'; }

# 旧 TOML 模板: 与 baseline internal/proxy/frpc.go frpcConfigTemplate 逐字相同 (下面有比对)
OLD_TEMPLATE='serverAddr = "%s"
serverPort = %d
auth.method = "token"
auth.token = "%s"
loginFailExit = false
log.to = "console"
log.level = "info"

[[proxies]]
name = "wxbot-socks5-%d"
type = "tcp"
remotePort = %d
[proxies.plugin]
type = "socks5"
username = "%s"
password = "%s"
'
# old_toml RESPFILE OUT → 用发码响应按旧模板写 frpc 配置
old_toml() {
	local port
	port=$(jf "$1" frpc remotePort)
	# shellcheck disable=SC2059
	printf "$OLD_TEMPLATE" "$(jf "$1" frpc serverAddr)" "$(jf "$1" frpc serverPort)" "$(jf "$1" frpc token)" \
		"$port" "$port" "$(jf "$1" frpc socks5User)" "$(jf "$1" frpc socks5Pass)" >"$2"
	chmod 600 "$2"
}
# run_frpc TOML LOG → pid
run_frpc() { "$FRPC" -c "$1" >"$2" 2>&1 & echo $!; }
# 老 app (baseline internal/proxy/frpc.go watch) 只看第一条关键行: success → 就绪, 其余 → 报错
old_app_verdict() {
	grep -m1 -E 'start proxy success|login to server failed|start error|port already used|proxy already exists' "$1" 2>/dev/null |
		grep -oE 'start proxy success|login to server failed.*|start error.*|port already used.*|proxy already exists.*' | head -1 |
		sed -E 's/[0-9a-f]{32}/<32hex>/g'
}
perm() { stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1"; }
# 脚本里的旧模板必须与 baseline 提交里的 frpcConfigTemplate 逐字相同
# 原目录不在 git 里时用改造前的备份 tar (JUHE_BASELINE_TAR, 顶层目录 juhe-proxy/) 取同一份文件
baseline_frpc_go() {
	if [ -n "${JUHE_BASELINE_TAR:-}" ]; then
		tar -xzOf "$JUHE_BASELINE_TAR" juhe-proxy/internal/proxy/frpc.go
	else
		git -C "$ROOT" show 2c2288f:internal/proxy/frpc.go
	fi
}
template_matches_baseline() {
	baseline_frpc_go 2>/dev/null | python3 -c '
import re, sys
m = re.search(r"frpcConfigTemplate = \x60(.*?)\x60", sys.stdin.read(), re.S)
sys.exit(0 if m and m.group(1) == sys.argv[1] else 1)' "$OLD_TEMPLATE"
}
wait_grep() { # FILE PATTERN TIMEOUT_S
	for _ in $(seq 1 $(($3 * 10))); do
		grep -qE "$2" "$1" 2>/dev/null && return 0
		sleep 0.1
	done
	return 1
}
# ★ SOCKS5 检查必须带 --noproxy '': 环境里的 NO_PROXY=127.0.0.1 会让 curl 对 127.0.0.1 目标【绕过】
#   --socks5-hostname 直连, 于是「经隧道」的检查全是假阳性 (连错误口令都 200)。空列表 = 覆盖环境变量。
socks_health() { # RESPFILE → provisiond /api/health 经这条 SOCKS5 出口
	curl --noproxy '' -s --max-time 5 --socks5-hostname "$(jf "$1" frpc socks5User):$(jf "$1" frpc socks5Pass)@127.0.0.1:$(jf "$1" frpc remotePort)" \
		"http://127.0.0.1:$PROV_PORT/api/health"
}
socks_badauth() { # RESPFILE → 错误口令 / 不带口令都必须连不上
	local a b
	curl --noproxy '' -s --max-time 5 --socks5-hostname "$(jf "$1" frpc socks5User):wrong-pass@127.0.0.1:$(jf "$1" frpc remotePort)" \
		"http://127.0.0.1:$PROV_PORT/api/health" >/dev/null 2>&1 && a=open || a=refused
	curl --noproxy '' -s --max-time 5 --socks5-hostname "127.0.0.1:$(jf "$1" frpc remotePort)" \
		"http://127.0.0.1:$PROV_PORT/api/health" >/dev/null 2>&1 && b=open || b=refused
	echo "$a/$b"
}

INSTALL_ID=$(head -c 16 /dev/urandom | xxd -p)
# run_smoke TAG [RESPFILE] → 跑新客户端直到在线后 Ctrl+C; 输出存 smoke-TAG.log。
# 给了 RESPFILE (同一 installId 的发码响应) 就在在线期间经它的 SOCKS5 出口打一次 health, 结果存 smoke-TAG.socks
run_smoke() {
	JUHE_API_URL="http://127.0.0.1:$PROV_PORT/api/provision" JUHE_STATE_DIR="$WORK/state-new" \
		"$WORK/smoke" -dur 60s -install-id "$INSTALL_ID" >"smoke-$1.log" 2>&1 &
	local pid=$!
	PIDS+=("$pid")
	wait_grep "smoke-$1.log" '^CODE:' 30
	local rc=$?
	sleep 1
	[ -n "${2:-}" ] && socks_health "$2" >"smoke-$1.socks" 2>/dev/null
	kill -INT "$pid" 2>/dev/null
	wait "$pid" 2>/dev/null
	return $rc
}
smoke_port() { grep -m1 -oE 'running=true .*port=[0-9]+' "smoke-$1.log" | grep -oE '[0-9]+$'; }
smoke_code() { grep -m1 '^CODE:' "smoke-$1.log" | sed -E 's/^CODE: ([^ ]+).*/\1/'; }

# ---------- 起服务 ----------
section "启动 frps 0.53.2 (allowPorts + httpPlugins) 与新 provisiond (audit)"
write_prov_cfg audit
check 'start_prov' "provisiond(audit) 起来, /api/health 可用"
check 'start_frps' "frps 起来"
check 'wait_grep frps.log "plugin \[wxbot-lease\] has been registered" 5' "frps 注册了 wxbot-lease 插件"
check 'template_matches_baseline' "脚本里的旧 TOML 模板与 baseline 2c2288f internal/proxy/frpc.go 逐字一致"

for MODE in audit enforce; do
	if [ "$MODE" = enforce ]; then
		section "切到 enforce: 只改 provisiond 配置并重启 provisiond (frps 不动)"
		stop_prov
		write_prov_cfg enforce
		check 'start_prov' "provisiond(enforce) 重启"
		check 'grep -q "frps 插件模式: enforce" prov.log' "provisiond 日志确认 enforce"
		check '[ "$(old_app_verdict old-audit.log)" = "start proxy success" ] && [ "$(socks_health old-audit.json)" = "{\"ok\":true}" ]' \
			"audit 阶段上线的老客户端不受 provisiond 重启影响, SOCKS5 仍可用"
	fi

	section "[$MODE] (i) 老客户端: frpc 0.68.1 + 旧 TOML + 无 installId 的发码"
	ST=$(provision "{\"license\":\"\",\"client\":\"$LEGACY_CLIENT_ID\"}" "old-$MODE.json")
	LP=$(jf "old-$MODE.json" frpc remotePort)
	check '[ "$ST" = 200 ] && [ "$(jf old-$MODE.json lease sticky)" = false ] && [ -z "$(jf old-$MODE.json frpc leaseToken)" ]' \
		"老式发码 HTTP $ST, 非粘性, leaseToken 为空 (port=$LP)"
	check '[ "$LP" -ge $POOL_START ] && [ "$LP" -le $POOL_END ] && [ "$LP" != $RESERVED ]' "老客户端端口在池内且不是保留端口"
	old_toml "old-$MODE.json" "old-$MODE.toml"
	OLD_PID=$(run_frpc "old-$MODE.toml" "old-$MODE.log")
	PIDS+=("$OLD_PID")
	wait_grep "old-$MODE.log" 'start proxy success|start error|login to server failed' 15
	check '[ "$(old_app_verdict old-$MODE.log)" = "start proxy success" ]' "老 app 看到的第一条状态 = '$(old_app_verdict "old-$MODE.log")'"
	check '[ "$(socks_health old-$MODE.json)" = "{\"ok\":true}" ]' "SOCKS5 鉴权(对的口令)走通隧道"
	check '[ "$(socks_badauth old-$MODE.json)" = refused/refused ]' "SOCKS5 错误口令 / 无口令被拒 (证明请求确实经过隧道里的 socks5 插件)"
	check 'grep -qE "frps 插件\[$MODE\]: 放行 proxy=\"wxbot-socks5-$LP\"" prov.log' "插件对老客户端的判定 = 放行"

	section "[$MODE] (ii) 新客户端: cmd/smoke (installId + leaseToken), 重启前后同端口同代码"
	run_smoke "$MODE-1"
	check '[ $? = 0 ] && grep -q "running=true" smoke-$MODE-1.log' \
		"新客户端上线 ($(grep -m1 -oE 'STATE: online.*' "smoke-$MODE-1.log" | sed -E 's/ +/ /g; s/ title=.*//'))"
	provision "{\"installId\":\"$INSTALL_ID\",\"client\":\"$LEGACY_CLIENT_ID\"}" "new-$MODE.json" >/dev/null
	run_smoke "$MODE-2" "new-$MODE.json"
	check '[ $? = 0 ] && grep -q "running=true" smoke-$MODE-2.log' "新客户端重启(进程重开)后再次上线"
	check '[ "$(cat smoke-$MODE-2.socks 2>/dev/null)" = "{\"ok\":true}" ]' "经新客户端隧道的 SOCKS5 (租约口令) 走通"
	NP=$(smoke_port "$MODE-1")
	check '[ -n "$NP" ] && [ "$NP" = "$(smoke_port $MODE-2)" ] && [ "$(smoke_code $MODE-1)" = "$(smoke_code $MODE-2)" ]' \
		"两次启动 端口相同 ($NP / $(smoke_port "$MODE-2")) 代码前缀相同"
	CODE_SHA=$(jf "new-$MODE.json" code | sha)
	check '[ "$(jf new-$MODE.json frpc remotePort)" = "$NP" ] && [ "$(jf new-$MODE.json lease sticky)" = true ] && [ "$(jf new-$MODE.json lease new)" = false ]' \
		"服务端: 同一 installId 仍是这条粘性租约 (sticky=true new=false), code sha256[:12]=$CODE_SHA"
	[ "$MODE" = enforce ] && check '[ "$CODE_SHA" = "$CODE_SHA_audit" ]' "跨 provisiond 重启(audit→enforce) 代码字节级相同"
	eval "CODE_SHA_$MODE=$CODE_SHA"
	check 'grep -qE "frps 插件\[$MODE\]: 放行 proxy=\"wxbot-socks5-$NP\" type=\"tcp\" port=$NP leased=true" prov.log' \
		"插件对新客户端(带对的 leaseToken)的判定 = 放行"
	check '[ "$NP" != "$LP" ]' "新客户端租约端口 ≠ 老客户端端口"

	section "[$MODE] (iii) 抢注者: 新客户端离线时 frpc 0.68.1 注册它的租约端口 $NP"
	cp "old-$MODE.json" "squat-$MODE.json"
	python3 - "squat-$MODE.json" "$NP" <<'PY'
import json, sys
d = json.load(open(sys.argv[1])); d["frpc"]["remotePort"] = int(sys.argv[2]); json.dump(d, open(sys.argv[1], "w"))
PY
	old_toml "squat-$MODE.json" "squat-$MODE.toml" # 标准代理名 wxbot-socks5-NP, 无 metas
	cp "squat-$MODE.toml" "squat2-$MODE.toml"
	printf '[proxies.metadatas]\nlease = "%s"\n' "00000000000000000000000000000000" >>"squat2-$MODE.toml"
	for S in squat squat2; do
		SP=$(run_frpc "$S-$MODE.toml" "$S-$MODE.log")
		PIDS+=("$SP")
		wait_grep "$S-$MODE.log" 'start proxy success|start error' 15
		V=$(old_app_verdict "$S-$MODE.log")
		DESC="无 lease 元数据"
		[ "$S" = squat2 ] && DESC="错误的 lease 令牌"
		if [ "$MODE" = audit ]; then
			check '[ "$V" = "start proxy success" ]' "audit: 抢注者($DESC) 放行: '$V'"
		else
			check '[[ "$V" == "start error: port already used: port $NP is leased"* ]]' "enforce: 抢注者($DESC) 被拒: '$V'"
		fi
		kill "$SP" 2>/dev/null
		wait "$SP" 2>/dev/null
		sleep 0.5
	done
	if [ "$MODE" = audit ]; then
		check '[ "$(grep -c "frps 插件\[audit\]: 将拒绝(审计模式, 已放行) proxy=\"wxbot-socks5-$NP\"" prov.log)" -ge 2 ]' \
			"audit: provisiond 记下了 '将拒绝' 日志 (≥2 条, 端口 $NP)"
	else
		check '[ "$(grep -c "frps 插件\[enforce\]: 拒绝 proxy=\"wxbot-socks5-$NP\"" prov.log)" -ge 2 ]' "enforce: provisiond 记下了拒绝日志"
		# 客户端从不会发的形态: remote_port 0 / 代理名不对
		sed -e "s/^remotePort = .*/remotePort = 0/" -e "s/^name = .*/name = \"wxbot-socks5-0\"/" "old-$MODE.toml" >"port0-$MODE.toml"
		BP=$((POOL_END - 1))
		[ "$BP" = "$NP" ] && BP=$((POOL_END - 2))
		sed -e "s/^name = .*/name = \"hijack-name\"/" -e "s/^remotePort = .*/remotePort = $BP/" "old-$MODE.toml" >"badname-$MODE.toml"
		for S in port0 badname; do
			SP=$(run_frpc "$S-$MODE.toml" "$S-$MODE.log")
			PIDS+=("$SP")
			wait_grep "$S-$MODE.log" 'start proxy success|start error' 15
			V=$(old_app_verdict "$S-$MODE.log")
			check '[[ "$V" == "start error: "*"not allowed"* ]]' "enforce: $S 被拒: '$V'"
			kill "$SP" 2>/dev/null
			wait "$SP" 2>/dev/null
		done
	fi
done

section "(iv) provisiond 停掉 → 新注册失败 → provisiond 回来 → 老客户端自愈"
provision "{\"license\":\"\",\"client\":\"$LEGACY_CLIENT_ID\"}" "old-late.json" >/dev/null # 停之前先领好参数
old_toml "old-late.json" "old-late.toml"
stop_prov
check '! curl --noproxy "*" -sf "http://127.0.0.1:$PROV_PORT/api/health" >/dev/null 2>&1' "provisiond 已停"
LATE_PID=$(run_frpc old-late.toml old-late.log)
PIDS+=("$LATE_PID")
wait_grep old-late.log 'start proxy success|start error' 15
check '[[ "$(old_app_verdict old-late.log)" == "start error: send NewProxy request to plugin error"* ]]' \
	"provisiond 停着时新注册被 frps 拒 (fail-closed): '$(old_app_verdict old-late.log)'"
# 再模拟 frps 重启: 已在线的老客户端 (enforce 阶段那个) 被迫重连 → 重新注册同一端口也会失败
kill "$FRPS_PID" 2>/dev/null
wait "$FRPS_PID" 2>/dev/null
check 'start_frps' "frps 重启 (模拟 frps 重启/断网, 老客户端 frpc 自动重连)"
check 'wait_grep old-enforce.log "start error: send NewProxy request to plugin error" 30' "已在线的老客户端重连后重新注册也失败 (插件不可达)"
check '[ "$(socks_health old-enforce.json)" != "{\"ok\":true}" ]' "此时经这条隧道的 SOCKS5 确实不通 (对照组)"
sleep 3
T0=$(date +%s)
check 'start_prov' "provisiond 回来 (enforce)"
RECOVERED=""
for _ in $(seq 1 45); do
	if [ "$(grep -c 'start proxy success' old-enforce.log)" -ge 2 ] && [ "$(grep -c 'start proxy success' old-audit.log)" -ge 2 ] &&
		grep -q 'start proxy success' old-late.log; then
		RECOVERED=$(($(date +%s) - T0))
		break
	fi
	sleep 1
done
check '[ -n "$RECOVERED" ] && [ "$RECOVERED" -le 35 ]' \
	"已在线、被迫重连的 2 个老客户端在 provisiond 回来后 ${RECOVERED:-?}s 内自愈 (要求 ≤35s); 裸 frpc 的 old-late 也在 30s 重试后注册上"
check '[ "$(socks_health old-audit.json)" = "{\"ok\":true}" ] && [ "$(socks_health old-enforce.json)" = "{\"ok\":true}" ]' "自愈后两条重连隧道的 SOCKS5 都可用"
# COMPAT-2: old-late 是「首次启动恰好撞上 provisiond 停机」。它的第一条状态行就是 start error ——
# 真正的老 app (只看第一条) 此时已经报错并杀掉 frpc, 不会自愈, 用户要再点一次「启动」。
# (真老 app 代码的验证见 scripts/e2e-compat-linux.sh 场景 G。) 所以 provisiond 重启只放在低峰, 重启前先 -check。
check '[[ "$(old_app_verdict old-late.log)" == "start error: send NewProxy request to plugin error"* ]]' \
	"old-late 的第一条状态行是 start error → 老 app 会判首次启动失败 (已知限制 COMPAT-2, 不算自愈)"

section "(v) 插件口被占 → provisiond 不退出 (公网发码照常, health 503 plugin=down; 端口空出来后自动重绑见 go test TestPluginBindFailureKeepsServing) (COMPAT-4)"
sed -e "s/\"listen\":\"127.0.0.1:$PROV_PORT\"/\"listen\":\"127.0.0.1:$PROV2_PORT\"/" -e 's/"legacyQuarantineDays":30/"legacyQuarantineDays":30,"leasesFile":"leases2.json"/' prov.json >prov2.json
"$WORK/provisiond" -c prov2.json >prov2.log 2>&1 &
P2=$!
PIDS+=("$P2")
H2=""
for _ in $(seq 1 50); do
	H2=$(curl --noproxy '*' -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PROV2_PORT/api/health")
	[ "$H2" != 000 ] && break
	sleep 0.1
done
check 'kill -0 "$P2" 2>/dev/null' "插件口被第一个 provisiond 占着时, 第二个 provisiond 仍在运行 (以前: 非 0 退出, 连带公网发码一起停)"
check '[ "$H2" = 503 ] && curl --noproxy "*" -s "http://127.0.0.1:$PROV2_PORT/api/health" | grep -q "\"plugin\":\"down\""' "它的 /api/health = 503 plugin=down"
# (JSON 不能写在 check 的 eval 串里的 "$(...)" 中: macOS bash 3.2 会对 {..,..} 做花括号展开, 拆成两个请求)
P2ST=$(curl --noproxy '*' -s -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' \
	-d "{\"license\":\"\",\"client\":\"$LEGACY_CLIENT_ID\"}" "http://127.0.0.1:$PROV2_PORT/api/provision")
check '[ "$P2ST" = 200 ]' "它的公网发码照常 200 (老客户端全靠它)"
check 'grep -q "插件监听 127.0.0.1:$PLUG_PORT 失败" prov2.log' "日志: $(grep -m1 -o '错误: frps 插件监听.*失败' prov2.log)"
kill "$P2" 2>/dev/null
wait "$P2" 2>/dev/null

section "(vi) 刷租约: 同一来源连发 15 个随机 installId → 超过每 IP 每小时 10 条后 429; 老客户端照常 200 (COMPAT-1 / SEC-1)"
CODES=""
for i in $(seq 1 15); do
	CODES="$CODES $(provision "{\"installId\":\"$(head -c 16 /dev/urandom | xxd -p)\"}" "flood-$i.json")"
done
echo "  info  HTTP:$CODES"
N429=$(echo "$CODES" | tr ' ' '\n' | grep -c '^429$')
N200=$(echo "$CODES" | tr ' ' '\n' | grep -c '^200$')
check '[ "$N429" -ge 5 ] && [ "$N200" -le 10 ]' "每 IP 新建租约限流生效 (200×$N200, 429×$N429)"
ST=$(provision "{\"license\":\"\",\"client\":\"$LEGACY_CLIENT_ID\"}" old-after-flood.json)
check '[ "$ST" = 200 ] && [ "$(jf old-after-flood.json lease sticky)" = false ]' "刷完之后老客户端 (无 installId) 仍 200"
check 'grep -q "限流: 来源 .* 新建租约过于频繁" prov.log' "provisiond 记下了限流日志 (每轮只记一条)"

section "落盘与日志"
check '[ "$(perm leases.json)" = 600 ] && [ "$(perm leases.json.bak)" = 600 ]' \
	"leases.json / .bak 权限 600"
check 'python3 -c "import json,sys; d=json.load(open(\"leases.json\")); p=d[\"legacyPorts\"][\"ports\"]; sys.exit(0 if all(str(x) in p and p[str(x)].get(\"issued\") for x in sys.argv[1:]) else 1)" "$(jf old-audit.json frpc remotePort)" "$(jf old-enforce.json frpc remotePort)" "$(jf old-late.json frpc remotePort)"' \
	"老客户端端口都记进了 leases.json 的隔离痕迹 (legacyPorts)"
LEAK=0
for f in old-audit.json old-enforce.json old-late.json new-audit.json; do
	for k in socks5Pass leaseToken; do
		v=$(jf "$f" frpc "$k")
		[ -n "$v" ] && grep -qF "$v" prov.log && LEAK=1
	done
	c=$(jf "$f" code)
	grep -qF "$c" prov.log && LEAK=1
done
grep -qF "$TOKEN" prov.log && LEAK=1
grep -qF "$INSTALL_ID" prov.log && LEAK=1
grep -qF "$INSTALL_ID" smoke-*.log && LEAK=1
check '[ "$LEAK" = 0 ]' "provisiond / smoke 日志里没有 frp token / socks5 口令 / leaseToken / 代码 / installId 全文"
echo
echo "  provisiond 插件判定统计: 放行 $(grep -c '放行 proxy=' prov.log)  将拒绝(audit) $(grep -c '将拒绝' prov.log)  拒绝(enforce) $(grep -c 'frps 插件\[enforce\]: 拒绝' prov.log)"

echo
echo "== 结果: PASS $PASS  FAIL $FAIL"
[ "$FAIL" = 0 ]
