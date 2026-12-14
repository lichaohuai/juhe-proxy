// oldapp: 逐字复刻 baseline (2c2288f) app.go StartProxy 的循环 (proxy.Provision + proxy.StartTunnel +
// "port already used" 重试 3 次), 用 baseline internal/proxy 的真实代码 (api.go 解析响应 / frpc.go 旧 TOML +
// 只看第一条状态行)。线上老客户端就是这套代码 + 外置 frpc 0.68.1。
//
// ★本文件只能在 baseline 源码树里编译 (scripts/e2e-compat-linux.sh 用 `git archive 2c2288f` 取出 baseline,
// 把本文件放进 cmd/oldapp/ 再编); 放在 testdata/ 下, 新代码树的 go build/vet/test ./... 不会碰它。
//
// 可选 MITM: 在 provisiond 前面加一层, 第一次响应把 frpc.remotePort 改成 -force-port (模拟撞上租约端口),
// 或在回响应前执行 -hook 命令 (模拟 provisiond 恰好在发码后挂掉)。-keygen 打印一对测试用网关密钥 (base64 公钥 私钥)。
// 不打印任何机密。
package main

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"regexp"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"juheproxy/internal/proxy"

	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/nacl/box"
)

var hex32 = regexp.MustCompile(`[0-9a-f]{32}`)

func redact(s string) string { return hex32.ReplaceAllString(s, "<32hex>") }

func main() {
	api := flag.String("api", "", "provisiond /api/provision URL")
	frpc := flag.String("frpc", "/opt/homebrew/bin/frpc", "frpc path")
	client := flag.String("client", "425fd6813423", "client id (12hex)")
	forcePort := flag.Int("force-port", 0, "MITM: first response remotePort := this")
	hook := flag.String("hook", "", "MITM: shell command run before returning the first response")
	paramsOut := flag.String("params-out", "", "write final FrpcParams JSON (0600) here")
	hold := flag.Duration("hold", 0, "keep tunnel up this long (0 = until SIGINT/SIGTERM)")
	keygen := flag.Bool("keygen", false, "print a test gateway key pair (base64 pub priv) and exit")
	flag.Parse()
	if *keygen {
		pub, priv, err := box.GenerateKey(rand.Reader)
		if err != nil {
			panic(err)
		}
		fmt.Println(base64.StdEncoding.EncodeToString(pub[:]), base64.StdEncoding.EncodeToString(priv[:]))
		return
	}

	url := *api
	if *forcePort != 0 || *hook != "" {
		url = startMITM(*api, *forcePort, *hook)
	}

	// ---- 逐字复刻 baseline app.go StartProxy ----
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		params, code, err := proxy.Provision(url, "", *client)
		if err != nil {
			fmt.Printf("RESULT: provision-error %s\n", redact(err.Error()))
			os.Exit(1)
		}
		fmt.Printf("ATTEMPT %d port=%d codeLen=%d\n", attempt, params.RemotePort, len(code))
		sess, err := proxy.StartTunnel(params, *frpc)
		if err != nil {
			lastErr = err
			if strings.Contains(err.Error(), "port already used") {
				fmt.Printf("RETRY after: %s\n", redact(err.Error()))
				continue // 端口撞车，换一个重试
			}
			fmt.Printf("RESULT: error %s\n", redact(err.Error()))
			os.Exit(1)
		}
		sess.SetCode(code)
		// ---- 复刻结束 ----
		fmt.Printf("RESULT: ok port=%d attempt=%d\n", params.RemotePort, attempt)
		checkCode(code, params)
		if *paramsOut != "" {
			b, _ := json.Marshal(params)
			_ = os.WriteFile(*paramsOut, b, 0o600)
		}
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
		if *hold > 0 {
			select {
			case <-sig:
			case <-time.After(*hold):
			}
		} else {
			<-sig
		}
		sess.Stop()
		fmt.Println("STOPPED")
		return
	}
	fmt.Printf("RESULT: error-after-3 %s\n", redact(lastErr.Error()))
	os.Exit(1)
}

// checkCode 用 wxbot 网关同样的解法 (service/proxycode.go DecodeProxyCode) 解代码, 只打印是否一致。
func checkCode(code string, p proxy.FrpcParams) {
	var raw string
	format := "plain"
	if strings.HasPrefix(code, "WXP1:") {
		format = "sealed"
		privB64 := os.Getenv("SEAL_PRIV_B64")
		pb, err := base64.StdEncoding.DecodeString(privB64)
		if err != nil || len(pb) != 32 {
			fmt.Println("CODE: format=sealed (no test priv key)")
			return
		}
		var priv, pub [32]byte
		copy(priv[:], pb)
		pk, _ := curve25519.X25519(priv[:], curve25519.Basepoint)
		copy(pub[:], pk)
		sealed, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(code, "WXP1:"))
		if err != nil {
			fmt.Println("CODE: format=sealed decodes=false (b64)")
			return
		}
		plain, ok := box.OpenAnonymous(nil, sealed, &pub, &priv)
		if !ok {
			fmt.Println("CODE: format=sealed decodes=false (open)")
			return
		}
		raw = base64.StdEncoding.EncodeToString(plain)
	} else {
		raw = code
	}
	d, err := proxy.Decode(raw)
	if err != nil {
		fmt.Printf("CODE: format=%s decodes=false\n", format)
		return
	}
	fmt.Printf("CODE: format=%s decodes=true match=%v\n", format,
		d.Host == p.ServerAddr && d.Port == p.RemotePort && d.User == p.Socks5User && d.Pass == p.Socks5Pass)
}

func startMITM(upstream string, forcePort int, hook string) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	var n int32
	go http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		resp, err := http.Post(upstream, "application/json", bytes.NewReader(body))
		if err != nil {
			http.Error(w, "upstream down", 502)
			return
		}
		rb, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		first := atomic.AddInt32(&n, 1) == 1
		if first && forcePort != 0 {
			var m map[string]any
			if json.Unmarshal(rb, &m) == nil {
				if f, ok := m["frpc"].(map[string]any); ok {
					f["remotePort"] = forcePort
				}
				rb, _ = json.Marshal(m)
			}
			fmt.Printf("MITM: first response remotePort forced to %d\n", forcePort)
		}
		if first && hook != "" {
			out, err := exec.Command("bash", "-c", hook).CombinedOutput()
			fmt.Printf("MITM: hook ran (err=%v, out=%q)\n", err, strings.TrimSpace(string(out)))
		}
		w.Header().Set("Content-Type", resp.Header.Get("Content-Type"))
		w.WriteHeader(resp.StatusCode)
		w.Write(rb)
	}))
	return "http://" + ln.Addr().String() + "/api/provision"
}
