// 无界面冒烟测试：用内置 frp 客户端跑一个 Session，打印每次状态变化，直到 Ctrl+C 或 -dur 到时。
// 口令只打码输出，代码只打印前后几位。
//
// 用法：
//
//	JUHE_API_URL=https://host/api/provision go run ./cmd/smoke [-dur 25s] [-install-id <32hex>] [授权码]
//
// 发码地址必须是 https://(本机回环 http://127.0.0.1:... 除外，只给本地测试用)。
//
// 不给 -install-id 时用本机 client.json 里的 installId(JUHE_STATE_DIR / JUHE_INSTALL_ID 可覆盖)。
package main

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"juheproxy/internal/proxy"
)

func main() {
	dur := flag.Duration("dur", 25*time.Second, "运行多久后停止(0 = 直到 Ctrl+C)")
	installID := flag.String("install-id", "", "指定 installId(32 位 hex)，默认读本机 client.json")
	showLogs := flag.Bool("logs", false, "结束时打印 frp 日志(已打码)")
	flag.Parse()

	cfg := proxy.LoadConfig()
	if ok, why := cfg.Valid(); !ok {
		fmt.Println("CONFIG_FAIL:", why)
		os.Exit(1)
	}

	id := proxy.LoadInstallID()
	if *installID != "" {
		v, ok := proxy.NormalizeInstallID(*installID)
		if !ok {
			fmt.Println("CONFIG_FAIL: -install-id 不是合法的 32 位 hex")
			os.Exit(1)
		}
		id = proxy.InstallIdentity{ID: v, Persisted: true}
	}
	if id.Warning != "" {
		fmt.Println("WARN:", id.Warning)
	}
	fmt.Printf("INSTALL_ID: %s…\n", id.Short())

	sess := proxy.NewSession(proxy.Options{
		APIURL:        cfg.APIURL,
		License:       flag.Arg(0),
		InstallID:     id.ID,
		ClientVersion: "smoke",
		OnChange: func(st proxy.Status) {
			fmt.Printf("%s STATE: %-12s running=%-5v kind=%-8s port=%d title=%s\n",
				time.Now().Format("15:04:05"), st.State, st.Running, st.ErrKind, st.RemotePort, st.Title)
			if st.Hint != "" {
				fmt.Printf("         HINT: %s\n", strings.ReplaceAll(st.Hint, "\n", " / "))
			}
		},
	})
	sess.Start()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	var timeout <-chan time.Time
	if *dur > 0 {
		timeout = time.After(*dur)
	}
	lastCode := ""
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
loop:
	for {
		select {
		case <-sig:
			break loop
		case <-timeout:
			break loop
		case <-tick.C:
			st := sess.Snapshot()
			if st.Running && st.Code != lastCode {
				lastCode = st.Code
				fmt.Printf("SOCKS5: socks5://***:***@%s:%d\n", st.ServerAddr, st.RemotePort)
				fmt.Println("CODE:", maskCode(st.Code), "(changed:", st.CodeChanged, ")")
			}
		}
	}

	start := time.Now()
	sess.Stop()
	fmt.Printf("STOPPED in %v\n", time.Since(start).Round(time.Millisecond))
	if *showLogs {
		for _, l := range sess.Logs() {
			fmt.Println("LOG:", l)
		}
	}
}

// maskCode 只露出代码首尾几位，便于人工核对“两次是不是同一个代码”，又不泄露内容。
func maskCode(code string) string {
	if len(code) <= 16 {
		return fmt.Sprintf("(%d 字符)", len(code))
	}
	return fmt.Sprintf("%s…%s (%d 字符)", code[:8], code[len(code)-4:], len(code))
}
