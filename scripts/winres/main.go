// winres 生成 Windows 资源文件 rsrc_windows_amd64.syso: 图标 + VERSIONINFO + 应用程序清单 (manifest)。
//
// 审查 W1: frp 已编译进主程序 (不再是压缩包里的 frpc.exe), 杀软的静态特征直接落在主 exe 上;
// 以前的 .syso 只有图标 (akavel/rsrc), 没有版本信息和清单, 信誉启发式打分更低。这里补上:
//   - VERSIONINFO: 产品名 / 文件说明 / 版本号 / 原始文件名;
//   - manifest: 与 `wails build` 默认内嵌的完全一致 (Common-Controls v6 + per-monitor-v2 DPI, asInvoker)。
//     Wails 的窗口代码按 DPI 感知进程设计 (winc.ScaleWithDPI), 没有清单时 Windows 会位图拉伸, 高分屏发虚。
//
// 用法 (仓库根目录): cd scripts/winres && go run . -version 2.0.0 -out ../../rsrc_windows_amd64.syso
// 输出与版本号一一对应、逐字节确定 (无时间戳), 版本号不变时重新生成不会产生 git 改动。
// 发布前仍需: 代码签名 + 在干净的 Win10/Win11 上用 Defender / 360 / 火绒 扫描 (见 README「发布前检查」)。
package main

import (
	"bytes"
	"flag"
	"fmt"
	"os"
	"regexp"

	"github.com/tc-hib/winres"
	"github.com/tc-hib/winres/version"
)

const manifestTmpl = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly manifestVersion="1.0" xmlns="urn:schemas-microsoft-com:asm.v1" xmlns:asmv3="urn:schemas-microsoft-com:asm.v3">
    <assemblyIdentity type="win32" name="com.wails.juhe-proxy" version="%s" processorArchitecture="*"/>
    <dependency>
        <dependentAssembly>
            <assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0" processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*"/>
        </dependentAssembly>
    </dependency>
    <asmv3:application>
        <asmv3:windowsSettings>
            <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware> <!-- fallback for Windows 7 and 8 -->
            <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">permonitorv2,permonitor</dpiAwareness> <!-- falls back to per-monitor if per-monitor v2 is not supported -->
        </asmv3:windowsSettings>
    </asmv3:application>
</assembly>`

var versionRe = regexp.MustCompile(`^[0-9]+(\.[0-9]+){0,3}$`)

func main() {
	ver := flag.String("version", "2.0.0", "产品版本号 (1-4 段数字)")
	icoPath := flag.String("ico", "../../build/icons/wxbot.ico", "图标 .ico")
	out := flag.String("out", "../../rsrc_windows_amd64.syso", "输出 .syso")
	flag.Parse()
	if err := run(*ver, *icoPath, *out); err != nil {
		fmt.Fprintln(os.Stderr, "winres:", err)
		os.Exit(1)
	}
}

func run(ver, icoPath, out string) error {
	if !versionRe.MatchString(ver) {
		return fmt.Errorf("版本号 %q 不是 1-4 段数字", ver)
	}
	f, err := os.Open(icoPath)
	if err != nil {
		return err
	}
	defer f.Close()
	icon, err := winres.LoadICO(f)
	if err != nil {
		return err
	}
	rs := &winres.ResourceSet{}
	// 与原来 akavel/rsrc 生成的一致: 第一个图标组 = exe 图标
	if err := rs.SetIcon(winres.ID(1), icon); err != nil {
		return err
	}
	quad := ver
	for n := len(regexp.MustCompile(`\.`).FindAllString(ver, -1)); n < 3; n++ {
		quad += ".0"
	}
	var vi version.Info
	vi.SetFileVersion(quad)
	vi.SetProductVersion(quad)
	for k, v := range map[string]string{
		version.ProductName:      "wxbot 本地代理",
		version.FileDescription:  "wxbot 本地代理",
		version.InternalName:     "wxbot",
		version.OriginalFilename: "wxbot本地代理.exe",
		version.ProductVersion:   ver,
		version.FileVersion:      ver,
	} {
		if err := vi.Set(version.LangNeutral, k, v); err != nil { // 只要一份 (中性语言) 字符串表
			return err
		}
	}
	rs.SetVersionInfo(vi)
	if err := rs.Set(winres.RT_MANIFEST, winres.ID(1), winres.LCIDDefault, []byte(fmt.Sprintf(manifestTmpl, quad))); err != nil {
		return err
	}
	var buf bytes.Buffer
	if err := rs.WriteObject(&buf, winres.ArchAMD64); err != nil {
		return err
	}
	return os.WriteFile(out, buf.Bytes(), 0o644)
}
