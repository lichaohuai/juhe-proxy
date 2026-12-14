package main

// W1: frp 编进主程序后杀软静态特征落在主 exe 上; exe 至少要带 VERSIONINFO + 应用程序清单 (与 wails build 一致),
// 以及原来的图标。rsrc_windows_amd64.syso 由 scripts/winres 生成 (build-all.sh 按版本号重新生成)。

import (
	"bytes"
	"encoding/binary"
	"os"
	"testing"
	"unicode/utf16"
)

func utf16le(s string) []byte {
	var b bytes.Buffer
	for _, r := range utf16.Encode([]rune(s)) {
		_ = binary.Write(&b, binary.LittleEndian, r)
	}
	return b.Bytes()
}

func TestWindowsResourceHasVersionInfoAndManifest(t *testing.T) {
	syso, err := os.ReadFile("rsrc_windows_amd64.syso")
	if err != nil {
		t.Fatal(err)
	}
	for what, want := range map[string][]byte{
		"VERSIONINFO":              utf16le("VS_VERSION_INFO"),
		"ProductName":              utf16le("ProductName"),
		"product name value":       utf16le("wxbot 本地代理"),
		"OriginalFilename":         utf16le("OriginalFilename"),
		"manifest":                 []byte(`<assembly manifestVersion="1.0"`),
		"common controls v6":       []byte("Microsoft.Windows.Common-Controls"),
		"per-monitor-v2 DPI aware": []byte("permonitorv2"),
	} {
		if !bytes.Contains(syso, want) {
			t.Errorf("rsrc_windows_amd64.syso lacks %s (regenerate: cd scripts/winres && go run . -version <ver>)", what)
		}
	}
	// 图标不变: build/icons/wxbot.ico 里的每一张图都在
	ico, err := os.ReadFile("build/icons/wxbot.ico")
	if err != nil {
		t.Fatal(err)
	}
	n := int(binary.LittleEndian.Uint16(ico[4:6]))
	for i := 0; i < n; i++ {
		e := ico[6+16*i : 22+16*i]
		size, off := binary.LittleEndian.Uint32(e[8:12]), binary.LittleEndian.Uint32(e[12:16])
		if !bytes.Contains(syso, ico[off:off+size]) {
			t.Fatalf("icon image %d missing from the .syso", i)
		}
	}
}
