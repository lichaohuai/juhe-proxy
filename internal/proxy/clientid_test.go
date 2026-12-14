package proxy

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func readClientFile(t *testing.T, dir string) clientFile {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, clientFileName))
	if err != nil {
		t.Fatal(err)
	}
	var f clientFile
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatalf("client.json 不是合法 JSON: %v\n%s", err, data)
	}
	return f
}

// 第一次生成并落盘，之后每次读到同一个 ID；文件和目录权限收紧；不留临时文件。
func TestInstallIDCreateThenReload(t *testing.T) {
	dir := filepath.Join(t.TempDir(), StateDirName)

	a := loadOrCreateInstallID(dir)
	if !a.Persisted || !a.Created || a.Warning != "" {
		t.Fatalf("首次应生成并保存: %+v", a)
	}
	if id, ok := NormalizeInstallID(a.ID); !ok || id != a.ID {
		t.Fatalf("ID 应为 32 位小写 hex: %q", a.ID)
	}
	f := readClientFile(t, dir)
	if f.Version != 1 || f.InstallID != a.ID || f.CreatedAt == "" {
		t.Fatalf("client.json 内容不对: %+v", f)
	}

	b := loadOrCreateInstallID(dir)
	if b.ID != a.ID || b.Created || !b.Persisted {
		t.Fatalf("再次读取应得到同一个 ID: %+v vs %+v", b, a)
	}

	if runtime.GOOS != "windows" {
		fi, _ := os.Stat(filepath.Join(dir, clientFileName))
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("client.json 权限应为 0600，实际 %v", fi.Mode().Perm())
		}
		di, _ := os.Stat(dir)
		if di.Mode().Perm() != 0o700 {
			t.Errorf("目录权限应为 0700，实际 %v", di.Mode().Perm())
		}
	}
	ents, _ := os.ReadDir(dir)
	if len(ents) != 1 {
		t.Errorf("目录里应只有 client.json(原子写不能留临时文件)，实际 %v", ents)
	}
}

// 内容损坏：保留 .bak，重新生成，并提示端口可能变化。
func TestInstallIDCorruptKeepsBak(t *testing.T) {
	for name, content := range map[string]string{
		"not-json":   "{not json",
		"bad-id":     `{"version":1,"installId":"xyz","createdAt":"2026-01-01T00:00:00Z"}`,
		"all-zeroes": `{"version":1,"installId":"00000000000000000000000000000000"}`,
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, clientFileName)
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			id := loadOrCreateInstallID(dir)
			if !id.Persisted || !id.Created || id.Warning == "" {
				t.Fatalf("损坏时应重新生成并提示: %+v", id)
			}
			bak, err := os.ReadFile(path + ".bak")
			if err != nil || string(bak) != content {
				t.Fatalf(".bak 应保存原内容: %q err=%v", bak, err)
			}
			if f := readClientFile(t, dir); f.InstallID != id.ID {
				t.Fatalf("新文件应写入新 ID: %+v", f)
			}
		})
	}
}

// 读不了(权限)时绝不能覆盖原文件——那会把客户的固定端口丢掉；用内存 ID + 提示。
func TestInstallIDUnreadableDoesNotOverwrite(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("需要非 root 的类 Unix 权限语义")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, clientFileName)
	orig := `{"version":1,"installId":"0123456789abcdef0123456789abcdef","createdAt":"x"}`
	if err := os.WriteFile(path, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o000); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(path, 0o600)

	id := loadOrCreateInstallID(dir)
	if id.Persisted || id.Warning == "" || id.ID == "" {
		t.Fatalf("应返回临时 ID 并提示: %+v", id)
	}
	if id.ID == "0123456789abcdef0123456789abcdef" {
		t.Fatal("读不了文件时不可能拿到原 ID")
	}
	os.Chmod(path, 0o600)
	if got, _ := os.ReadFile(path); string(got) != orig {
		t.Fatalf("原文件被改动了: %q", got)
	}
	if _, err := os.Stat(path + ".bak"); !errors.Is(err, os.ErrNotExist) {
		t.Error("读错误不应被当成损坏去生成 .bak")
	}
}

// 目录建不出来(父路径是个文件)：临时 ID + 提示，不 panic。
func TestInstallIDUnwritableDir(t *testing.T) {
	root := t.TempDir()
	blocker := filepath.Join(root, "file")
	os.WriteFile(blocker, []byte("x"), 0o600)
	id := loadOrCreateInstallID(filepath.Join(blocker, StateDirName))
	if id.Persisted || id.Warning == "" || len(id.ID) != 32 {
		t.Fatalf("应返回临时 ID 并提示: %+v", id)
	}
}

func TestInstallIDEnvOverrides(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(envStateDir, dir)
	t.Setenv(envInstallID, "")
	a := LoadInstallID()
	if a.Dir != dir || !a.Persisted {
		t.Fatalf("JUHE_STATE_DIR 应生效: %+v", a)
	}
	if f := readClientFile(t, dir); f.InstallID != a.ID {
		t.Fatal("应写到 JUHE_STATE_DIR 下")
	}

	t.Setenv(envInstallID, "0123ABCD-89ab-cdef-0123-456789ABCDEF")
	b := LoadInstallID()
	if b.ID != "0123abcd89abcdef0123456789abcdef" || b.Warning != "" {
		t.Fatalf("JUHE_INSTALL_ID(UUID 形式)应被规范化后直接使用: %+v", b)
	}
	t.Setenv(envInstallID, "not-hex")
	c := LoadInstallID()
	if c.Warning == "" || len(c.ID) != 32 {
		t.Fatalf("非法 JUHE_INSTALL_ID 应忽略并提示: %+v", c)
	}
}

func TestStateDirPerOS(t *testing.T) {
	cache := func() (string, error) { return "/L/AppData/Local", nil }
	config := func() (string, error) { return "/C/config", nil }
	cases := map[string]string{
		"windows": filepath.Join("/L/AppData/Local", StateDirName), // %LOCALAPPDATA%，不漫游
		"darwin":  filepath.Join("/C/config", StateDirName),        // ~/Library/Application Support
		"linux":   filepath.Join("/C/config", StateDirName),
	}
	for goos, want := range cases {
		got, err := stateDirFor(goos, cache, config)
		if err != nil || got != want {
			t.Errorf("%s: got %q err=%v, want %q", goos, got, err, want)
		}
	}
	if _, err := stateDirFor("linux", cache, func() (string, error) { return "", errors.New("no home") }); err == nil {
		t.Error("定位不到用户目录时应报错")
	}
}

func TestNormalizeInstallID(t *testing.T) {
	good := map[string]string{
		"0123456789abcdef0123456789abcdef":     "0123456789abcdef0123456789abcdef",
		" 0123456789ABCDEF0123456789ABCDEF ":   "0123456789abcdef0123456789abcdef",
		"01234567-89ab-cdef-0123-456789abcdef": "0123456789abcdef0123456789abcdef",
	}
	for in, want := range good {
		if got, ok := NormalizeInstallID(in); !ok || got != want {
			t.Errorf("NormalizeInstallID(%q) = %q,%v", in, got, ok)
		}
	}
	for _, bad := range []string{"", "abc", strings.Repeat("g", 32), strings.Repeat("0", 32), strings.Repeat("a", 33)} {
		if _, ok := NormalizeInstallID(bad); ok {
			t.Errorf("NormalizeInstallID(%q) 应失败", bad)
		}
	}
	if a, b := newInstallID(), newInstallID(); a == b || len(a) != 32 {
		t.Errorf("newInstallID 应随机且 32 位: %q %q", a, b)
	}
}

func TestLegacyClientIDFormat(t *testing.T) {
	id := LegacyClientID()
	if id != "unknown" && len(id) != 12 {
		t.Fatalf("老 client 字段应为 12 位 hex: %q", id)
	}
}
