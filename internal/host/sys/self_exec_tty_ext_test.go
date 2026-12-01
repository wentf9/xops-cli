package sys_test

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/wentf9/xops-cli/internal/host/sys"
)

func TestResolveSelfExecutableAndIsGoTestExecutable(t *testing.T) {
	exe, err := sys.ResolveSelfExecutable()
	if err != nil {
		t.Fatalf("ResolveSelfExecutable 失败: %v", err)
	}
	if !filepath.IsAbs(exe) {
		t.Fatalf("ResolveSelfExecutable 须返回绝对路径，实际=%q", exe)
	}
	if !sys.IsGoTestExecutable(exe) {
		t.Fatalf("在 go test 进程内 ResolveSelfExecutable=%q 应识别为 Go 测试二进制", exe)
	}

	cases := []struct {
		path string
		want bool
	}{
		{"/tmp/go-build123/b001/sys.test", true},
		{"/tmp/go-build123/b001/XOPS.TEST", true},
		{`C:\Users\ci\AppData\Local\Temp\cmd.test.exe`, true},
		{`C:\Program Files\xops\xops.exe`, false},
		{"/usr/local/bin/xops", false},
		{"/usr/local/bin/xops-test", false},
		{"", false},
		{"   ", false},
	}
	for _, tc := range cases {
		if got := sys.IsGoTestExecutable(tc.path); got != tc.want {
			t.Errorf("IsGoTestExecutable(%q) = %v, 期望 %v", tc.path, got, tc.want)
		}
	}
}

func TestIsStreamTTY_FailClosedOnNonTTYAndNil(t *testing.T) {
	if sys.IsStreamTTY(nil) {
		t.Fatal("nil 流必须返回 false")
	}
	var nilFile *os.File
	if sys.IsStreamTTY(nilFile) {
		t.Fatal("nil *os.File 必须返回 false")
	}
	if sys.IsStreamTTY(&bytes.Buffer{}) {
		t.Fatal("内存 Buffer 必须返回 false")
	}

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	defer func() {
		_ = r.Close()
		_ = w.Close()
	}()
	if sys.IsStreamTTY(r) || sys.IsStreamTTY(w) {
		t.Fatal("管道句柄必须返回 false")
	}

	tmpFile, err := os.CreateTemp(t.TempDir(), "not-tty-*")
	if err != nil {
		t.Fatalf("CreateTemp: %v", err)
	}
	defer func() { _ = tmpFile.Close() }()
	if sys.IsStreamTTY(tmpFile) {
		t.Fatal("普通文件句柄必须返回 false")
	}
}
