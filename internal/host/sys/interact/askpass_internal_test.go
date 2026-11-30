package interact

import (
	"bytes"
	"context"
	"errors"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
)

type memReadHandle struct {
	r *bytes.Reader
}

func (m memReadHandle) Read(p []byte) (int, error)              { return m.r.Read(p) }
func (m memReadHandle) ReadAt(p []byte, off int64) (int, error) { return m.r.ReadAt(p, off) }

type memOperatorReadFS struct {
	files map[string][]byte
}

//xops:syncclosure
//xops:borrowed
func (m memOperatorReadFS) WithOperatorRead(ctx context.Context, path pathalg.LocalSourcePath, _ pathalg.SymlinkPolicy, fn func(r ports.BoundedReadHandle, size int64) error) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if fn == nil {
		return ports.ErrNilCallback
	}
	data, ok := m.files[path.String()]
	if !ok {
		return ports.ErrNotFound
	}
	return fn(memReadHandle{r: bytes.NewReader(data)}, int64(len(data)))
}

// TestResolveWindowsAskpassCommandShebangSecurity 跨平台验证 ADR-019 B3 Windows #! shebang 解析与安全防线：
//   - 通过 OperatorReadFS 有界读取首行 <= 512B（零 osboundary 违例）；
//   - 普通二进制直接透传，合法驱动器绝对路径解释器（含带引号路径与单选参数）正确展开；
//   - 严格拒绝相对解释器路径、UNC/POSIX 路径、超 512B 首行及 exec.ErrDot。
func TestResolveWindowsAskpassCommandShebangSecurity(t *testing.T) {
	fs := memOperatorReadFS{
		files: map[string][]byte{
			"C:/tools/askpass.exe":       []byte("MZ\x90\x00binary"),
			"C:/tools/askpass_py.sh":     []byte("#!C:\\Python312\\python.exe -u\r\nprint('ok')\n"),
			"C:/tools/askpass_quoted.sh": []byte("#!\"C:\\Program Files\\Python\\python.exe\" -B\n"),
			"C:/tools/askpass_rel.sh":    []byte("#!python.exe\n"),
			"C:/tools/askpass_dotrel.sh": []byte("#!.\\python.exe\n"),
			"C:/tools/askpass_unc.sh":    []byte("#!\\\\server\\share\\py.exe\n"),
			"C:/tools/askpass_posix.sh":  []byte("#!/usr/bin/env python3\n"),
			"C:/tools/askpass_long.sh":   []byte("#!C:\\bin\\" + strings.Repeat("a", 520) + "\n"),
		},
	}

	t.Run("BinaryWithoutShebang", func(t *testing.T) { verifyWindowsShebangBinary(t, fs) })
	t.Run("ValidAbsoluteAndQuotedShebang", func(t *testing.T) { verifyWindowsShebangValid(t, fs) })
	t.Run("RejectsRelativeAndUnsafeInterpreters", func(t *testing.T) { verifyWindowsShebangRejections(t, fs) })
	t.Run("RejectsExecErrDot", func(t *testing.T) { verifyWindowsShebangErrDot(t, fs) })
}

func identityLookPath(p string) (string, error) { return p, nil }

func verifyWindowsShebangBinary(t *testing.T, fs ports.OperatorReadFS) {
	t.Helper()
	cmd, args, err := resolveWindowsAskpassCommand(context.Background(), `C:\tools\askpass.exe`, "Enter password:", fs, identityLookPath)
	if err != nil {
		t.Fatalf("resolveWindowsAskpassCommand(binary) 失败: %v", err)
	}
	if cmd != `C:\tools\askpass.exe` || !slices.Equal(args, []string{"Enter password:"}) {
		t.Fatalf("got=(%q, %v)", cmd, args)
	}
}

func verifyWindowsShebangValid(t *testing.T, fs ports.OperatorReadFS) {
	t.Helper()
	cmd, args, err := resolveWindowsAskpassCommand(context.Background(), `C:\tools\askpass_py.sh`, "PW?", fs, identityLookPath)
	if err != nil {
		t.Fatalf("shebang 解析失败: %v", err)
	}
	if cmd != `C:\Python312\python.exe` || !slices.Equal(args, []string{"-u", `C:\tools\askpass_py.sh`, "PW?"}) {
		t.Fatalf("got=(%q, %v)", cmd, args)
	}
	cmdQ, argsQ, err := resolveWindowsAskpassCommand(context.Background(), `C:\tools\askpass_quoted.sh`, "PW?", fs, identityLookPath)
	if err != nil {
		t.Fatalf("带引号 shebang 解析失败: %v", err)
	}
	if cmdQ != `C:\Program Files\Python\python.exe` || !slices.Equal(argsQ, []string{"-B", `C:\tools\askpass_quoted.sh`, "PW?"}) {
		t.Fatalf("got=(%q, %v)", cmdQ, argsQ)
	}
}

func verifyWindowsShebangRejections(t *testing.T, fs ports.OperatorReadFS) {
	t.Helper()
	ctx := context.Background()
	for _, script := range []string{
		`C:\tools\askpass_rel.sh`,
		`C:\tools\askpass_dotrel.sh`,
		`C:\tools\askpass_unc.sh`,
		`C:\tools\askpass_posix.sh`,
	} {
		if _, _, err := resolveWindowsAskpassCommand(ctx, script, "PW?", fs, identityLookPath); !errors.Is(err, ports.ErrInvalidArgument) {
			t.Fatalf("脚本 %q 应拒绝相对或非盘符绝对解释器，实际=%v", script, err)
		}
	}
	if _, _, err := resolveWindowsAskpassCommand(ctx, `.\askpass.exe`, "PW?", fs, identityLookPath); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("相对 SSH_ASKPASS 路径期望 ErrInvalidArgument，实际=%v", err)
	}
	if _, _, err := resolveWindowsAskpassCommand(ctx, `C:\tools\askpass_long.sh`, "PW?", fs, identityLookPath); !errors.Is(err, ports.ErrLimitExceeded) {
		t.Fatalf("超 512B shebang 首行期望 ErrLimitExceeded，实际=%v", err)
	}
}

func verifyWindowsShebangErrDot(t *testing.T, fs ports.OperatorReadFS) {
	t.Helper()
	ctx := context.Background()
	dotLook := func(string) (string, error) { return "", exec.ErrDot }
	if _, _, err := resolveWindowsAskpassCommand(ctx, "askpass.exe", "PW?", fs, dotLook); !errors.Is(err, exec.ErrDot) || !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("裸程序命中 exec.ErrDot 期望同时匹配 exec.ErrDot 与 ErrInvalidArgument，实际=%v", err)
	}
	if _, _, err := resolveWindowsAskpassCommand(ctx, `C:\tools\askpass_py.sh`, "PW?", fs, dotLook); !errors.Is(err, exec.ErrDot) || !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("解释器命中 exec.ErrDot 期望同时匹配 exec.ErrDot 与 ErrInvalidArgument，实际=%v", err)
	}
}
