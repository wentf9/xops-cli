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

func TestAskpassFirstLineBuffer_FixedCapAndFullCapWipe(t *testing.T) {
	t.Run("prealloc_and_lazy_constant_cap", verifyAskpassPreallocAndLazyCap)
	t.Run("shared_backing_and_overflow_full_cap_wipe", verifyAskpassSharedBackingFullCapWipe)
}

func verifyAskpassPreallocAndLazyCap(t *testing.T) {
	const wantCap = maxAskpassOutputBytes + 1
	buf := newAskpassFirstLineBuffer(maxAskpassOutputBytes)
	if cap(buf.data) != wantCap || len(buf.data) != 0 {
		t.Fatalf("预分配容量 = (%d, len=%d), want (%d, 0)", cap(buf.data), len(buf.data), wantCap)
	}
	for _, chunk := range []string{"part-1-", "part-2-", strings.Repeat("s", 1024), "\r\nsecond-line\n"} {
		n, err := buf.Write([]byte(chunk))
		if err != nil || n != len(chunk) || cap(buf.data) != wantCap {
			t.Fatalf("分片写入或定容异常: n=%d err=%v cap=%d wantCap=%d", n, err, cap(buf.data), wantCap)
		}
	}
	if buf.isTooLong() {
		t.Fatal("未超限首行不应判为 tooLong")
	}
	line := buf.takeLine()
	if cap(line) != wantCap {
		t.Fatalf("takeLine 返回容量 = %d, want %d", cap(line), wantCap)
	}
	clear(line[:cap(line)])

	lazy := &askpassFirstLineBuffer{limit: 64}
	for _, chunk := range []string{"abc", strings.Repeat("z", 32), "\n"} {
		if _, err := lazy.Write([]byte(chunk)); err != nil || cap(lazy.data) != 65 {
			t.Fatalf("lazy 写入或定容异常: err=%v cap=%d want=65", err, cap(lazy.data))
		}
	}
}

func verifyAskpassSharedBackingFullCapWipe(t *testing.T) {
	backing := make([]byte, 33)
	backing[32] = 0xAA
	shared := &askpassFirstLineBuffer{limit: 32, data: backing[:0]}
	if _, err := shared.Write([]byte("short-secret")); err != nil {
		t.Fatalf("shared Write 失败: %v", err)
	}
	if string(backing[:len("short-secret")]) != "short-secret" || cap(shared.data) != 33 {
		t.Fatalf("shared Write 未复用原底层数组: cap=%d", cap(shared.data))
	}
	shared.wipe()
	if shared.data != nil || !bytes.Equal(backing, make([]byte, 33)) {
		t.Fatalf("wipe() 未清零完整底层容量 [:cap]: data=%v backing=%x", shared.data, backing)
	}

	overBacking := make([]byte, 17)
	overBacking[16] = 0x55
	over := &askpassFirstLineBuffer{limit: 16, data: overBacking[:0]}
	if _, err := over.Write([]byte("0123456789abcdefXYZ\n")); err != nil {
		t.Fatalf("over Write 失败: %v", err)
	}
	if !over.isTooLong() || cap(over.data) != 17 {
		t.Fatalf("超限检测或定容失败: tooLong=%v cap=%d", over.isTooLong(), cap(over.data))
	}
	over.wipe()
	if over.data != nil || !bytes.Equal(overBacking, make([]byte, 17)) {
		t.Fatalf("超限 wipe() 未清零全容量底层数组: backing=%x", overBacking)
	}
}
