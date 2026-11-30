package sys_test

import (
	"bufio"
	"context"
	"encoding/json/v2"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck"
	"github.com/wentf9/xops-cli/internal/host/sys"
	"go.uber.org/goleak"
)

type stubCanonicalBackend struct {
	hosts  map[string][]string
	cnames map[string]string
}

func (s stubCanonicalBackend) LookupHost(_ context.Context, host string) ([]string, error) {
	if addrs, ok := s.hosts[host]; ok {
		return addrs, nil
	}
	return nil, ports.ErrNotFound
}

func (s stubCanonicalBackend) LookupCNAME(_ context.Context, host string) (string, error) {
	if cname, ok := s.cnames[host]; ok {
		return cname, nil
	}
	return "", ports.ErrNotFound
}

// TestTCKCanonicalResolver 验证 SystemCanonicalResolver 完整通过 TCK 套件，
// 并正确剥离 DNS 末尾根点 '.'、拒绝空白/畸形主机名及空地址列表。
func TestTCKCanonicalResolver(t *testing.T) {
	defer goleak.VerifyNone(t)
	tck.RunCanonicalResolverSuite(t, tck.CanonicalResolverFixture{
		NewResolver: func(*testing.T) ports.CanonicalResolverPort {
			return sys.NewCanonicalResolver(sys.WithCanonicalResolverBackend(stubCanonicalBackend{
				hosts: map[string][]string{
					"web.corp.internal": {"10.0.0.10"},
				},
				cnames: map[string]string{
					"alias.corp.internal": "web.corp.internal.",
				},
			}))
		},
		KnownHost:     "web.corp.internal",
		CNAMEAlias:    "alias.corp.internal",
		ExpectedCNAME: "web.corp.internal",
		UnknownHost:   "missing.corp.internal",
	})

	// 默认构造器（使用 net.DefaultResolver）须保持非 nil 且参数守卫严格失败关闭。
	def := sys.NewCanonicalResolver()
	if _, err := def.LookupCNAME(context.Background(), "   "); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("默认解析器 LookupCNAME(blank) = %v, 期望 ErrInvalidArgument", err)
	}
	badRes := sys.NewCanonicalResolver(sys.WithCanonicalResolverBackend(stubCanonicalBackend{
		hosts:  map[string][]string{"empty.example": {}},
		cnames: map[string]string{"dot.example": ".", "double.example": "a.."},
	}))
	if _, err := badRes.LookupHost(context.Background(), "empty.example"); !errors.Is(err, ports.ErrNotFound) {
		t.Fatalf("空地址结果期望 ErrNotFound，实际=%v", err)
	}
	for _, host := range []string{"dot.example", "double.example"} {
		if _, err := badRes.LookupCNAME(context.Background(), host); !errors.Is(err, ports.ErrInvalidArgument) {
			t.Fatalf("畸形 CNAME(%s) 期望 ErrInvalidArgument，实际=%v", host, err)
		}
	}
}

type executablePathResolver interface {
	LookPath(file string) (string, error)
}

var _ executablePathResolver = (*sys.SystemProcess)(nil)

// TestProcessLookPathContract 验证 (*SystemProcess).LookPath（ADR-019 C2 防 PATH TOCTOU）：
// 合法裸名解析为绝对路径；空串/空白/路径分隔符/冒号/未初始化接收者与 exec.ErrDot 一律失败关闭。
func TestProcessLookPathContract(t *testing.T) {
	defer goleak.VerifyNone(t)
	proc := sys.NewSystemProcess()

	var nilProc *sys.SystemProcess
	if _, err := nilProc.LookPath("tool"); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("nil SystemProcess.LookPath = %v, 期望 ErrInvalidArgument", err)
	}
	for _, bad := range []string{"", " ", " a", "a b", ".", "..", "/bin/sh", "./tool", "sub/tool", `sub\tool`, "C:tool"} {
		if _, err := proc.LookPath(bad); !errors.Is(err, ports.ErrInvalidArgument) {
			t.Fatalf("LookPath(%q) = %v, 期望 ErrInvalidArgument", bad, err)
		}
	}

	binDir := t.TempDir()
	toolName := "xops-lookpath-tool"
	if runtime.GOOS == "windows" {
		toolName += ".exe"
	}
	toolPath := filepath.Join(binDir, toolName)
	if err := os.WriteFile(toolPath, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatalf("写入测试可执行文件失败: %v", err)
	}
	t.Setenv("PATH", binDir)
	got, err := proc.LookPath(toolName)
	if err != nil {
		t.Fatalf("LookPath(%q) 失败: %v", toolName, err)
	}
	if !filepath.IsAbs(got) || filepath.Clean(got) != filepath.Clean(toolPath) {
		t.Fatalf("LookPath(%q) = %q, 期望 %q", toolName, got, toolPath)
	}
	if _, err := proc.LookPath("definitely-missing-xops-binary-42"); !errors.Is(err, ports.ErrNotFound) || !errors.Is(err, exec.ErrNotFound) {
		t.Fatalf("LookPath(missing) = %v, 期望同时匹配 ports.ErrNotFound 与 exec.ErrNotFound", err)
	}

	// 验证 PATH 含当前目录 '.' 触发 exec.ErrDot 时严格失败关闭（绝不接受相对路径）。
	dotDir := t.TempDir()
	dotTool := filepath.Join(dotDir, toolName)
	if err := os.WriteFile(dotTool, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatalf("写入当前目录测试可执行文件失败: %v", err)
	}
	t.Chdir(dotDir)
	t.Setenv("PATH", ".")
	if _, err := proc.LookPath(toolName); !errors.Is(err, exec.ErrDot) || !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("LookPath(PATH=.) = %v, 期望同时匹配 exec.ErrDot 与 ErrInvalidArgument", err)
	}
}

type helperDetachedPayload struct {
	Target string `json:"target"`
}

type helperDetachedReceipt struct {
	Ready  bool   `json:"ready"`
	PID    int    `json:"pid"`
	Echo   string `json:"echo"`
	Prompt string `json:"prompt,omitzero"`
}

func runHelperDetachedChild(interactive bool) {
	sockPath := parseHelperFlagValue("--detached-handshake")
	if sockPath == "" {
		os.Exit(11)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	ctrl := sys.NewDetachController()
	var promptLine string
	if interactive {
		if err := ctrl.PrepareInteractiveDetach(); err != nil {
			os.Exit(12)
		}
		// 交互脱离模式在 CompleteDetach 前应继承父进程传入的真实 stdin/stdout。
		_, _ = io.WriteString(os.Stdout, "INTERACTIVE-PROMPT\n")
		rd := bufio.NewReader(os.Stdin)
		line, err := rd.ReadString('\n')
		if err != nil && len(line) == 0 {
			os.Exit(13)
		}
		promptLine = strings.TrimSpace(line)
	}

	conn, err := sys.ConnectDetachedHandshake(ctx, sockPath)
	if err != nil {
		os.Exit(14)
	}
	defer func() { _ = conn.Close() }()
	if !conn.PeerCred().IsValid() {
		os.Exit(15)
	}
	rawPayload, err := conn.ReadPayload(ctx)
	if err != nil {
		os.Exit(16)
	}
	var payload helperDetachedPayload
	if err := json.Unmarshal(rawPayload, &payload); err != nil {
		os.Exit(17)
	}
	if err := ctrl.CompleteDetach(); err != nil {
		os.Exit(18)
	}
	// 幂等二次调用 CompleteDetach 必须返回 nil。
	if err := ctrl.CompleteDetach(); err != nil {
		os.Exit(19)
	}
	rawReceipt, err := json.Marshal(helperDetachedReceipt{
		Ready:  true,
		PID:    os.Getpid(),
		Echo:   payload.Target,
		Prompt: promptLine,
	})
	if err != nil {
		os.Exit(20)
	}
	if err := conn.WriteReceipt(ctx, rawReceipt); err != nil {
		os.Exit(21)
	}
	os.Exit(0)
}

func parseHelperFlagValue(flagName string) string {
	for idx := 0; idx < len(os.Args)-1; idx++ {
		if os.Args[idx] == flagName {
			return os.Args[idx+1]
		}
	}
	return ""
}

func shortDetachedTempDir(t *testing.T) string {
	t.Helper()
	parent := os.TempDir()
	if runtime.GOOS != "windows" && len(parent) >= 40 {
		parent = "/tmp"
	}
	dir, err := os.MkdirTemp(parent, "xr-")
	if err != nil {
		t.Fatalf("MkdirTemp(%q) 失败: %v", parent, err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func newTestDetachedSpawner(t *testing.T) (*sys.DetachedMuxSpawner, string) {
	t.Helper()
	runDirRaw := filepath.Join(shortDetachedTempDir(t), "run")
	runDir, err := pathalg.ParseLocalDir(runDirRaw)
	if err != nil {
		t.Fatalf("ParseLocalDir(%q) 失败: %v", runDirRaw, err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable 失败: %v", err)
	}
	spawner, err := sys.NewDetachedMuxSpawner(sys.DetachedMuxSpawnerSpec{
		RunDir:     runDir,
		Executable: exe,
	})
	if err != nil {
		t.Fatalf("NewDetachedMuxSpawner 失败: %v", err)
	}
	return spawner, runDirRaw
}

// TestDetachedMuxSpawnerNonInteractiveAndInteractiveHandshake 验证跨进程后台化一次性 AF_UNIX 握手（ADR-019 D1）：
// 覆盖非交互脱离、交互脱离透传真实 stdin/stdout 后 CompleteDetach、一次性套接字清理、子进程早退与超时取消。
func TestDetachedMuxSpawnerNonInteractiveAndInteractiveHandshake(t *testing.T) {
	defer goleak.VerifyNone(t)
	spawner, runDirRaw := newTestDetachedSpawner(t)
	defer func() { _ = spawner.Close() }()

	t.Run("NonInteractiveRoundTrip", func(t *testing.T) { verifyDetachedNonInteractive(t, spawner, runDirRaw) })
	t.Run("InteractiveDetachRoundTrip", func(t *testing.T) { verifyDetachedInteractive(t, spawner, runDirRaw) })
	t.Run("EarlyChildCrashReturnsFast", func(t *testing.T) { verifyDetachedEarlyCrash(t, spawner, runDirRaw) })
	t.Run("TimeoutCancelsAndCleansUp", func(t *testing.T) { verifyDetachedTimeout(t, spawner, runDirRaw) })
	t.Run("ValidationErrors", func(t *testing.T) { verifyDetachedValidationErrors(t, spawner) })
}

func verifyDetachedNonInteractive(t *testing.T, spawner *sys.DetachedMuxSpawner, runDirRaw string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	res, err := spawner.Spawn(ctx, sys.DetachedSpawnRequest{
		Args:    []string{"-test.run=^TestHelperProcess$", "--"},
		Env:     map[string]string{helperEnvModeKey: "detached-noninteractive"},
		Payload: []byte(`{"target":"prod-web-01"}`),
	})
	if err != nil {
		t.Fatalf("Spawn(non-interactive) 失败: %v", err)
	}
	if res.PID <= 0 || !res.PeerCred.IsValid() {
		t.Fatalf("Spawn 结果 PID 或 PeerCred 无效: pid=%d cred=%v", res.PID, res.PeerCred.IsValid())
	}
	var receipt helperDetachedReceipt
	if err := json.Unmarshal(res.Receipt, &receipt); err != nil {
		t.Fatalf("反序列化回执失败: %v (%q)", err, string(res.Receipt))
	}
	if !receipt.Ready || receipt.PID != res.PID || receipt.Echo != "prod-web-01" {
		t.Fatalf("回执内容失配: %+v (want pid=%d)", receipt, res.PID)
	}
	assertNoLeftoverSockets(t, runDirRaw)
}

func verifyDetachedInteractive(t *testing.T, spawner *sys.DetachedMuxSpawner, runDirRaw string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	inR, inW, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe(in) 失败: %v", err)
	}
	defer func() { _ = inR.Close(); _ = inW.Close() }()
	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe(out) 失败: %v", err)
	}
	defer func() { _ = outR.Close(); _ = outW.Close() }()

	if _, err := io.WriteString(inW, "operator-ack\n"); err != nil {
		t.Fatalf("写入交互输入失败: %v", err)
	}
	res, err := spawner.Spawn(ctx, sys.DetachedSpawnRequest{
		BuildArgs: func(sock string) []string {
			return []string{"-test.run=^TestHelperProcess$", "--", "--detached-handshake", sock}
		},
		Env:         map[string]string{helperEnvModeKey: "detached-interactive"},
		Interactive: true,
		Stdin:       inR,
		Stdout:      outW,
		Stderr:      io.Discard,
		Payload:     []byte(`{"target":"bastion-02"}`),
	})
	if err != nil {
		t.Fatalf("Spawn(interactive) 失败: %v", err)
	}
	_ = outW.Close()
	outBytes, _ := io.ReadAll(outR)
	if !strings.Contains(string(outBytes), "INTERACTIVE-PROMPT") {
		t.Fatalf("交互脱离阶段未从子进程收到真实 stdout 提示: %q", string(outBytes))
	}
	var receipt helperDetachedReceipt
	if err := json.Unmarshal(res.Receipt, &receipt); err != nil {
		t.Fatalf("反序列化交互回执失败: %v", err)
	}
	if !receipt.Ready || receipt.Echo != "bastion-02" || receipt.Prompt != "operator-ack" {
		t.Fatalf("交互回执失配: %+v", receipt)
	}
	assertNoLeftoverSockets(t, runDirRaw)
}

func verifyDetachedEarlyCrash(t *testing.T, spawner *sys.DetachedMuxSpawner, runDirRaw string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	start := time.Now()
	_, err := spawner.Spawn(ctx, sys.DetachedSpawnRequest{
		Args:    []string{"-test.run=^TestHelperProcess$", "--"},
		Env:     map[string]string{helperEnvModeKey: "detached-crash"},
		Payload: []byte(`{"target":"crash-node"}`),
	})
	if err == nil {
		t.Fatal("子进程提前退出时 Spawn 必须返回错误")
	}
	if errors.Is(err, osfs.ErrControlPathTooLong) {
		t.Fatalf("子进程早退检测不应因路径超长误判通过: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 4*time.Second {
		t.Fatalf("子进程提前退出未被及时检测，耗时 %v", elapsed)
	}
	assertNoLeftoverSockets(t, runDirRaw)
}

func verifyDetachedTimeout(t *testing.T, spawner *sys.DetachedMuxSpawner, runDirRaw string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	_, err := spawner.Spawn(ctx, sys.DetachedSpawnRequest{
		Args:    []string{"-test.run=^TestHelperProcess$", "--"},
		Env:     map[string]string{helperEnvModeKey: "detached-hang"},
		Payload: []byte(`{"target":"hang-node"}`),
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("超时挂起子进程期望 DeadlineExceeded，实际=%v", err)
	}
	assertNoLeftoverSockets(t, runDirRaw)
}

func verifyDetachedValidationErrors(t *testing.T, spawner *sys.DetachedMuxSpawner) {
	t.Helper()
	relDir, err := pathalg.ParseLocalDir("relative/run")
	if err != nil {
		t.Fatalf("ParseLocalDir 失败: %v", err)
	}
	if _, err := sys.NewDetachedMuxSpawner(sys.DetachedMuxSpawnerSpec{RunDir: relDir}); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("相对 RunDir 期望 ErrInvalidArgument，实际=%v", err)
	}
	var nilCtx context.Context
	if _, err := spawner.Spawn(nilCtx, sys.DetachedSpawnRequest{Payload: []byte(`{}`)}); !errors.Is(err, ports.ErrNilContext) {
		t.Fatalf("nil ctx 期望 ErrNilContext，实际=%v", err)
	}
	if _, err := spawner.Spawn(context.Background(), sys.DetachedSpawnRequest{Payload: []byte(`not-json`)}); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("非法 JSON Payload 期望 ErrInvalidArgument，实际=%v", err)
	}
	if _, err := sys.ConnectDetachedHandshake(nilCtx, "/tmp/x.sock"); !errors.Is(err, ports.ErrNilContext) {
		t.Fatalf("ConnectDetachedHandshake(nil ctx) 期望 ErrNilContext，实际=%v", err)
	}
	if _, err := sys.ConnectDetachedHandshake(context.Background(), ""); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("ConnectDetachedHandshake(empty) 期望 ErrInvalidArgument，实际=%v", err)
	}
}

func assertNoLeftoverSockets(t *testing.T, runDir string) {
	t.Helper()
	entries, err := os.ReadDir(runDir)
	if err != nil {
		t.Fatalf("ReadDir(%q) 失败: %v", runDir, err)
	}
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".sock") {
			t.Fatalf("一次性握手套接字未清理: %s", entry.Name())
		}
	}
}
