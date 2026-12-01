package main

import (
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/cmd/xops/internal/cmdwire"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/entry/cli"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/host/store"
	"github.com/wentf9/xops-cli/internal/host/sys"
	"github.com/wentf9/xops-cli/internal/host/vault/helper"
	"github.com/wentf9/xops-cli/internal/host/vault/offline"
)

type stubKDFDispatchProcess struct {
	calls     atomic.Int32
	lastCmd   string
	lastArgs  []string
	runWorker func(stdin io.Reader, stdout, stderr io.Writer) int
}

func (p *stubKDFDispatchProcess) Run(_ context.Context, spec ports.ProcessSpec, stdin io.Reader) (ports.ProcessResult, error) {
	p.calls.Add(1)
	p.lastCmd = spec.Command()
	p.lastArgs = spec.Args()
	var stdout, stderr bytes.Buffer
	code := p.runWorker(stdin, &stdout, &stderr)
	return ports.NewProcessResult(ports.ProcessResultSpec{
		ExitStatus: execution.NewExitCode(int32(code)),
		Stdout:     stdout.Bytes(),
		Stderr:     stderr.Bytes(),
	})
}

func (p *stubKDFDispatchProcess) DialStdio(context.Context, ports.ProcessSpec) (net.Conn, error) {
	return nil, ports.ErrUnsupported
}

func TestRunProcess_KDFHelperDispatchBeforeCatalogAndZeroDiskTouch(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	// 指向尚不存在的目录，验证 --kdf-helper 零触盘且在 i18n.LoadCatalog() 之前即刻返回。
	untouched := filepath.Join(t.TempDir(), "must-not-be-created")
	t.Setenv("XOPS_HOME", untouched)

	proc := &stubKDFDispatchProcess{
		runWorker: func(stdin io.Reader, stdout, stderr io.Writer) int {
			return runProcessWithContext(ctx, []string{"--kdf-helper"}, stdin, stdout, stderr)
		},
	}
	spec, err := ports.NewProcessSpec(ports.ProcessSpecInput{
		Command:        "/usr/local/bin/xops",
		Args:           []string{"--kdf-helper"},
		MaxOutputBytes: algebraic.Some(uint64(256)),
	})
	if err != nil {
		t.Fatalf("NewProcessSpec: %v", err)
	}
	params, err := helper.NewArgon2idParams(1, 1024, 1)
	if err != nil {
		t.Fatalf("NewArgon2idParams: %v", err)
	}
	var salt [16]byte
	copy(salt[:], "0123456789abcdef")

	var dk [32]byte
	if err := secret.WithBytes([]byte("kdf-helper-passphrase"), func(box *secret.SecretBox) error {
		var dErr error
		dk, dErr = helper.DeriveArgon2idSubprocess(ctx, proc, spec, params, salt, box)
		return dErr
	}); err != nil {
		t.Fatalf("DeriveArgon2idSubprocess via --kdf-helper dispatch 失败: %v", err)
	}
	if dk == ([32]byte{}) {
		t.Fatal("派生密钥不应全零")
	}
	if _, err := os.Stat(untouched); !os.IsNotExist(err) {
		t.Fatalf("--kdf-helper 严禁触碰或创建 XOPS_HOME: err=%v", err)
	}

	// nil 流须 fail-closed 返回退出码 1。
	var errOut bytes.Buffer
	if code := runProcessWithContext(ctx, []string{"--kdf-helper"}, nil, nil, &errOut); code != 1 {
		t.Fatalf("nil stdin/stdout --kdf-helper 退出码=%d，期望 1", code)
	}
}

func TestCmdWire_DualOfflineKDFInjectionAndGoTestFallback(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	homeDir, stateDir := setupIsolatedRootEnv(t)
	proc := &stubKDFDispatchProcess{
		runWorker: func(stdin io.Reader, stdout, stderr io.Writer) int {
			return runProcessWithContext(ctx, []string{"--kdf-helper"}, stdin, stdout, stderr)
		},
	}
	baseDeps := cmdwire.VaultWireDeps{
		ScopedFS: osfs.NewScopedRootFS(), StateDir: stateDir, HomeDir: homeDir,
		Clock: sys.NewSystemClock(), Env: sys.NewSystemEnv(), Entropy: sys.NewCryptoEntropy(),
		Proc: proc, Mode: cmdwire.RuntimeModeCLI,
	}
	assertDefaultVaultKDFFallback(t, ctx, baseDeps, proc)
	assertDefaultVaultKDFSubprocess(t, ctx, baseDeps, proc)
	assertConfiguredVaultKDFSubprocess(t, ctx, baseDeps, proc)
}

func assertDefaultVaultKDFFallback(t *testing.T, ctx context.Context, deps cmdwire.VaultWireDeps, proc *stubKDFDispatchProcess) {
	t.Helper()
	wired, err := cmdwire.BuildDefaultVaultAdapters("", nil, deps)
	if err != nil {
		t.Fatalf("BuildDefaultVaultAdapters(fallback): %v", err)
	}
	defer func() { _ = wired.Router.Close() }()
	if wired.DefaultStore != "offline" || len(wired.VaultDirs) != 1 || wired.VaultDirs[0].StoreName != "offline" {
		t.Fatalf("DefaultStore/VaultDirs 装配异常: store=%q dirs=%+v", wired.DefaultStore, wired.VaultDirs)
	}
	mustInitCtrl(t, ctx, wired.Control, "pass-inproc")
	rep := mustInspectCtrl(t, ctx, wired.Control)
	if rep.KDFIsolation() != "in_process" || proc.calls.Load() != 0 {
		t.Fatalf("go test 二进制应自动回退进程内 KDF: isolation=%q calls=%d", rep.KDFIsolation(), proc.calls.Load())
	}
}

func assertDefaultVaultKDFSubprocess(t *testing.T, ctx context.Context, baseDeps cmdwire.VaultWireDeps, proc *stubKDFDispatchProcess) {
	t.Helper()
	_, stateDir2 := setupIsolatedRootEnv(t)
	deps := baseDeps
	deps.StateDir = stateDir2
	deps.KDFSelfExecutable = "/usr/local/bin/xops"
	wired, err := cmdwire.BuildDefaultVaultAdapters("", nil, deps)
	if err != nil {
		t.Fatalf("BuildDefaultVaultAdapters(subprocess): %v", err)
	}
	defer func() { _ = wired.Router.Close() }()
	mustInitCtrl(t, ctx, wired.Control, "pass-subproc")
	if proc.calls.Load() != 1 || proc.lastCmd != "/usr/local/bin/xops" || !slices.Equal(proc.lastArgs, []string{"--kdf-helper"}) {
		t.Fatalf("默认路径未按预期调用 --kdf-helper: calls=%d cmd=%q args=%v", proc.calls.Load(), proc.lastCmd, proc.lastArgs)
	}
	if rep := mustInspectCtrl(t, ctx, wired.Control); rep.KDFIsolation() != "subprocess" {
		t.Fatalf("默认路径 Inspect kdf_isolation=%q", rep.KDFIsolation())
	}
}

func assertConfiguredVaultKDFSubprocess(t *testing.T, ctx context.Context, baseDeps cmdwire.VaultWireDeps, proc *stubKDFDispatchProcess) {
	t.Helper()
	_, stateDir3 := setupIsolatedRootEnv(t)
	kfRaw := filepath.Join(stateDir3.String(), "corp.key")
	if err := os.WriteFile(kfRaw, bytes.Repeat([]byte{0x42}, offline.KeyFileBytes), 0o600); err != nil {
		t.Fatalf("write key file: %v", err)
	}
	deps := baseDeps
	deps.StateDir = stateDir3
	deps.KDFSelfExecutable = "/usr/local/bin/xops"
	cfgDTO := &store.VaultConfigDTO{
		DefaultStore: "primary",
		Stores: map[string]store.VaultStoreDTO{
			"primary": {Kind: "offline_aead", Path: "v_primary", Unlock: "passphrase"},
			"corp_kf": {Kind: "offline_aead", Path: "v_corp_kf", Unlock: "key_file", KeyFile: kfRaw},
		},
	}
	wired, err := cmdwire.BuildConfiguredVaultAdapters(cfgDTO, nil, deps)
	if err != nil {
		t.Fatalf("BuildConfiguredVaultAdapters(subprocess+key_file): %v", err)
	}
	defer func() { _ = wired.Router.Close() }()
	if wired.DefaultStore != "primary" || len(wired.VaultDirs) != 2 {
		t.Fatalf("配置路径 DefaultStore/VaultDirs 异常: store=%q dirs=%+v", wired.DefaultStore, wired.VaultDirs)
	}
	beforeCalls := proc.calls.Load()
	mustInitCtrl(t, ctx, wired.Control, "cfg-pass")
	if proc.calls.Load() != beforeCalls+1 {
		t.Fatalf("配置路径未调用 --kdf-helper 子进程: before=%d after=%d", beforeCalls, proc.calls.Load())
	}
}

func mustInitCtrl(t *testing.T, ctx context.Context, ctrl ports.VaultControlPort, pass string) {
	t.Helper()
	if err := secret.WithBytes([]byte(pass), func(p *secret.SecretBox) error { return ctrl.Init(ctx, p) }); err != nil {
		t.Fatalf("Init: %v", err)
	}
}

func mustInspectCtrl(t *testing.T, ctx context.Context, ctrl ports.VaultControlPort) ports.VaultInspectReport {
	t.Helper()
	maint, ok := ctrl.(ports.VaultMaintenancePort)
	if !ok {
		t.Fatal("离线库控制面须实现 ports.VaultMaintenancePort")
	}
	rep, err := maint.Inspect(ctx)
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	return rep
}

func TestWireRuntime_ADR020EngineConfigFieldsAndMCPProcessIsolation(t *testing.T) {
	defer goleak.VerifyNone(t)
	_, xopsHome := setupIsolatedRootEnv(t)
	ctx := context.Background()

	// CLI 模式：验证 VaultUnlockConfigSyncer / DefaultVaultStore / Doctor* 全量接线。
	cliRT, err := wireRuntime(ctx, cli.EngineInitOptions{OpenSSHConfigFile: "none"}, runtimeModeCLI, strings.NewReader(""), io.Discard)
	if err != nil {
		t.Fatalf("wireRuntime(CLI): %v", err)
	}
	defer func() { _ = cliRT.Close(ctx) }()

	if cliRT.engineCfg.VaultUnlockConfigSyncer == nil {
		t.Fatal("CLI 模式必须接线 VaultUnlockConfigSyncer")
	}
	if cliRT.engineCfg.DefaultVaultStore != "offline" {
		t.Fatalf("DefaultVaultStore=%q，期望 offline", cliRT.engineCfg.DefaultVaultStore)
	}
	cfgDir, ok := cliRT.engineCfg.DoctorConfigDir.Get()
	if !ok || !cfgDir.Equal(xopsHome) {
		t.Fatalf("DoctorConfigDir=%v, 期望 %v", cfgDir, xopsHome)
	}
	cfgFile, ok := cliRT.engineCfg.DoctorConfigFile.Get()
	if !ok || cfgFile.String() != "config.yaml" {
		t.Fatalf("DoctorConfigFile=%v, 期望 config.yaml", cfgFile)
	}
	if len(cliRT.engineCfg.DoctorVaultDirs) != 1 || cliRT.engineCfg.DoctorVaultDirs[0].StoreName != "offline" {
		t.Fatalf("DoctorVaultDirs 异常: %+v", cliRT.engineCfg.DoctorVaultDirs)
	}
	wantRunDir, _ := cliRT.auditRoot.JoinComponent("run")
	gotRunDir, ok := cliRT.engineCfg.DoctorRunDir.Get()
	if !ok || !gotRunDir.Equal(wantRunDir) {
		t.Fatalf("DoctorRunDir=%v, 期望 %v", gotRunDir, wantRunDir)
	}
	if cliRT.engineCfg.Process == nil {
		t.Fatal("CLI 模式必须注入 ProcessPort")
	}

	// MCP 模式：严守物理隔离（OperatorReadFS / Interaction / Terminal 全 nil 且 DisallowForwardAgent==true），
	// 同时保留 Process 供托管节点 ProxyCommand 与 RuleCommand MFA 在 dial.Dialer 中消费（MCPSession.Process 已在 assembly 中置 nil）。
	mcpRT, err := wireRuntime(ctx, cli.EngineInitOptions{OpenSSHConfigFile: "none"}, runtimeModeMCP, strings.NewReader(""), io.Discard)
	if err != nil {
		t.Fatalf("wireRuntime(MCP): %v", err)
	}
	defer func() { _ = mcpRT.Close(ctx) }()

	if mcpRT.engineCfg.OperatorReadFS != nil || mcpRT.engineCfg.Interaction != nil || mcpRT.engineCfg.Terminal != nil || !mcpRT.engineCfg.DisallowForwardAgent || mcpRT.engineCfg.Process == nil {
		t.Fatalf("MCP 模式装配不变量失守: readFS=%v interact=%v term=%v disallowFA=%v proc=%v",
			mcpRT.engineCfg.OperatorReadFS != nil, mcpRT.engineCfg.Interaction != nil,
			mcpRT.engineCfg.Terminal != nil, mcpRT.engineCfg.DisallowForwardAgent, mcpRT.engineCfg.Process != nil)
	}
}

// TestRememberConnectedTarget_RealEngineDefaultAdHocAndStrictHostKeyCheckingNo 验证真实 engine.Engine 下：
//  1. 默认 AdHoc 目标（未传 BatchMode=yes，CompileHopAuth 附带惰性密码/KI）经 RememberConnectedTarget 过滤安全认证后成功落盘；
//  2. 传入 StrictHostKeyChecking=no 时 HostKeyVerified 派生为 false，严格 fail-closed 拒载。
func TestRememberConnectedTarget_RealEngineDefaultAdHocAndStrictHostKeyCheckingNo(t *testing.T) {
	defer goleak.VerifyNone(t)
	tmpHome := t.TempDir()
	t.Setenv("HOME", tmpHome)
	t.Setenv("USERPROFILE", tmpHome)

	ctx := context.Background()
	rt, err := wireRuntime(ctx, cli.EngineInitOptions{OpenSSHConfigFile: "none"}, runtimeModeCLI, strings.NewReader(""), io.Discard)
	if err != nil {
		t.Fatalf("wireRuntime(CLI): %v", err)
	}
	defer func() { _ = rt.Close(ctx) }()

	eng, err := engine.New(rt.engineCfg)
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	defer func() { _ = eng.Close(ctx) }()

	nodeID, _ := inventory.ParseNodeID("adhoc-real-1")
	remFlags := clikit.RememberFlags{Enabled: true, NodeID: algebraic.Some(nodeID)}
	res, err := clikit.RememberConnectedTarget(ctx, nil, eng, "ops@10.20.0.55:2222", option.UnsetOptionLayer(), remFlags, true)
	if err != nil || !res.IsValid() || !res.Node().ID().Equal(nodeID) {
		t.Fatalf("默认 AdHoc 目标（无 BatchMode=yes）--remember 必须成功: res=%+v err=%v", res, err)
	}

	// StrictHostKeyChecking=no 必须使 HostKeyVerified=false 并被 RememberTarget 拒绝。
	noTrustOpts := option.UnsetOptionLayer().WithStrictHostKeyChecking(option.StrictHostKeyCheckingNo)
	nodeID2, _ := inventory.ParseNodeID("adhoc-insecure-1")
	if _, err := clikit.RememberConnectedTarget(ctx, nil, eng, "ops@10.20.0.56:22", noTrustOpts, clikit.RememberFlags{Enabled: true, NodeID: algebraic.Some(nodeID2)}, true); err == nil {
		t.Fatal("StrictHostKeyChecking=no 下 --remember 必须 fail-closed 拒载")
	}
}
