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

func (p *stubKDFDispatchProcess) RunInteractive(context.Context, ports.ProcessSpec, ports.InteractiveProcessIO) (execution.ExitStatus, error) {
	return nil, ports.ErrUnsupported
}

func (p *stubKDFDispatchProcess) DialStdio(context.Context, ports.ProcessSpec) (net.Conn, error) {
	return nil, ports.ErrUnsupported
}

func TestRunProcess_KDFHelperDispatchBeforeCatalogAndZeroDiskTouch(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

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
	baseDeps := vaultWireDeps{
		ScopedFS: osfs.NewScopedRootFS(), StateDir: stateDir, HomeDir: homeDir,
		Clock: sys.NewSystemClock(), Env: sys.NewSystemEnv(), Entropy: sys.NewCryptoEntropy(),
		Proc: proc, Mode: runtimeModeCLI,
	}
	assertDefaultVaultKDFFallback(t, ctx, baseDeps, proc)
	assertDefaultVaultKDFSubprocess(t, ctx, baseDeps, proc)
	assertConfiguredVaultKDFSubprocess(t, ctx, baseDeps, proc)
}

func assertDefaultVaultKDFFallback(t *testing.T, ctx context.Context, deps vaultWireDeps, proc *stubKDFDispatchProcess) {
	t.Helper()
	deps.ProbeOSKeychain = func(context.Context, ports.SecretVault) error { return ports.ErrUnsupported }
	wired, err := buildDefaultVaultAdapters(ctx, "", nil, deps)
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

func assertDefaultVaultKDFSubprocess(t *testing.T, ctx context.Context, baseDeps vaultWireDeps, proc *stubKDFDispatchProcess) {
	t.Helper()
	_, stateDir2 := setupIsolatedRootEnv(t)
	deps := baseDeps
	deps.StateDir = stateDir2
	deps.KDFSelfExecutable = "/usr/local/bin/xops"
	deps.ProbeOSKeychain = func(context.Context, ports.SecretVault) error { return ports.ErrUnsupported }
	wired, err := buildDefaultVaultAdapters(ctx, "", nil, deps)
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

func assertConfiguredVaultKDFSubprocess(t *testing.T, ctx context.Context, baseDeps vaultWireDeps, proc *stubKDFDispatchProcess) {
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
	wired, err := buildConfiguredVaultAdapters(ctx, cfgDTO, nil, deps)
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
	_, xopsHome := setupInitializedRootEnv(t)
	ctx := context.Background()

	cliRT, err := wireRuntime(ctx, cli.EngineInitOptions{}, runtimeModeCLI, strings.NewReader(""), io.Discard)
	if err != nil {
		t.Fatalf("wireRuntime(CLI): %v", err)
	}
	defer func() { _ = cliRT.Close(ctx) }()

	if cliRT.engineCfg.Vault.UnlockConfigSyncer == nil {
		t.Fatal("CLI 模式必须接线 VaultUnlockConfigSyncer")
	}
	if !slices.Contains([]string{"os_keychain", "offline"}, cliRT.engineCfg.Vault.DefaultStore) {
		t.Fatalf("DefaultVaultStore=%q，期望 os_keychain 或 offline", cliRT.engineCfg.Vault.DefaultStore)
	}
	cfgDir, ok := cliRT.engineCfg.Vault.DoctorConfigDir.Get()
	if !ok || !cfgDir.Equal(xopsHome) {
		t.Fatalf("DoctorConfigDir=%v, 期望 %v", cfgDir, xopsHome)
	}
	cfgFile, ok := cliRT.engineCfg.Vault.DoctorConfigFile.Get()
	if !ok || cfgFile.String() != "config.yaml" {
		t.Fatalf("DoctorConfigFile=%v, 期望 config.yaml", cfgFile)
	}
	if len(cliRT.engineCfg.Vault.DoctorVaultDirs) != 1 || cliRT.engineCfg.Vault.DoctorVaultDirs[0].StoreName != "offline" {
		t.Fatalf("DoctorVaultDirs 异常: %+v", cliRT.engineCfg.Vault.DoctorVaultDirs)
	}
	wantRunDir, _ := cliRT.auditRoot.JoinComponent("run")
	gotRunDir, ok := cliRT.engineCfg.Vault.DoctorRunDir.Get()
	if !ok || !gotRunDir.Equal(wantRunDir) {
		t.Fatalf("DoctorRunDir=%v, 期望 %v", gotRunDir, wantRunDir)
	}
	if cliRT.engineCfg.Runtime.Process == nil {
		t.Fatal("CLI 模式必须注入 ProcessPort")
	}

	mcpRT, err := wireRuntime(ctx, cli.EngineInitOptions{}, runtimeModeMCP, strings.NewReader(""), io.Discard)
	if err != nil {
		t.Fatalf("wireRuntime(MCP): %v", err)
	}
	defer func() { _ = mcpRT.Close(ctx) }()

	if mcpRT.engineCfg.Runtime.OperatorReadFS != nil || mcpRT.engineCfg.Runtime.Interaction != nil ||
		mcpRT.engineCfg.Runtime.Terminal != nil || !mcpRT.engineCfg.Security.DisallowForwardAgent ||
		!mcpRT.engineCfg.Security.DisallowForwardX11 || mcpRT.engineCfg.Network.X11Forward != nil || mcpRT.engineCfg.Runtime.Process == nil {
		t.Fatalf("MCP 模式装配不变量失守: readFS=%v interact=%v term=%v disallowFA=%v disallowX11=%v x11=%v proc=%v",
			mcpRT.engineCfg.Runtime.OperatorReadFS != nil, mcpRT.engineCfg.Runtime.Interaction != nil,
			mcpRT.engineCfg.Runtime.Terminal != nil, mcpRT.engineCfg.Security.DisallowForwardAgent,
			mcpRT.engineCfg.Security.DisallowForwardX11, mcpRT.engineCfg.Network.X11Forward != nil, mcpRT.engineCfg.Runtime.Process != nil)
	}
}

func TestRememberTarget_RealEngineDefaultAdHocAndHostKeyVerification(t *testing.T) {
	defer goleak.VerifyNone(t)
	setupInitializedRootEnv(t)

	ctx := context.Background()
	rt, err := wireRuntime(ctx, cli.EngineInitOptions{}, runtimeModeCLI, strings.NewReader(""), io.Discard)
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
	remSpec := clikit.RememberCallOptionsForRuntime(&clikit.Runtime{}, clikit.RememberFlags{Enabled: true, NodeID: algebraic.Some(nodeID)})
	if m, ok := remSpec.Mode.Get(); !ok || m != engine.RememberAlways || !remSpec.AllowNonInteractive || remSpec.Alias != "adhoc-real-1" {
		t.Fatalf("RememberCallOptionsForRuntime(--remember) 失配: %+v", remSpec)
	}

	resolved, err := eng.Session().ResolveTarget(ctx, engine.ResolveTargetRequest{
		Target:          "ops@10.20.0.55:2222",
		CLIOptions:      option.UnsetOptionLayer(),
		AllowDNSResolve: true,
		AllowAdHocRules: true,
	})
	if err != nil {
		t.Fatalf("ResolveTarget: %v", err)
	}
	hop, _ := resolved.Plan().Target()
	agentAuth, err := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	if err != nil {
		t.Fatalf("NewAuthAgent: %v", err)
	}
	res, err := eng.Inventory().RememberTarget(ctx, engine.RememberTargetRequest{
		ExplicitCLI:     true,
		HostKeyVerified: true,
		Origin:          resolved.Origin(),
		NodeID:          algebraic.Some(nodeID),
		Endpoint:        hop.Endpoint(),
		User:            hop.Username(),
		Auth:            agentAuth,
	})
	if err != nil || !res.IsValid() || !res.Node().ID().Equal(nodeID) {
		t.Fatalf("已验证主机密钥的 AdHoc 目标 RememberTarget 必须成功: res=%+v err=%v", res, err)
	}

	nodeID2, _ := inventory.ParseNodeID("adhoc-insecure-1")
	if _, err := eng.Inventory().RememberTarget(ctx, engine.RememberTargetRequest{
		ExplicitCLI:     true,
		HostKeyVerified: false,
		Origin:          resolved.Origin(),
		NodeID:          algebraic.Some(nodeID2),
		Endpoint:        hop.Endpoint(),
		User:            hop.Username(),
		Auth:            agentAuth,
	}); err == nil {
		t.Fatal("HostKeyVerified=false 下 RememberTarget 必须 fail-closed 拒载")
	}
}
