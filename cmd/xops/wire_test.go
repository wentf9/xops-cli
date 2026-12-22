package main

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/entry/cli"
	"github.com/wentf9/xops-cli/internal/entry/mcpcmd"
	"github.com/wentf9/xops-cli/internal/host/store"
	"github.com/wentf9/xops-cli/internal/host/sys"
	"github.com/wentf9/xops-cli/internal/host/vault/offline"
)

func setupIsolatedRootEnv(t *testing.T) (homeDir, xopsHome pathalg.LocalDir) {
	t.Helper()
	base := t.TempDir()
	hRaw := filepath.Join(base, "home")
	xRaw := filepath.Join(base, "xops")
	var err error
	homeDir, err = pathalg.ParseLocalDir(hRaw)
	if err != nil {
		t.Fatalf("ParseLocalDir(home): %v", err)
	}
	xopsHome, err = pathalg.ParseLocalDir(xRaw)
	if err != nil {
		t.Fatalf("ParseLocalDir(xops): %v", err)
	}
	rootFS := osfs.NewScopedRootFS()
	if err := rootFS.EnsureRoot(homeDir, 0o700); err != nil {
		t.Fatalf("EnsureRoot(home): %v", err)
	}
	if err := rootFS.EnsureRoot(xopsHome, 0o700); err != nil {
		t.Fatalf("EnsureRoot(xops): %v", err)
	}
	t.Setenv("HOME", hRaw)
	t.Setenv("USERPROFILE", hRaw)
	t.Setenv("XOPS_HOME", xRaw)
	t.Setenv("XOPS_LANG", "en")
	return homeDir, xopsHome
}

func writeMinimalTestConfigYAML(t *testing.T, xopsHome pathalg.LocalDir) {
	t.Helper()
	writeConfigYAML(t, xopsHome, "version: 2\ninventory: {}\n")
}

func setupInitializedRootEnv(t *testing.T) (homeDir, xopsHome pathalg.LocalDir) {
	t.Helper()
	homeDir, xopsHome = setupIsolatedRootEnv(t)
	writeMinimalTestConfigYAML(t, xopsHome)
	return homeDir, xopsHome
}

func TestShutdownStack_StrictReverseOrderIdempotentAndErrorsJoin(t *testing.T) {
	defer goleak.VerifyNone(t)
	stack := newShutdownStack(2 * time.Second)
	var order []string
	var sawCleanDeadline bool
	errVault := errors.New("vault lock error")
	errAudit := errors.New("audit close error")

	stack.onStage = func(stage string) { order = append(order, stage) }
	stack.Add("sys", func(c context.Context) error {
		_, dl := c.Deadline()
		sawCleanDeadline = dl && c.Err() == nil
		return nil
	})
	stack.Add("audit", func(context.Context) error { return errAudit })
	stack.Add("store", func(context.Context) error { return nil })
	stack.Add("vault", func(context.Context) error { return errVault })
	stack.Add("engine", func(context.Context) error { return nil })
	stack.Add("entry", func(context.Context) error { return nil })

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()

	err1 := stack.Close(canceledCtx)
	err2 := stack.Close(context.Background())
	if !errors.Is(err1, errVault) || !errors.Is(err1, errAudit) {
		t.Fatalf("停机错误必须经 errors.Join 完整聚合: %v", err1)
	}
	if !errors.Is(err2, errVault) || !errors.Is(err2, errAudit) || err1.Error() != err2.Error() {
		t.Fatalf("重复 Close 必须幂等返回相同聚合错误: err1=%v err2=%v", err1, err2)
	}
	wantOrder := []string{"entry", "engine", "vault", "store", "audit", "sys"}
	if !slices.Equal(order, wantOrder) {
		t.Fatalf("逆序停机顺序失配: got=%v want=%v", order, wantOrder)
	}
	if !sawCleanDeadline {
		t.Fatal("已取消父上下文传入 Close 时，子阶段必须收到剥离取消且带有限超时的上下文")
	}
}

func TestWireRuntime_ConfigDocumentAndReverseShutdownOrder(t *testing.T) {
	defer goleak.VerifyNone(t)
	_, xopsHome := setupIsolatedRootEnv(t)

	cfgYAML := `version: 2
vault:
  default_store: primary
  stores:
    primary:
      kind: offline_aead
      path: vault_primary
    oskey:
      kind: os_keychain
    disabled:
      kind: none
    exthelper:
      kind: external_helper
      command: /bin/true
      timeout: 3s
policy:
  cli_default: strict
  mcp_default: strict_agent
  guardrail:
    approval_threshold: dangerous
    audit_log: custom_audit.jsonl
    protected_paths:
      - "/etc/**"
      - "/boot/**"
    node_overrides:
      "prod-*":
        approval_threshold: safe
        decision_floor: need_approval
    approval_ttl: 3m
options:
  server_alive_interval: 15s
  strict_host_key_checking: "yes"
inventory:
  known_stores:
    - primary
    - oskey
`
	rootFS := osfs.NewScopedRootFS()
	cfgDest, _ := pathalg.ParseLocalRootedDest("config.yaml")
	if err := rootFS.WithRoot(xopsHome, func(root ports.RootHandle) error {
		return root.AtomicReplace(cfgDest, 0o600, func(w io.Writer) error {
			_, wErr := io.WriteString(w, cfgYAML)
			return wErr
		})
	}); err != nil {
		t.Fatalf("写入 config.yaml 失败: %v", err)
	}

	ctx := context.Background()
	rt, err := wireRuntime(ctx, cli.EngineInitOptions{}, runtimeModeCLI, strings.NewReader(""), io.Discard)
	if err != nil {
		t.Fatalf("wireRuntime(CLI): %v", err)
	}
	var closedOrder []string
	rt.shutdown.Add("entry", func(context.Context) error { return nil })
	rt.shutdown.onStage = func(stage string) { closedOrder = append(closedOrder, stage) }
	defer func() {
		if cErr := rt.Close(ctx); cErr != nil {
			t.Errorf("rt.Close: %v", cErr)
		}
	}()
	assertWiredCLIConfig(t, rt)
	if err := rt.Close(ctx); err != nil {
		t.Fatalf("rt.Close: %v", err)
	}
	wantOrder := []string{"entry", "engine", "vault", "store", "audit", "sys"}
	if !slices.Equal(closedOrder, wantOrder) {
		t.Fatalf("wireRuntime 逆序停机违背约定: got=%v want=%v", closedOrder, wantOrder)
	}

	rt2, err := wireRuntime(ctx, cli.EngineInitOptions{
		PolicyProfile: engine.PolicyProfileDirectOperator,
	}, runtimeModeCLI, strings.NewReader(""), io.Discard)
	if err != nil {
		t.Fatalf("wireRuntime(CLI override): %v", err)
	}
	defer func() {
		if cErr := rt2.Close(ctx); cErr != nil {
			t.Errorf("rt2.Close: %v", cErr)
		}
	}()
	if rt2.engineCfg.Security.Profile != engine.PolicyProfileDirectOperator {
		t.Fatalf("显式 --policy 覆写未生效: got=%s", rt2.engineCfg.Security.Profile)
	}
}

func assertWiredCLIConfig(t *testing.T, rt *wiredRuntime) {
	t.Helper()
	if !rt.reconciled {
		t.Fatal("CLI 模式启动必须执行 O(1) ReconcileCrashedAudits")
	}
	if rt.engineCfg.Security.Profile != engine.PolicyProfileStrictOperator {
		t.Fatalf("未传 --policy 时应采用 config.yaml cli_default=strict，实际=%s", rt.engineCfg.Security.Profile)
	}
	if !rt.engineCfg.Storage.AllowAdHocRules {
		t.Fatal("CLI 模式必须正向置 AllowAdHocRules == true")
	}
	if rt.engineCfg.Runtime.OperatorReadFS == nil || rt.engineCfg.Vault.Vault == nil || rt.engineCfg.Vault.Control == nil ||
		rt.engineCfg.Storage.InventoryStore == nil || rt.engineCfg.Storage.JournalStore == nil || len(rt.engineCfg.Storage.Importers) != 3 ||
		rt.engineCfg.Vault.Agent == nil || rt.engineCfg.Network.TUNDevice == nil || rt.engineCfg.Network.X11Forward == nil || rt.engineCfg.Network.DNSResolver == nil ||
		rt.engineCfg.Runtime.Interaction == nil || rt.engineCfg.Security.Approver == nil {
		t.Fatalf("CLI 模式缺少 Phase 4 真实宿主适配器或审批通道装配: %+v", rt.engineCfg)
	}
	if rt.engineCfg.Security.DisallowForwardX11 {
		t.Fatal("CLI 模式不应默认设置 DisallowForwardX11 == true")
	}
	if rt.engineCfg.Security.Guardrail.ApprovalThreshold != security.RiskDangerous ||
		rt.engineCfg.Security.Guardrail.NodeOverrides.IsNone() ||
		rt.engineCfg.Security.Guardrail.ApprovalTTL.IsNone() {
		t.Fatalf("GuardrailConfigDTO 未完整解码: %+v", rt.engineCfg.Security.Guardrail)
	}
	if rt.engineCfg.Network.GlobalOptions.ServerAliveInterval().IsNone() {
		t.Fatal("Tier-3 GlobalOptions 未从 config.yaml options 段加载")
	}
	if !slices.Contains(rt.engineCfg.Vault.KnownStores, "primary") || !slices.Contains(rt.engineCfg.Vault.KnownStores, "exthelper") {
		t.Fatalf("KnownStores 未汇总全部路由器存储: %v", rt.engineCfg.Vault.KnownStores)
	}
}

func TestWireRuntime_MCPModePhysicallyIsolatesOperatorReadFS(t *testing.T) {
	defer goleak.VerifyNone(t)
	setupInitializedRootEnv(t)

	ctx := context.Background()
	rt, err := wireRuntime(ctx, cli.EngineInitOptions{}, runtimeModeMCP, strings.NewReader(""), io.Discard)
	if err != nil {
		t.Fatalf("wireRuntime(MCP): %v", err)
	}
	defer func() {
		if cErr := rt.Close(ctx); cErr != nil {
			t.Errorf("rt.Close(MCP): %v", cErr)
		}
	}()

	assertWiredMCPIsolation(t, ctx, rt)

	srv, err := rt.engine.NewMCPServer(engine.MCPConfig{ServerName: "xops-mcp", ServerVersion: "2.0.0"})
	if err != nil {
		t.Fatalf("NewMCPServer: %v", err)
	}
	report, err := srv.Prepare(ctx)
	if err != nil || !report.IsValid() {
		t.Fatalf("MCPServer.Prepare 失败: report=%+v err=%v", report, err)
	}
	if err := srv.Close(ctx); err != nil {
		t.Fatalf("MCPServer.Close: %v", err)
	}
}

func assertWiredMCPIsolation(t *testing.T, ctx context.Context, rt *wiredRuntime) {
	t.Helper()
	if rt.engineCfg.Runtime.OperatorReadFS != nil {
		t.Fatal("MCP 模式严禁向 engine.Config 注入 OperatorReadFS")
	}
	if rt.engineCfg.Storage.AllowAdHocRules {
		t.Fatal("MCP 模式严禁开启 AllowAdHocRules")
	}
	if !rt.engineCfg.Security.DisallowForwardAgent {
		t.Fatal("MCP 模式必须强制 DisallowForwardAgent == true")
	}
	if !rt.engineCfg.Security.DisallowForwardX11 || rt.engineCfg.Network.X11Forward != nil {
		t.Fatalf("MCP 模式必须强制 DisallowForwardX11 == true 且严禁注入 X11Forward: disallow=%v x11=%v",
			rt.engineCfg.Security.DisallowForwardX11, rt.engineCfg.Network.X11Forward != nil)
	}
	if rt.engineCfg.Runtime.Interaction != nil || rt.engineCfg.Security.Approver != nil || rt.engineCfg.Runtime.Terminal != nil {
		t.Fatal("MCP 模式严禁注入本地交互终端、审批通道或 OperatorReadFS 派生适配器")
	}
	if rt.engineCfg.Network.DNSResolver == nil || rt.engineCfg.Runtime.ScopedFS == nil {
		t.Fatal("MCP 模式必须注入无 OperatorReadFS 依赖的统一 DNSResolver 与 ScopedRootFS")
	}
	if rt.engineCfg.Security.Profile != engine.PolicyProfileStrictAgent || rt.reconciled {
		t.Fatalf("MCP 模式默认策略/对账态失配: profile=%s reconciled=%v", rt.engineCfg.Security.Profile, rt.reconciled)
	}
	assertMCPImportersRejectImportFile(t, ctx, rt.engineCfg.Storage.Importers)
}

func assertMCPImportersRejectImportFile(t *testing.T, ctx context.Context, importers []ports.FormatImporter) {
	t.Helper()
	dummyPath, err := pathalg.ParseLocalSourcePath(filepath.Join(t.TempDir(), "blocked.cfg"))
	if err != nil {
		t.Fatalf("ParseLocalSourcePath: %v", err)
	}
	fileOpts, err := ports.NewFileImportOptions(ports.FileImportOptionsSpec{})
	if err != nil {
		t.Fatalf("NewFileImportOptions: %v", err)
	}
	seen := make(map[string]bool, len(importers))
	for _, imp := range importers {
		seen[imp.Format()] = true
		fi, ok := imp.(ports.FileFormatImporter)
		if !ok {
			continue
		}
		if _, fErr := fi.ImportFile(ctx, dummyPath, fileOpts); !errors.Is(fErr, ports.ErrUnsupported) {
			t.Fatalf("MCP 模式导入器 %q 必须以 ReadFS==nil 拒绝 ImportFile，实际 err=%v", imp.Format(), fErr)
		}
	}
	for _, want := range []string{"openssh", "csv", "xlsx"} {
		if !seen[want] {
			t.Fatalf("MCP 模式缺少已注册导入器 %q，实际=%v", want, seen)
		}
	}
}

func TestHooks_ReadAuditLogOperatorFileWorkDirAndLocalFS(t *testing.T) {
	defer goleak.VerifyNone(t)
	homeDir, xopsHome := setupInitializedRootEnv(t)
	ctx := context.Background()

	assertReadAuditLogHook(t, ctx, xopsHome)
	assertOperatorFileAndLocalFSHooks(t, ctx, homeDir)
}

func assertReadAuditLogHook(t *testing.T, ctx context.Context, xopsHome pathalg.LocalDir) {
	t.Helper()
	emptyRes, err := readAuditLogHook(ctx, cli.AuditQueryRequest{Limit: 10})
	if err != nil || emptyRes.TotalMatched != 0 || len(emptyRes.Entries) != 0 {
		t.Fatalf("空审计日志期望返回空结果，实际 res=%+v err=%v", emptyRes, err)
	}

	trace1, _ := security.NewTraceIDFrom(rand.Reader)
	op1, _ := security.NewOperationIDFrom(rand.Reader)
	op2, _ := security.NewOperationIDFrom(rand.Reader)
	procID, _ := ports.NewProcessInstanceIDFrom(rand.Reader)
	b1, _ := security.NewOperationBinding(security.OperationBindingSpec{
		Capability: security.CapabilityExecute, Tool: "ssh", Action: "exec", NodeID: "node-alpha",
	})
	b2, _ := security.NewOperationBinding(security.OperationBindingSpec{
		Capability: security.CapabilityFileRead, Tool: "sftp", Action: "read", NodeID: "node-beta",
	})
	e1, _ := ports.NewAuditEntry(ports.AuditEntrySpec{
		ProcessID: procID, TraceID: trace1, OperationID: op1,
		Phase: ports.AuditPhaseAuthorized, Outcome: ports.AuditOutcomePending,
		Risk: security.RiskModerate, Decision: security.DecisionKindAllow,
		Binding: b1, Timestamp: time.Now().UTC().Add(-2 * time.Second).Round(0),
	})
	e2, _ := ports.NewAuditEntry(ports.AuditEntrySpec{
		ProcessID: procID, TraceID: trace1, OperationID: op2,
		Phase: ports.AuditPhaseFinalized, Outcome: ports.AuditOutcomeSucceeded,
		Risk: security.RiskSafe, Decision: security.DecisionKindAllow,
		Binding: b2, Timestamp: time.Now().UTC().Round(0),
	})
	raw1, _ := e1.CanonicalJSON()
	raw2, _ := e2.CanonicalJSON()
	rootFS := osfs.NewScopedRootFS()
	auditDest, _ := pathalg.ParseLocalRootedDest("audit.jsonl")
	if err := rootFS.WithRoot(xopsHome, func(root ports.RootHandle) error {
		if aErr := root.AppendLine(auditDest, 0o600, raw1); aErr != nil {
			return aErr
		}
		return root.AppendLine(auditDest, 0o600, raw2)
	}); err != nil {
		t.Fatalf("写入测试 audit.jsonl 失败: %v", err)
	}

	tailRes, err := readAuditLogHook(ctx, cli.AuditQueryRequest{Limit: 1, Tail: true})
	if err != nil || tailRes.TotalMatched != 2 || !tailRes.Truncated || len(tailRes.Entries) != 1 || tailRes.Entries[0].NodeID != "node-beta" {
		t.Fatalf("Tail 审计查询失配: res=%+v err=%v", tailRes, err)
	}
	filtRes, err := readAuditLogHook(ctx, cli.AuditQueryRequest{
		Phase:       "authorized",
		OperationID: algebraic.Some(op1),
		TraceID:     algebraic.Some(trace1),
		NodeID:      "node-alpha",
	})
	if err != nil || filtRes.TotalMatched != 1 || len(filtRes.Entries) != 1 || filtRes.Entries[0].Tool != "ssh" {
		t.Fatalf("多条件过滤审计查询失配: res=%+v err=%v", filtRes, err)
	}
}

func assertOperatorFileAndLocalFSHooks(t *testing.T, ctx context.Context, homeDir pathalg.LocalDir) {
	t.Helper()
	sampleFile := filepath.Join(filepath.FromSlash(homeDir.String()), "sample.txt")
	if err := os.WriteFile(sampleFile, []byte("hello-operator-read"), 0o600); err != nil {
		t.Fatalf("写入 sample.txt 失败: %v", err)
	}
	srcPath, err := pathalg.ParseLocalSourcePath(sampleFile)
	if err != nil {
		t.Fatalf("ParseLocalSourcePath: %v", err)
	}
	got, err := readOperatorFileHook(ctx, srcPath, pathalg.SymlinkFollowOperatorSource, 64)
	if err != nil || string(got) != "hello-operator-read" {
		t.Fatalf("readOperatorFileHook 失配: got=%q err=%v", string(got), err)
	}
	if _, err := readOperatorFileHook(ctx, srcPath, pathalg.SymlinkFollowOperatorSource, 4); !errors.Is(err, engine.ErrLimitExceeded) {
		t.Fatalf("超过 maxBytes 应返回 ErrLimitExceeded，实际=%v", err)
	}

	wd, err := resolveWorkDir()
	if err != nil || !wd.IsValid() {
		t.Fatalf("resolveWorkDir 失败: wd=%v err=%v", wd, err)
	}
	localFS := newScopedLocalFSAdapter(osfs.NewScopedRootFS())
	isDir, err := localFS.IsDir(ctx, homeDir)
	if err != nil || !isDir {
		t.Fatalf("IsDir(homeDir) 期望 true: isDir=%v err=%v", isDir, err)
	}
	fileAsDir, _ := pathalg.ParseLocalDir(sampleFile)
	isDirFile, err := localFS.IsDir(ctx, fileAsDir)
	if err != nil || isDirFile {
		t.Fatalf("IsDir(regularFile) 期望 (false, nil): isDir=%v err=%v", isDirFile, err)
	}
	missingDir, _ := homeDir.JoinComponent("does-not-exist")
	isDirMissing, err := localFS.IsDir(ctx, missingDir)
	if err != nil || isDirMissing {
		t.Fatalf("IsDir(missingDir) 期望 (false, nil): isDir=%v err=%v", isDirMissing, err)
	}
	entries, err := localFS.ReadDir(ctx, homeDir)
	if err != nil || len(entries) != 1 || entries[0].Name != "sample.txt" || entries[0].IsDir {
		t.Fatalf("ReadDir(homeDir) 失配: entries=%+v err=%v", entries, err)
	}
}

func TestResolveAuditLocation_StateSubpathDedicatedDirAndRejectBareHome(t *testing.T) {
	defer goleak.VerifyNone(t)
	homeDir, xopsHome := setupIsolatedRootEnv(t)

	subAbs := filepath.Join(filepath.FromSlash(xopsHome.String()), "logs", "audit.jsonl")
	root1, file1, err := resolveAuditLocation(xopsHome, homeDir, &store.PolicyConfigDTO{
		Guardrail: &store.GuardrailConfigDTO{AuditLog: subAbs},
	})
	if err != nil {
		t.Fatalf("stateDir 子路径审计日志解析失败: %v", err)
	}
	if !root1.Equal(xopsHome) {
		t.Fatalf("stateDir 内路径的 auditRootDir 必须维持 stateDir: got=%s want=%s", root1.String(), xopsHome.String())
	}
	if gotFile, ok := file1.Get(); !ok || gotFile.String() != "logs/audit.jsonl" {
		t.Fatalf("stateDir 内相对路径失配: opt=%v", file1)
	}

	if _, _, err := resolveAuditLocation(xopsHome, homeDir, &store.PolicyConfigDTO{
		Guardrail: &store.GuardrailConfigDTO{AuditLog: "~/xops-audit.jsonl"},
	}); err == nil || !strings.Contains(err.Error(), "home directory") {
		t.Fatalf("裸 homeDir audit_log 必须失败关闭，实际=%v", err)
	}

	dedicatedDir := filepath.Join(t.TempDir(), "xops-audit-private")
	dedicatedLog := filepath.Join(dedicatedDir, "custom.jsonl")
	root3, file3, err := resolveAuditLocation(xopsHome, homeDir, &store.PolicyConfigDTO{
		Guardrail: &store.GuardrailConfigDTO{AuditLog: dedicatedLog},
	})
	if err != nil {
		t.Fatalf("独立私有目录 audit_log 解析失败: %v", err)
	}
	wantDedicated, _ := pathalg.ParseLocalDir(dedicatedDir)
	if !root3.Equal(wantDedicated) {
		t.Fatalf("独立目录 auditRootDir 失配: got=%s want=%s", root3.String(), wantDedicated.String())
	}
	if gotFile, ok := file3.Get(); !ok || gotFile.String() != "custom.jsonl" {
		t.Fatalf("独立目录文件名失配: opt=%v", file3)
	}

	assertWireRuntimeSubpathLockPlacement(t, xopsHome, subAbs)
}

func assertWireRuntimeSubpathLockPlacement(t *testing.T, xopsHome pathalg.LocalDir, auditAbs string) {
	t.Helper()
	rootFS := osfs.NewScopedRootFS()
	cfgDest, _ := pathalg.ParseLocalRootedDest("config.yaml")
	cfgYAML := "version: 2\npolicy:\n  guardrail:\n    audit_log: " + filepath.ToSlash(auditAbs) + "\n"
	if err := rootFS.WithRoot(xopsHome, func(root ports.RootHandle) error {
		return root.AtomicReplace(cfgDest, 0o600, func(w io.Writer) error {
			_, wErr := io.WriteString(w, cfgYAML)
			return wErr
		})
	}); err != nil {
		t.Fatalf("写入 config.yaml 失败: %v", err)
	}
	ctx := context.Background()
	rt, err := wireRuntime(ctx, cli.EngineInitOptions{}, runtimeModeCLI, strings.NewReader(""), io.Discard)
	if err != nil {
		t.Fatalf("wireRuntime(stateDir subpath audit_log): %v", err)
	}
	runDest, _ := pathalg.ParseLocalRootedDest("run")
	logsRunDest, _ := pathalg.ParseLocalRootedDest("logs/run")
	var stateRunCount int
	if err := rootFS.WithRoot(xopsHome, func(root ports.RootHandle) error {
		entries, rErr := root.ReadDir(algebraic.Some(runDest))
		if rErr != nil {
			return rErr
		}
		stateRunCount = len(entries)
		if _, lErr := root.Lstat(logsRunDest); !errors.Is(lErr, ports.ErrNotFound) {
			t.Errorf("不应在 stateDir/logs/run 创建锁目录，实际 Lstat err=%v", lErr)
		}
		return nil
	}); err != nil {
		t.Fatalf("检查 stateDir/run 失败: %v", err)
	}
	if stateRunCount == 0 {
		t.Fatal("wireRuntime 活跃期内 stateDir/run 下应持有进程锁文件")
	}
	if err := rt.Close(ctx); err != nil {
		t.Fatalf("rt.Close: %v", err)
	}
}

type spyKeychainVault struct {
	err   error
	calls atomic.Int32
}

//xops:syncclosure
//xops:borrowed
func (s *spyKeychainVault) WithSecret(ctx context.Context, _ secret.Ref, fn func(*secret.SecretBox) error) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if fn == nil {
		return ports.ErrNilCallback
	}
	s.calls.Add(1)
	return s.err
}

func (s *spyKeychainVault) PutAndVerify(_ context.Context, _ secret.Ref,
	//xops:borrowed
	_ *secret.SecretBox,
) error {
	s.calls.Add(1)
	return s.err
}

func (s *spyKeychainVault) Delete(_ context.Context, _ secret.Ref) error {
	s.calls.Add(1)
	return s.err
}

func TestBuildVaultAdapters_DefaultStoreWithoutExplicitStores(t *testing.T) {
	defer goleak.VerifyNone(t)
	homeDir, xopsHome := setupIsolatedRootEnv(t)
	errKeychainSpy := errors.New("spy os_keychain selected")
	spy := &spyKeychainVault{err: errKeychainSpy}

	realDeps := vaultWireDeps{
		ScopedFS: osfs.NewScopedRootFS(),
		StateDir: xopsHome,
		HomeDir:  homeDir,
		Env:      sys.NewHomeAwareEnv(sys.NewSystemEnv()),
		Entropy:  sys.NewCryptoEntropy(),
		Proc:     sys.NewSystemProcess(),
	}
	spyDeps := realDeps
	spyDeps.NewOSKeychain = func(ports.EnvPort, ports.Entropy) (ports.SecretVault, error) { return spy, nil }

	unscopedRef, err := secret.NewRef("unregistered_store", "probe_key")
	if err != nil {
		t.Fatalf("NewRef: %v", err)
	}
	ctx := context.Background()

	realKC, err := buildVaultAdapters(ctx, &store.VaultConfigDTO{DefaultStore: "os_keychain"}, nil, realDeps)
	if err != nil {
		t.Fatalf("buildVaultAdapters(real os_keychain): %v", err)
	}
	if err := realKC.Router.Close(); err != nil {
		t.Fatalf("realKC.Router.Close: %v", err)
	}

	offWired, err := buildVaultAdapters(ctx, &store.VaultConfigDTO{DefaultStore: "offline"}, nil, spyDeps)
	if err != nil {
		t.Fatalf("buildVaultAdapters(default=offline): %v", err)
	}
	defer func() { _ = offWired.Router.Close() }()
	offErr := offWired.Router.WithSecret(ctx, unscopedRef, func(*secret.SecretBox) error { return nil })
	if !errors.Is(offErr, ports.ErrVaultLocked) || spy.calls.Load() != 0 {
		t.Fatalf("default_store=offline 期望命中 offline 且零调用 os_keychain: err=%v spyCalls=%d", offErr, spy.calls.Load())
	}

	kcWired, err := buildVaultAdapters(ctx, &store.VaultConfigDTO{DefaultStore: "os_keychain"}, nil, spyDeps)
	if err != nil {
		t.Fatalf("buildVaultAdapters(default=os_keychain): %v", err)
	}
	defer func() { _ = kcWired.Router.Close() }()
	kcErr := kcWired.Router.WithSecret(ctx, unscopedRef, func(*secret.SecretBox) error { return nil })
	if !errors.Is(kcErr, errKeychainSpy) || spy.calls.Load() != 1 {
		t.Fatalf("default_store=os_keychain 必须路由至 os_keychain 而非 offline: err=%v spyCalls=%d", kcErr, spy.calls.Load())
	}

	if _, err := buildVaultAdapters(ctx, &store.VaultConfigDTO{DefaultStore: "nonexistent_store"}, nil, spyDeps); err == nil {
		t.Fatal("未知 vault.default_store 必须失败关闭")
	}
}

func TestOptimizedRuntimeDefaults_PoolVaultAndMCPSandbox(t *testing.T) {
	defer goleak.VerifyNone(t)
	_, xopsHome := setupInitializedRootEnv(t)
	ctx := context.Background()

	assertCLIDefaultPoolAndOfflineVault(t, ctx)
	assertMCPDefaultSandboxAndExclusion(t, ctx, xopsHome)
	assertMixedOfflineKeychainRequiresExplicitStore(t, xopsHome)
}

func assertCLIDefaultPoolAndOfflineVault(t *testing.T, ctx context.Context) {
	t.Helper()
	cliRT, err := wireRuntime(ctx, cli.EngineInitOptions{}, runtimeModeCLI, strings.NewReader(""), io.Discard)
	if err != nil {
		t.Fatalf("wireRuntime(CLI defaults): %v", err)
	}
	defer func() {
		if cErr := cliRT.Close(ctx); cErr != nil {
			t.Errorf("cliRT.Close: %v", cErr)
		}
	}()
	if cliRT.engineCfg.Pool.MaxConns != defaultPoolMaxConns {
		t.Fatalf("PoolMaxConns = %d, want %d", cliRT.engineCfg.Pool.MaxConns, defaultPoolMaxConns)
	}
	if ttl, ok := cliRT.engineCfg.Pool.IdleTTL.Get(); !ok || ttl.Std() != defaultPoolIdleTTL {
		t.Fatalf("PoolIdleTTL = (%v, %v), want %v", ttl, ok, defaultPoolIdleTTL)
	}
	ctrl, err := cliRT.engineCfg.Vault.ControlRouter.ControlFor("offline")
	if err != nil {
		t.Fatalf("VaultControlRouter.ControlFor(offline): %v", err)
	}
	offV, ok := ctrl.(*offline.Vault)
	if !ok {
		t.Fatalf("默认 offline 控制器期望 *offline.Vault, 实际 %T", ctrl)
	}
	if offV.UnlockIdleTTL() != defaultOfflineUnlockIdleTTL ||
		offV.PromptTimeout() != defaultOfflinePromptTimeout ||
		offV.UnlockTimeout() != defaultOfflineUnlockTimeout {
		t.Fatalf("默认离线库 TTL/超时失配: idle=%v prompt=%v unlock=%v", offV.UnlockIdleTTL(), offV.PromptTimeout(), offV.UnlockTimeout())
	}
}

func assertMCPDefaultSandboxAndExclusion(t *testing.T, ctx context.Context, xopsHome pathalg.LocalDir) {
	t.Helper()
	mcpRT, err := wireRuntime(ctx, cli.EngineInitOptions{}, runtimeModeMCP, strings.NewReader(""), io.Discard)
	if err != nil {
		t.Fatalf("wireRuntime(MCP defaults): %v", err)
	}
	defer func() {
		if cErr := mcpRT.Close(ctx); cErr != nil {
			t.Errorf("mcpRT.Close: %v", cErr)
		}
	}()
	launch, err := prepareMCPLaunch(mcpRT, cli.MCPStartRequest{}, currentBuildInfo())
	if err != nil {
		t.Fatalf("prepareMCPLaunch(defaults): %v", err)
	}
	wantTransfer, _ := xopsHome.JoinComponent(defaultMCPTransferDirName)
	wantArtifact, _ := xopsHome.JoinComponent(defaultMCPArtifactDirName)
	if tr, hasTR := launch.ServerCfg.TransferRoot.Get(); !hasTR || !tr.Equal(wantTransfer) {
		t.Fatalf("MCP 默认 TransferRoot = (%v, %v), want %s", tr, hasTR, wantTransfer)
	}
	if ar, hasAR := launch.ServerCfg.ArtifactRoot.Get(); !hasAR || !ar.Equal(wantArtifact) {
		t.Fatalf("MCP 默认 ArtifactRoot = (%v, %v), want %s", ar, hasAR, wantArtifact)
	}
	if !launch.ServerCfg.PruneSupersededJournals {
		t.Fatal("MCP 默认 PruneSupersededJournals 期望 true")
	}

	for _, sub := range []string{defaultMCPTransferDirName, defaultMCPArtifactDirName} {
		badTok := filepath.Join(filepath.FromSlash(xopsHome.String()), sub, "bearer.token")
		badReq := cli.MCPStartRequest{
			Overrides: mcpcmd.LaunchOptions{
				Transport: algebraic.Some(mcpcmd.TransportHTTP),
				Auth:      mcpcmd.AuthSource{TokenFile: algebraic.Some(badTok)},
			},
		}
		if _, err := prepareMCPLaunch(mcpRT, badReq, currentBuildInfo()); !errors.Is(err, engine.ErrInvalidConfig) {
			t.Fatalf("token_file 落入默认 %s 沙箱目录应以 ErrInvalidConfig 拒绝，实际 err=%v", sub, err)
		}
	}
}

func assertMixedOfflineKeychainRequiresExplicitStore(t *testing.T, xopsHome pathalg.LocalDir) {
	t.Helper()
	mixedCfg := &store.VaultConfigDTO{
		Stores: map[string]store.VaultStoreDTO{
			"offline":  {Kind: "os_keychain"},
			"side_off": {Kind: "offline_aead", Path: "vault_side_mixed"},
		},
	}
	mixedWired, err := buildVaultAdapters(context.Background(), mixedCfg, nil, vaultWireDeps{
		ScopedFS: osfs.NewScopedRootFS(),
		StateDir: xopsHome,
		HomeDir:  xopsHome,
		Clock:    sys.NewSystemClock(),
		Env:      sys.NewHomeAwareEnv(sys.NewSystemEnv()),
		Entropy:  sys.NewCryptoEntropy(),
		Mode:     runtimeModeCLI,
	})
	if err != nil {
		t.Fatalf("buildVaultAdapters(mixed offline=os_keychain): %v", err)
	}
	defer func() { _ = mixedWired.Router.Close() }()
	if mixedWired.Control != nil || !mixedWired.RequireExplicitStore {
		t.Fatalf("offline 为非可控 os_keychain 且旁挂离线库时应置 RequireExplicitStore=true: ctrl=%v reqExplicit=%v",
			mixedWired.Control != nil, mixedWired.RequireExplicitStore)
	}
}
