package engine_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/ports"
)

type spyVaultConfigSyncer struct {
	mu      sync.Mutex
	calls   int
	store   string
	mode    ports.VaultUnlockMode
	keyPath string
}

func (s *spyVaultConfigSyncer) SyncVaultUnlockMode(_ context.Context, storeName string, mode ports.VaultUnlockMode, keyFilePath string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	s.store = storeName
	s.mode = mode
	s.keyPath = keyFilePath
	return nil
}

func TestEngineFacade_P2_VaultDoctorInventoryObsTransferSession(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(20261202)
	auditClust := sim.NewSimAuditCluster()
	auditSink, err := auditClust.NewSinkFromEntropy(rng.Fork())
	if err != nil {
		t.Fatalf("NewSinkFromEntropy: %v", err)
	}
	defer func() { _ = auditSink.Close() }()

	scopedFS := sim.NewSimScopedRootFS(clk)
	opReadFS := sim.NewSimOperatorReadFS()
	remoteFS := sim.NewSimRemoteFS(clk)
	for _, dir := range []string{"/srv", "/work"} {
		rp, _ := pathalg.ParseRemotePath(dir)
		_ = remoteFS.MkdirAll(ctx, rp, 0o755)
	}
	wSpec, _ := ports.NewRemoteWriteSpec(ports.RemoteWriteSpecInput{Perm: 0o644, AtomicRename: true})
	srcRP, _ := pathalg.ParseRemotePath("/srv/src.txt")
	_, _ = remoteFS.WriteFileAtomic(ctx, srcRP, wSpec, strings.NewReader("relay-data-payload"))

	var emptyGraph inventory.Graph
	invStore, _ := sim.NewSimInventoryStore(emptyGraph)
	vault := sim.NewUninitializedSimVault(rng.Fork())
	if err := secret.WithBytes([]byte("master-pass-1"), func(box *secret.SecretBox) error {
		return vault.Init(ctx, box)
	}); err != nil {
		t.Fatalf("vault.Init: %v", err)
	}
	if err := secret.WithBytes([]byte("master-pass-1"), func(box *secret.SecretBox) error {
		return vault.Unlock(ctx, box)
	}); err != nil {
		t.Fatalf("vault.Unlock: %v", err)
	}
	vault.SetMaintenanceArtifacts(2, 1, 1)

	cfgDir, _ := pathalg.ParseLocalDir("/xops-home")
	_ = scopedFS.EnsureRoot(cfgDir, 0o755)
	cfgFile, _ := pathalg.ParseLocalRootedDest("config.yaml")
	_ = scopedFS.WithRoot(cfgDir, func(root ports.RootHandle) error {
		return root.AtomicReplace(cfgFile, 0o644, func(w io.Writer) error {
			_, wErr := w.Write([]byte("version: 2\n"))
			return wErr
		})
	})

	syncer := &spyVaultConfigSyncer{}
	innerDialer := sim.NewSimDialer(clk, rng.Fork())
	dialer := &fullFacadeDialer{inner: innerDialer, remoteFS: remoteFS}
	dialer.onCmd = func(_ context.Context, cp execution.CommandPlan, stdout, _ io.Writer) (execution.ExecutionOutcome, error) {
		if strings.Contains(cp.Command(), "docker ps") {
			_, _ = stdout.Write([]byte("abcdef123456\tweb-app\tnginx:1.27\tUp 2 hours\n"))
		} else {
			_, _ = stdout.Write([]byte("hello-spill-output\n"))
		}
		return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	}
	procPort := sim.NewSimProcessPort()
	procPort.RegisterCommand("/bin/echo", func(_ context.Context, spec ports.ProcessSpec, _ []byte) (ports.ProcessResult, error) {
		return ports.NewProcessResult(ports.ProcessResultSpec{ExitStatus: execution.NewExitCode(0), Stdout: []byte("local-ok:" + spec.Command())})
	})

	var zeroProbe ports.ShellProbeResult
	eng, err := engine.New(engine.Config{
		Profile:                 engine.PolicyProfileDirectOperator,
		Guardrail:               engine.DefaultGuardrailConfig(),
		Clock:                   clk,
		Entropy:                 rng.Fork(),
		AuditSink:               auditSink,
		Reconciler:              auditClust,
		ScopedFS:                scopedFS,
		OperatorReadFS:          opReadFS,
		Vault:                   vault,
		VaultControl:            vault,
		VaultUnlockConfigSyncer: syncer,
		DefaultVaultStore:       "sim-aes256gcm",
		KnownStores:             []string{"sim-aes256gcm"},
		DoctorConfigDir:         algebraic.Some(cfgDir),
		DoctorConfigFile:        algebraic.Some(cfgFile),
		InventoryStore:          invStore,
		Process:                 procPort,
		ShellProbe:              sim.NewSimShellProbe(zeroProbe),
		Dialer:                  dialer,
	})
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	defer func() { _ = eng.Close(ctx) }()

	// 1. Inventory 3 实体 CAS Upsert + RememberTarget + EnrollTOTPFromBytes + EnrollChallenge（先写入真实凭据条目）。
	assertEngineP2InventoryOps(t, ctx, eng)

	// 2. Vault 维护 6 项 + DoctorFix（dry-run + 实跑，验证 PermissionTightener & AuditReconcile 自动接线）。
	assertEngineP2VaultAndDoctorFix(t, ctx, eng, syncer)

	// 3. Observability ListDockerContainers + Transfer (CopyRemoteFile / RelayRemoteTransfer / StatTree / LocalFsOp) + Session (ExecLocalCommandInShell / ExecWithSpill)。
	assertEngineP2ObsTransferSession(t, ctx, eng, cfgDir)
}

func assertEngineP2VaultAndDoctorFix(t *testing.T, ctx context.Context, eng *engine.Engine, syncer *spyVaultConfigSyncer) {
	t.Helper()
	insp, err := eng.InspectVault(ctx, engine.VaultInspectRequest{})
	if err != nil || !insp.IsValid() || insp.OrphanTempFiles() != 2 {
		t.Fatalf("InspectVault 失配: rep=%+v err=%v", insp, err)
	}
	keyDir, _ := pathalg.ParseLocalDir("/xops-home")
	keyDest, _ := pathalg.ParseLocalRootedDest("vault.key")
	rewrapReq, _ := engine.NewVaultRewrapRequest(engine.VaultRewrapRequestSpec{
		TargetUnlockMode: engine.VaultUnlockModeKeyFile,
		NewKeyFileDir:    algebraic.Some(keyDir),
		NewKeyFileDest:   algebraic.Some(keyDest),
	})
	rewrapRes, err := eng.RewrapVaultFromBytes(ctx, engine.VaultRewrapCallRequest{Request: rewrapReq}, []byte("master-pass-1"), nil)
	if err != nil || !rewrapRes.ConfigSynced || syncer.calls != 1 {
		t.Fatalf("RewrapVaultFromBytes 失配: res=%+v calls=%d err=%v", rewrapRes, syncer.calls, err)
	}
	reencReq, _ := engine.NewVaultReencryptRequest(engine.VaultReencryptRequestSpec{})
	reencRep, err := eng.ReencryptVaultFromBytes(ctx, engine.VaultReencryptCallRequest{Request: reencReq}, nil)
	if err != nil || !reencRep.IsValid() || reencRep.NewGeneration() == reencRep.PreviousGeneration() {
		t.Fatalf("ReencryptVaultFromBytes 失配: rep=%+v err=%v", reencRep, err)
	}
	cloneDir, _ := pathalg.ParseLocalDir("/xops-vault-clone")
	cloneReq, _ := engine.NewVaultCloneRequest(engine.VaultCloneRequestSpec{DestDir: cloneDir})
	if _, err := eng.CloneVault(ctx, engine.VaultCloneCallRequest{Request: cloneReq}); err != nil {
		t.Fatalf("CloneVault: %v", err)
	}
	restoreReq, _ := engine.NewVaultRestoreRequest(engine.VaultRestoreRequestSpec{SourceDir: cloneDir, Force: true})
	if _, err := eng.RestoreVault(ctx, engine.VaultRestoreCallRequest{Request: restoreReq}); err != nil {
		t.Fatalf("RestoreVault: %v", err)
	}
	pruneReq, _ := engine.NewVaultPruneRequest(engine.VaultPruneRequestSpec{})
	if _, err := eng.PruneVault(ctx, engine.VaultPruneCallRequest{Request: pruneReq}); err != nil {
		t.Fatalf("PruneVault: %v", err)
	}
	dryRep, err := eng.DoctorFix(ctx, engine.DoctorFixRequest{DryRun: true})
	if err != nil || !dryRep.DryRun || len(dryRep.Actions) == 0 {
		t.Fatalf("DoctorFix(dry-run) 失配: rep=%+v err=%v", dryRep, err)
	}
	applyRep, err := eng.DoctorFix(ctx, engine.DoctorFixRequest{DryRun: false})
	if err != nil || applyRep.DryRun || len(applyRep.Actions) == 0 {
		t.Fatalf("DoctorFix(apply) 失配: rep=%+v err=%v", applyRep, err)
	}
}

func assertEngineP2InventoryOps(t *testing.T, ctx context.Context, eng *engine.Engine) {
	t.Helper()
	hID, _ := inventory.ParseHostID("h-p2")
	iID, _ := inventory.ParseIdentityID("id-p2")
	nID, _ := inventory.ParseNodeID("n-p2")
	ep, _ := netaddr.ParseEndpoint("10.20.0.1:22")
	user, _ := option.ParseUsername("ops")
	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	hostObj, err := inventory.NewHost(inventory.HostSpec{ID: hID, Endpoint: ep})
	if err != nil {
		t.Fatalf("NewHost: %v", err)
	}
	identObj, err := inventory.NewIdentity(inventory.IdentitySpec{ID: iID, User: user, Auth: agentAuth})
	if err != nil {
		t.Fatalf("NewIdentity: %v", err)
	}
	nodeObj, err := inventory.NewNode(inventory.NodeSpec{ID: nID, HostRef: hID, IdentityRef: algebraic.Some(iID), Origin: inventory.NewOriginManaged()})
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}

	mut, err := eng.UpsertManagedNodeBundle(ctx, engine.UpsertManagedNodeBundleRequest{
		Host: hostObj, Identity: algebraic.Some(identObj), Node: nodeObj,
	})
	if err != nil || !mut.IsValid() {
		t.Fatalf("UpsertManagedNodeBundle: mut=%+v err=%v", mut, err)
	}
	totpRef, err := secret.ParseRef("sim-aes256gcm/totp-p2")
	if err != nil {
		t.Fatalf("ParseRef: %v", err)
	}
	totpRes, err := eng.EnrollTOTPFromBytes(ctx, engine.EnrollTOTPRequest{
		IdentityID: iID, NewRef: totpRef,
		OTPAuthSpec: secret.OTPAuthSpec{Issuer: "xops", Account: "ops@p2"},
		RuleMeta:    inventory.ChallengeRuleMeta{Name: "mfa-totp", PromptPattern: "Verification code:"},
	}, []byte("JBSWY3DPEHPK3PXP"))
	if err != nil || !totpRes.IsValid() {
		t.Fatalf("EnrollTOTPFromBytes: res=%+v err=%v", totpRes, err)
	}
	chRule, _ := inventory.NewRuleLoginPassword(inventory.ChallengeRuleMeta{Name: "login-pw", PromptPattern: "Password:"})
	chRes, err := eng.EnrollChallenge(ctx, engine.EnrollChallengeRequest{IdentityID: iID, Rule: chRule})
	if err != nil || !chRes.IsValid() {
		t.Fatalf("EnrollChallenge: res=%+v err=%v", chRes, err)
	}
	remNodeID, _ := inventory.ParseNodeID("rem-adhoc-1")
	remEp, _ := netaddr.ParseEndpoint("10.20.0.2:22")
	adhocOrigin, _ := inventory.NewOriginAdHoc(algebraic.None[inventory.NodeID]())
	if _, err := eng.RememberTarget(ctx, engine.RememberTargetRequest{
		ExplicitCLI: false, Origin: adhocOrigin, HostKeyVerified: true, NodeID: algebraic.Some(remNodeID), Endpoint: remEp, User: user,
		Auth: agentAuth,
	}); !errors.Is(err, engine.ErrInvalidRequest) {
		t.Fatalf("非显式 CLI RememberTarget 必须拒绝，实际=%v", err)
	}
	remRes, err := eng.RememberTarget(ctx, engine.RememberTargetRequest{
		ExplicitCLI: true, Origin: adhocOrigin, HostKeyVerified: true, NodeID: algebraic.Some(remNodeID), Endpoint: remEp, User: user,
		Auth: agentAuth,
	})
	if err != nil || !remRes.IsValid() {
		t.Fatalf("显式 CLI RememberTarget 失败: res=%+v err=%v", remRes, err)
	}
}

func assertEngineP2ObsTransferSession(t *testing.T, ctx context.Context, eng *engine.Engine, cfgDir pathalg.LocalDir) {
	t.Helper()
	dockerRes, err := eng.ListDockerContainers(ctx, engine.ListDockerContainersRequest{
		RemoteCall: engine.RemoteCall{TargetInput: engine.TargetInput{TargetSpec: "n-p2"}},
	})
	if err != nil || len(dockerRes.Containers()) != 1 || dockerRes.Containers()[0].Name != "web-app" {
		t.Fatalf("ListDockerContainers 失配: res=%+v err=%v", dockerRes, err)
	}
	srcP, _ := pathalg.ParseRemotePath("/srv/src.txt")
	cpDst, _ := pathalg.ParseRemotePath("/srv/copied.txt")
	cpRes, err := eng.CopyRemoteFile(ctx, engine.CopyRemoteFileRequest{
		RemoteCall: engine.RemoteCall{TargetInput: engine.TargetInput{TargetSpec: "n-p2"}},
		SrcPath:    srcP, DstPath: cpDst,
	})
	if err != nil || cpRes.BytesCopied != int64(len("relay-data-payload")) {
		t.Fatalf("CopyRemoteFile 失配: res=%+v err=%v", cpRes, err)
	}
	relayDst, _ := pathalg.ParseRemotePath("/work/relayed.txt")
	relayRes, err := eng.RelayRemoteTransfer(ctx, engine.RelayRemoteTransferRequest{
		SrcTarget: engine.TargetInput{TargetSpec: "n-p2"}, SrcPath: srcP,
		DstTarget: engine.TargetInput{TargetSpec: "rem-adhoc-1"}, DstPath: relayDst,
		SymlinkPolicy: pathalg.SymlinkReject,
	})
	if err != nil || relayRes.FilesTransferred != 1 {
		t.Fatalf("RelayRemoteTransfer 失配: res=%+v err=%v", relayRes, err)
	}
	srvDir, _ := pathalg.ParseRemotePath("/srv")
	treeRes, err := eng.StatTree(ctx, engine.RemoteStatTreeRequest{
		RemoteCall: engine.RemoteCall{TargetInput: engine.TargetInput{TargetSpec: "n-p2"}},
		Path:       srvDir, TreeDepth: 1,
	})
	if err != nil || len(treeRes.Entries) < 2 {
		t.Fatalf("StatTree 失配: res=%+v err=%v", treeRes, err)
	}
	subDir, _ := pathalg.ParseLocalRootedDest("local-sub")
	if _, err := eng.LocalFsOp(ctx, engine.LocalFsOpRequest{
		ExplicitCLI: true, Kind: engine.LocalFsOpMkdir, LocalDir: algebraic.Some(cfgDir), Target: subDir,
	}); err != nil {
		t.Fatalf("LocalFsOp(mkdir): %v", err)
	}
	procRes, err := eng.ExecLocalCommandInShell(ctx, engine.LocalShellCommandRequest{
		ExplicitCLI: true, Command: "/bin/echo hello",
	})
	if err != nil || !strings.Contains(string(procRes.Stdout()), "local-ok:/bin/echo") {
		t.Fatalf("ExecLocalCommandInShell 失配: res=%+v err=%v", procRes, err)
	}
	var outBuf bytes.Buffer
	spillRes, err := eng.ExecWithSpill(ctx, engine.ExecRequest{
		TargetSpec: "n-p2", Command: "echo hi", Stdout: &outBuf,
	}, engine.RemoteSpillSpec{Enabled: true, MaxInlineBytes: 4})
	if err != nil || !spillRes.Spill.Spilled {
		t.Fatalf("ExecWithSpill 失配: res=%+v err=%v", spillRes, err)
	}
}
