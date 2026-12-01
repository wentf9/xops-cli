package credential_test

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"slices"
	"sync"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/usecase/credential"
	"github.com/wentf9/xops-cli/core/ports"
)

type stubConfigSyncer struct {
	mu      sync.Mutex
	calls   []syncCallRecord
	nextErr error
}

type syncCallRecord struct {
	storeName   string
	mode        ports.VaultUnlockMode
	keyFilePath string
}

func (s *stubConfigSyncer) SyncVaultUnlockMode(_ context.Context, storeName string, mode ports.VaultUnlockMode, keyFilePath string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, syncCallRecord{storeName: storeName, mode: mode, keyFilePath: keyFilePath})
	return s.nextErr
}

type controlOnlyVault struct {
	base ports.VaultControlPort
}

func (c controlOnlyVault) Status(ctx context.Context) (ports.VaultStatus, error) {
	return c.base.Status(ctx)
}
func (c controlOnlyVault) Init(ctx context.Context, pass *secret.SecretBox) error {
	return c.base.Init(ctx, pass)
}
func (c controlOnlyVault) Unlock(ctx context.Context, pass *secret.SecretBox) error {
	return c.base.Unlock(ctx, pass)
}
func (c controlOnlyVault) Lock(ctx context.Context) error {
	return c.base.Lock(ctx)
}

type stubKeySigner struct {
	mu    sync.Mutex
	byKey map[string]inventory.KeyFingerprint
	errBy map[string]error
	calls int
}

func (k *stubKeySigner) ListPublicKeys(context.Context, inventory.AuthMethod) ([]ports.PublicKeyInfo, error) {
	return nil, ports.ErrUnsupported
}
func (k *stubKeySigner) Sign(context.Context, inventory.KeyFingerprint, string, []byte) (out ports.Signature, err error) {
	return out, ports.ErrUnsupported
}
func (k *stubKeySigner) InspectPrivateKeyFingerprint(_ context.Context, kp inventory.KeyPathSpec, _ algebraic.Option[secret.Ref]) (out inventory.KeyFingerprint, err error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.calls++
	if err, ok := k.errBy[kp.String()]; ok {
		return out, err
	}
	if fp, ok := k.byKey[kp.String()]; ok {
		return fp, nil
	}
	return out, ports.ErrNotFound
}

type recordingTightener struct {
	mu      sync.Mutex
	base    ports.PermissionTightener
	targets []string
}

func (r *recordingTightener) TightenOwnerOnly(rootDir pathalg.LocalDir, dest algebraic.Option[pathalg.LocalRootedDest]) error {
	r.mu.Lock()
	label := rootDir.String()
	if d, ok := dest.Get(); ok {
		label += "/" + d.String()
	}
	r.targets = append(r.targets, label)
	r.mu.Unlock()
	if r.base != nil {
		return r.base.TightenOwnerOnly(rootDir, dest)
	}
	return nil
}

type queuedSecretInteraction struct {
	base    *sim.SimInteractionPort
	mu      sync.Mutex
	secrets [][]byte
}

func (q *queuedSecretInteraction) CanInteract() bool { return q.base.CanInteract() }
func (q *queuedSecretInteraction) Confirm(ctx context.Context, req ports.ConfirmRequest) (security.Verdict, error) {
	return q.base.Confirm(ctx, req)
}
func (q *queuedSecretInteraction) PromptApproval(ctx context.Context, env security.ApprovalEnvelope) (ports.ApprovalDecisionResponse, error) {
	return q.base.PromptApproval(ctx, env)
}
func (q *queuedSecretInteraction) PromptText(ctx context.Context, req ports.TextPromptRequest) (string, error) {
	return q.base.PromptText(ctx, req)
}

//xops:syncclosure
//xops:borrowed
func (q *queuedSecretInteraction) PromptSecret(_ context.Context, _ ports.SecretPromptRequest, fn func(box *secret.SecretBox) error) error {
	q.mu.Lock()
	if len(q.secrets) == 0 {
		q.mu.Unlock()
		return ports.ErrInteractionCanceled
	}
	next := q.secrets[0]
	q.secrets = q.secrets[1:]
	q.mu.Unlock()
	return secret.WithBytes(next, func(box *secret.SecretBox) error {
		return fn(box)
	})
}

func TestVaultMaintenance_SixOpsRewrapSyncAndUnsupported(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	h := newMultiStoreHarness(t, inventory.EmptyGraph(), false, false)

	h.ui.SetApprovalPolicy(security.VerdictAllow, nil, false)
	qUI := &queuedSecretInteraction{base: h.ui}
	polAllow, err := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{
		ApprovalThreshold: security.RiskDangerous,
		NoElicitFallback:  gate.NoElicitFallbackDeny,
	})
	if err != nil {
		t.Fatalf("NewGuardrailPolicy: %v", err)
	}
	cluster := sim.NewSimAuditCluster()
	sink, err := cluster.NewSinkFromEntropy(h.rng.Fork())
	if err != nil {
		t.Fatalf("NewSinkFromEntropy: %v", err)
	}
	t.Cleanup(func() { _ = sink.Close() })
	gAllow, err := gate.NewGate(gate.GateConfig{
		Profile: gate.PolicyProfileDirectOperator, Policy: polAllow, AuditSink: sink,
		Interaction: qUI, Clock: h.clk, Entropy: h.rng.Fork(),
	})
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}

	syncer := &stubConfigSyncer{}
	svc, err := credential.NewService(credential.ServiceConfig{
		Gate: gAllow, Vault: h.vAlpha, VaultControlRouter: h.router,
		VaultUnlockConfigSyncer: syncer,
		Store:                   h.store, Interaction: qUI, Clock: h.clk, Entropy: h.rng.Fork(),
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	assertVaultMaintBasicOps(t, ctx, h, svc)
	assertVaultMaintRewrapAndGuards(t, ctx, h, svc, syncer, qUI, polAllow, sink, gAllow)
}

func assertVaultMaintBasicOps(t *testing.T, ctx context.Context, h *multiStoreHarness, svc *credential.Service) {
	t.Helper()
	if err := svc.InitFromBytes(ctx, credential.VaultControlRequest{Store: "alpha"}, []byte("old-pass-01")); err != nil {
		t.Fatalf("InitFromBytes(alpha): %v", err)
	}
	ref, _ := secret.NewRef("alpha", "item-1")
	if err := secret.WithBytes([]byte("secret-payload-1"), func(box *secret.SecretBox) error {
		return h.vAlpha.PutAndVerify(ctx, ref, box)
	}); err != nil {
		t.Fatalf("PutAndVerify: %v", err)
	}
	h.vAlpha.SetMaintenanceArtifacts(3, 2, 1)

	insp, err := svc.InspectVault(ctx, credential.VaultInspectRequest{Store: "alpha"})
	if err != nil || insp.ItemCount() != 1 || insp.OrphanTempFiles() != 3 || insp.StaleReencryptDirs() != 2 || insp.UnlockMode() != ports.VaultUnlockModePassphrase {
		t.Fatalf("InspectVault 异常: rep=%+v err=%v", insp, err)
	}
	reencReq, _ := ports.NewVaultReencryptRequest(ports.VaultReencryptRequestSpec{})
	reencRep, err := svc.ReencryptVaultFromBytes(ctx, credential.VaultReencryptCallRequest{Store: "alpha", Request: reencReq}, []byte("old-pass-01"))
	if err != nil || reencRep.NewGeneration() != reencRep.PreviousGeneration()+1 || reencRep.ReencryptedItems() != 1 {
		t.Fatalf("ReencryptVaultFromBytes 异常: rep=%+v err=%v", reencRep, err)
	}
	backupDir, _ := pathalg.ParseLocalDir("/tmp/xops-vault-backup")
	cloneReq, _ := ports.NewVaultCloneRequest(ports.VaultCloneRequestSpec{DestDir: backupDir})
	if cloneRep, err := svc.CloneVault(ctx, credential.VaultCloneCallRequest{Store: "alpha", Request: cloneReq}); err != nil || cloneRep.CopiedItems() != 1 {
		t.Fatalf("CloneVault 失败: rep=%+v err=%v", cloneRep, err)
	}
	restoreReq, _ := ports.NewVaultRestoreRequest(ports.VaultRestoreRequestSpec{SourceDir: backupDir, Force: true})
	if restoreRep, err := svc.RestoreVault(ctx, credential.VaultRestoreCallRequest{Store: "alpha", Request: restoreReq}); err != nil || restoreRep.RestoredItems() != 1 {
		t.Fatalf("RestoreVault 失败: rep=%+v err=%v", restoreRep, err)
	}
	pruneReq, _ := ports.NewVaultPruneRequest(ports.VaultPruneRequestSpec{})
	if pruneRep, err := svc.PruneVault(ctx, credential.VaultPruneCallRequest{Store: "alpha", Request: pruneReq}); err != nil || pruneRep.RemovedTempFiles() != 3 || pruneRep.RemovedReencryptDirs() != 2 || pruneRep.SkippedActiveLocks() != 1 {
		t.Fatalf("PruneVault 异常: rep=%+v err=%v", pruneRep, err)
	}
}

func assertVaultMaintRewrapAndGuards(
	t *testing.T, ctx context.Context, h *multiStoreHarness, svc *credential.Service,
	syncer *stubConfigSyncer, qUI *queuedSecretInteraction,
	polAllow gate.GuardrailPolicy, sink ports.AuditSink, gAllow *gate.Gate,
) {
	t.Helper()
	keyDir, _ := pathalg.ParseLocalDir("/tmp/xops-keys")
	keyDest, _ := pathalg.ParseLocalRootedDest("alpha.key")
	rewrapToKeyReq, _ := ports.NewVaultRewrapRequest(ports.VaultRewrapRequestSpec{
		TargetUnlockMode: ports.VaultUnlockModeKeyFile,
		NewKeyFileDir:    algebraic.Some(keyDir),
		NewKeyFileDest:   algebraic.Some(keyDest),
	})
	rwRes, err := svc.RewrapVaultFromBytes(ctx, credential.VaultRewrapCallRequest{Store: "alpha", Request: rewrapToKeyReq}, []byte("old-pass-01"), nil)
	if err != nil || !rwRes.ConfigSynced || rwRes.Report.UnlockMode() != ports.VaultUnlockModeKeyFile {
		t.Fatalf("RewrapVault(passphrase->key_file) 异常: res=%+v err=%v", rwRes, err)
	}
	if len(syncer.calls) != 1 || syncer.calls[0].storeName != "alpha" || syncer.calls[0].mode != ports.VaultUnlockModeKeyFile || syncer.calls[0].keyFilePath != "/tmp/xops-keys/alpha.key" {
		t.Fatalf("ConfigSyncer 调用参数不符: %+v", syncer.calls)
	}

	syncer.nextErr = ports.ErrPermissionDenied
	rewrapToPassReq, _ := ports.NewVaultRewrapRequest(ports.VaultRewrapRequestSpec{TargetUnlockMode: ports.VaultUnlockModePassphrase})
	rwFailRes, err := svc.RewrapVaultFromBytes(ctx, credential.VaultRewrapCallRequest{Store: "alpha", Request: rewrapToPassReq}, nil, []byte("new-pass-02"))
	if !errors.Is(err, credential.ErrVaultConfigSyncFailed) || rwFailRes.ConfigSynced {
		t.Fatalf("配置同步失败须返 ErrVaultConfigSyncFailed 且 ConfigSynced=false，实际 res=%+v err=%v", rwFailRes, err)
	}

	syncer.nextErr = nil
	qUI.secrets = [][]byte{[]byte("new-pass-02"), []byte("new-pass-03"), []byte("new-pass-03")}
	pCur, _ := ports.NewSecretPromptRequest(ports.SecretPromptRequestSpec{Title: "cur", Prompt: "current"})
	pNew, _ := ports.NewSecretPromptRequest(ports.SecretPromptRequestSpec{Title: "new", Prompt: "new"})
	pConf, _ := ports.NewSecretPromptRequest(ports.SecretPromptRequestSpec{Title: "conf", Prompt: "confirm"})
	if _, err := svc.RewrapVaultInteractive(ctx, credential.InteractiveVaultRewrapRequest{
		Store: "alpha", Request: rewrapToPassReq,
		CurrentPrompt: algebraic.Some(pCur), NewPrompt: algebraic.Some(pNew), ConfirmNewPrompt: algebraic.Some(pConf),
	}); err != nil {
		t.Fatalf("RewrapVaultInteractive 失败: %v", err)
	}

	unsupportedSvc, _ := credential.NewService(credential.ServiceConfig{
		Gate: gAllow, Vault: h.vAlpha, VaultControl: controlOnlyVault{base: h.vAlpha}, Clock: h.clk, Entropy: h.rng.Fork(),
	})
	if _, err := unsupportedSvc.InspectVault(ctx, credential.VaultInspectRequest{}); !errors.Is(err, ports.ErrUnsupported) {
		t.Fatalf("不支持维护端口应返 ports.ErrUnsupported，实际=%v", err)
	}

	gStrict, _ := gate.NewGate(gate.GateConfig{
		Profile: gate.PolicyProfileStrictAgent, Policy: polAllow, AuditSink: sink, Clock: h.clk, Entropy: h.rng.Fork(),
	})
	strictSvc, _ := credential.NewService(credential.ServiceConfig{
		Gate: gStrict, Vault: h.vAlpha, VaultControl: h.vAlpha, Clock: h.clk, Entropy: h.rng.Fork(),
	})
	pruneReq, _ := ports.NewVaultPruneRequest(ports.VaultPruneRequestSpec{})
	if _, err := strictSvc.PruneVault(ctx, credential.VaultPruneCallRequest{
		Request: pruneReq, Risk: algebraic.Some(security.RiskSafe),
	}); err == nil {
		t.Fatalf("PruneVault 不应允许以 RiskSafe 绕过 RiskDangerous 审批阈值")
	}
}

func TestDoctorFix_DryRunAndFourWhitelistClasses(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	passRef1, _ := secret.NewRef("alpha", "key-pass-1")
	passRef2, _ := secret.NewRef("alpha", "key-pass-2")
	passRef3, _ := secret.NewRef("alpha", "key-pass-3")
	kp1, _ := inventory.ParseKeyPathSpec("~/.ssh/id_drift")
	kp2, _ := inventory.ParseKeyPathSpec("~/.ssh/id_missing")
	kp3, _ := inventory.ParseKeyPathSpec("~/.ssh/id_locked")
	staleFP := inventory.KeyFingerprintFromSHA256([32]byte{1, 1, 1})
	realFP1 := inventory.KeyFingerprintFromSHA256([32]byte{2, 2, 2})
	realFP2 := inventory.KeyFingerprintFromSHA256([32]byte{3, 3, 3})
	lockedFP := inventory.KeyFingerprintFromSHA256([32]byte{4, 4, 4})

	pb1, _ := inventory.NewKeyPassphraseBinding(passRef1, staleFP)
	pb3, _ := inventory.NewKeyPassphraseBinding(passRef3, lockedFP)
	auth1, _ := inventory.NewAuthPrivateKey(algebraic.NewNonEmpty(kp1), algebraic.Some(pb1), nil)
	auth2, _ := inventory.NewAuthPrivateKey(algebraic.NewNonEmpty(kp2), algebraic.None[inventory.KeyPassphraseBinding](), nil)
	auth3, _ := inventory.NewAuthPrivateKey(algebraic.NewNonEmpty(kp3), algebraic.Some(pb3), nil)
	userOps, _ := option.ParseUsername("ops")
	id1, _ := inventory.ParseIdentityID("id-drift")
	id2, _ := inventory.ParseIdentityID("id-missing")
	id3, _ := inventory.ParseIdentityID("id-locked")
	ident1, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: id1, User: userOps, Auth: auth1})
	ident2, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: id2, User: userOps, Auth: auth2})
	ident3, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: id3, User: userOps, Auth: auth3})
	g0, err := inventory.NewGraph(inventory.GraphSpec{
		Identities: []inventory.Identity{ident1, ident2, ident3}, KnownStores: []string{"alpha"},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}

	h := newMultiStoreHarness(t, g0, true, false)
	h.vAlpha.SetMaintenanceArtifacts(2, 1, 1)
	simFS, homeDir, cfgDest, vaultDir, runDir := setupDoctorFixSimFS(h.clk)
	tightener := &recordingTightener{base: simFS}

	reconcileCalls := 0
	opID, _ := security.NewOperationIDFrom(h.rng)
	reconcileFn := func(context.Context) (ports.CrashReconcileReport, error) {
		reconcileCalls++
		return ports.NewCrashReconcileReport(ports.CrashReconcileReportSpec{
			ScannedLocks: 2, LiveLocksSkipped: 1, DeadLocksClaimed: 1, AbortedOperations: []security.OperationID{opID},
		})
	}
	signer := &stubKeySigner{
		byKey: map[string]inventory.KeyFingerprint{kp1.String(): realFP1, kp2.String(): realFP2},
		errBy: map[string]error{kp3.String(): ports.ErrVaultLocked},
	}

	svc, err := credential.NewService(credential.ServiceConfig{
		Gate: h.gate, Vault: h.vAlpha, VaultControlRouter: h.router,
		Store: h.store, Clock: h.clk, Entropy: h.rng.Fork(), KnownStores: []string{"alpha"},
		ScopedFS: simFS, PermissionTightener: tightener, KeySigner: signer, AuditReconcile: reconcileFn,
		HomeDir: algebraic.Some(homeDir), ConfigFile: algebraic.Some(cfgDest),
		VaultDirs: []credential.VaultDirSpec{{StoreName: "alpha", Dir: vaultDir}},
		RunDir:    algebraic.Some(runDir),
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	snapBefore := assertDoctorReadOnlyAndDryRun(t, ctx, h, svc, tightener, signer, &reconcileCalls, id2, passRef2)
	assertDoctorFixApplied(t, ctx, h, svc, tightener, &reconcileCalls, snapBefore, id1, id2, id3, passRef2, realFP1, realFP2, lockedFP)
}

func setupDoctorFixSimFS(clk *sim.SimClock) (*sim.SimScopedRootFS, pathalg.LocalDir, pathalg.LocalRootedDest, pathalg.LocalDir, pathalg.LocalDir) {
	simFS := sim.NewSimScopedRootFS(clk)
	homeDir, _ := pathalg.ParseLocalDir("/home/ops/.xops")
	cfgDest, _ := pathalg.ParseLocalRootedDest("config.yaml")
	vaultDir, _ := pathalg.ParseLocalDir("/home/ops/.xops/vault")
	runDir, _ := pathalg.ParseLocalDir("/home/ops/.xops/run")
	_ = simFS.EnsureRoot(homeDir, 0o755)
	_ = simFS.EnsureRoot(vaultDir, 0o755)
	_ = simFS.WithRoot(homeDir, func(root ports.RootHandle) error {
		return root.AtomicReplace(cfgDest, 0o644, func(w io.Writer) error {
			_, wErr := w.Write([]byte("version: 2\n"))
			return wErr
		})
	})
	_ = simFS.WithRoot(vaultDir, func(root ports.RootHandle) error {
		metaDest, _ := pathalg.ParseLocalRootedDest("vault.meta.json")
		linkDest, _ := pathalg.ParseLocalRootedDest("evil-link")
		_ = root.AtomicReplace(metaDest, 0o644, func(w io.Writer) error {
			_, wErr := w.Write([]byte("{}"))
			return wErr
		})
		return root.CreateSymlink(linkDest, "/etc/passwd")
	})
	return simFS, homeDir, cfgDest, vaultDir, runDir
}

func assertDoctorReadOnlyAndDryRun(
	t *testing.T, ctx context.Context, h *multiStoreHarness, svc *credential.Service,
	tightener *recordingTightener, signer *stubKeySigner, reconcileCalls *int,
	id2 inventory.IdentityID, passRef2 secret.Ref,
) ports.InventorySnapshot {
	t.Helper()
	snapBefore, _ := h.store.Load(ctx)
	if _, err := svc.Doctor(ctx, credential.DoctorRequest{SkipSecretProbe: true}); err != nil {
		t.Fatalf("Doctor: %v", err)
	}
	if len(tightener.targets) != 0 || *reconcileCalls != 0 || signer.calls != 0 {
		t.Fatalf("只读 Doctor 不应触发任何写修复副作用")
	}
	dryRep, err := svc.DoctorFix(ctx, credential.DoctorFixRequest{
		DryRun:                  true,
		KeyFingerprintBackfills: []credential.KeyFingerprintBackfillTarget{{IdentityID: id2, PassphraseRef: passRef2}},
	})
	if err != nil || !dryRep.DryRun || dryRep.AppliedCount != 0 || dryRep.PlannedCount < 5 {
		t.Fatalf("DryRun 报告异常: rep=%+v err=%v", dryRep, err)
	}
	if len(tightener.targets) != 0 || *reconcileCalls != 0 {
		t.Fatalf("DryRun 不应调用 Tightener 或 AuditReconcile")
	}
	if snapAfterDry, _ := h.store.Load(ctx); !snapAfterDry.Revision().Equal(snapBefore.Revision()) {
		t.Fatalf("DryRun 不应提交 InventoryStore CAS")
	}
	return snapBefore
}

func assertDoctorFixApplied(
	t *testing.T, ctx context.Context, h *multiStoreHarness, svc *credential.Service,
	tightener *recordingTightener, reconcileCalls *int, snapBefore ports.InventorySnapshot,
	id1, id2, id3 inventory.IdentityID, passRef2 secret.Ref,
	realFP1, realFP2, lockedFP inventory.KeyFingerprint,
) {
	t.Helper()
	tid, _ := security.NewTraceIDFrom(h.rng)
	oid, _ := security.NewOperationIDFrom(h.rng)
	stream, _ := events.NewOperationStream(events.OperationStreamConfig{TraceID: tid, OperationID: oid, OperationBuffer: 16})
	fixRep, err := svc.DoctorFix(ctx, credential.DoctorFixRequest{
		KeyFingerprintBackfills: []credential.KeyFingerprintBackfillTarget{{IdentityID: id2, PassphraseRef: passRef2}},
		OperationStream:         stream,
	})
	if err != nil || fixRep.FailedCount != 0 || fixRep.AppliedCount < 5 || *reconcileCalls != 1 {
		t.Fatalf("DoctorFix 执行异常: rep=%+v err=%v reconcileCalls=%d", fixRep, err, *reconcileCalls)
	}
	if slices.Contains(tightener.targets, "/home/ops/.xops/vault/evil-link") {
		t.Fatalf("Tightener 不应跟随或收敛符号链接: %v", tightener.targets)
	}
	if pRep, ok := fixRep.PruneReports["alpha"]; !ok || pRep.RemovedTempFiles() != 2 || pRep.SkippedActiveLocks() != 1 {
		t.Fatalf("VaultPrune 报告异常: %+v", fixRep.PruneReports)
	}
	if !fixRep.NewRevision.IsSome() || len(fixRep.UpdatedIdentities) != 2 {
		t.Fatalf("KeyFingerprint 单次 CAS 更新结果异常: %+v", fixRep)
	}
	assertBackfilledFingerprints(t, ctx, h.store, id1, id2, id3, realFP1, realFP2, lockedFP)
	assertDoctorFixStreamLifecycle(t, ctx, stream)
	if _, err := svc.DoctorFix(ctx, credential.DoctorFixRequest{
		Classes:          []credential.DoctorFixClass{credential.DoctorFixClassKeyFingerprint},
		ExpectedRevision: algebraic.Some(snapBefore.Revision()),
	}); !errors.Is(err, ports.ErrRevisionConflict) {
		t.Fatalf("过期 ExpectedRevision 期望 ErrRevisionConflict，实际=%v", err)
	}
	_ = fs.FileMode(0o600)
	_ = time.Second
	if cls, err := credential.ParseDoctorFixClass("permissions"); err != nil || cls != credential.DoctorFixClassPermissions {
		t.Fatalf("ParseDoctorFixClass 失败: %v %v", cls, err)
	}
}

func assertBackfilledFingerprints(
	t *testing.T, ctx context.Context, store ports.InventoryStore,
	id1, id2, id3 inventory.IdentityID, realFP1, realFP2, lockedFP inventory.KeyFingerprint,
) {
	t.Helper()
	wantByID := map[inventory.IdentityID]inventory.KeyFingerprint{id1: realFP1, id2: realFP2, id3: lockedFP}
	snap, _ := store.Load(ctx)
	for _, ident := range snap.Graph().Identities() {
		pk, ok := ident.Auth().(*inventory.AuthPrivateKey)
		if !ok {
			t.Fatalf("期望 AuthPrivateKey")
		}
		pb, hasPB := pk.Passphrase().Get()
		if wantFP, exists := wantByID[ident.ID()]; exists && (!hasPB || !pb.KeyFingerprint().Equal(wantFP)) {
			t.Fatalf("身份 %s 指纹不符: hasPB=%v got=%v want=%v", ident.ID(), hasPB, pb.KeyFingerprint(), wantFP)
		}
	}
}

func assertDoctorFixStreamLifecycle(t *testing.T, ctx context.Context, stream *events.OperationStream) {
	t.Helper()
	var started, completed int
	for ev, evErr := range stream.All(ctx) {
		if evErr != nil {
			t.Fatalf("stream.All: %v", evErr)
		}
		if ev.Kind() == events.EventKindOperationStarted {
			started++
		}
		if ev.Kind() == events.EventKindOperationCompleted {
			completed++
		}
	}
	if started != 1 || completed != 1 {
		t.Fatalf("DoctorFix 生命周期事件异常: started=%d completed=%d", started, completed)
	}
}
