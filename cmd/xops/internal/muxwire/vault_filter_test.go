package muxwire_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/cmd/xops/internal/muxwire"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/entry/muxdaemon"
	"github.com/wentf9/xops-cli/internal/host/sys"
)

type stubInteraction struct {
	canInteract bool
}

func (s stubInteraction) CanInteract() bool { return s.canInteract }
func (s stubInteraction) Confirm(context.Context, ports.ConfirmRequest) (security.Verdict, error) {
	return security.VerdictDeny, ports.ErrInteractionUnavailable
}
func (s stubInteraction) PromptApproval(context.Context, security.ApprovalEnvelope) (ports.ApprovalDecisionResponse, error) {
	var zero ports.ApprovalDecisionResponse
	return zero, ports.ErrInteractionUnavailable
}

//xops:syncclosure
//xops:borrowed
func (s stubInteraction) PromptSecret(context.Context, ports.SecretPromptRequest, func(*secret.SecretBox) error) error {
	return ports.ErrInteractionUnavailable
}
func (s stubInteraction) PromptText(context.Context, ports.TextPromptRequest) (string, error) {
	return "", ports.ErrInteractionUnavailable
}

type noopAuditSink struct {
	procID ports.ProcessInstanceID
}

func (n noopAuditSink) ProcessInstanceID() ports.ProcessInstanceID                 { return n.procID }
func (n noopAuditSink) StageOperation(context.Context, security.OperationID) error { return nil }
func (n noopAuditSink) UnstageOperation(context.Context, security.OperationID) error {
	return nil
}
func (n noopAuditSink) Record(context.Context, ports.AuditEntry) error { return nil }
func (n noopAuditSink) Close() error                                   { return nil }
func (n noopAuditSink) ReconcileCrashedAudits(context.Context, time.Time) (ports.CrashReconcileReport, error) {
	return ports.NewCrashReconcileReport(ports.CrashReconcileReportSpec{})
}

type memInvStore struct {
	graph inventory.Graph
}

func (m memInvStore) Load(context.Context) (ports.InventorySnapshot, error) {
	rev, err := ports.ParseRevision("rev-1")
	if err != nil {
		var zero ports.InventorySnapshot
		return zero, err
	}
	return ports.NewInventorySnapshot(rev, m.graph)
}
func (m memInvStore) CommitCAS(context.Context, ports.Revision, inventory.Graph) (ports.DurabilityOutcome, error) {
	var zero ports.DurabilityOutcome
	return zero, ports.ErrUnsupported
}

func resolveGraphTarget(t *testing.T, g inventory.Graph, target string) engine.ResolvedTarget {
	t.Helper()
	ctx := context.Background()
	entropy := sys.NewCryptoEntropy()
	pid, err := ports.NewProcessInstanceIDFrom(entropy)
	if err != nil {
		t.Fatalf("NewProcessInstanceIDFrom: %v", err)
	}
	sink := noopAuditSink{procID: pid}
	homeDir, err := pathalg.ParseLocalDir(t.TempDir())
	if err != nil {
		t.Fatalf("ParseLocalDir: %v", err)
	}
	eng, err := engine.New(engine.Config{
		Profile:        engine.PolicyProfileDirectOperator,
		Guardrail:      engine.DefaultGuardrailConfig(),
		Clock:          sys.NewSystemClock(),
		Entropy:        entropy,
		AuditSink:      sink,
		Reconciler:     sink,
		ScopedFS:       osfs.NewScopedRootFS(),
		HomeDir:        algebraic.Some(homeDir),
		InventoryStore: memInvStore{graph: g},
	})
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	defer func() { _ = eng.Close(ctx) }()
	res, err := eng.ResolveTarget(ctx, engine.ResolveTargetRequest{Target: target})
	if err != nil {
		t.Fatalf("ResolveTarget(%q): %v", target, err)
	}
	return res
}

func mustRef(t *testing.T, raw string) secret.Ref {
	t.Helper()
	ref, err := secret.ParseRef(raw)
	if err != nil {
		t.Fatalf("ParseRef(%q): %v", raw, err)
	}
	return ref
}

type graphEntry struct {
	host  inventory.Host
	ident inventory.Identity
	node  inventory.Node
}

func mustGraphEntry(t *testing.T, id, hostAddr string, auth inventory.AuthMethod, jump string, privRef algebraic.Option[secret.Ref]) graphEntry {
	t.Helper()
	hid, err := inventory.ParseHostID("h-" + id)
	if err != nil {
		t.Fatalf("ParseHostID: %v", err)
	}
	ep, err := netaddr.ParseEndpoint(hostAddr + ":22")
	if err != nil {
		t.Fatalf("ParseEndpoint(%q): %v", hostAddr, err)
	}
	h, err := inventory.NewHost(inventory.HostSpec{ID: hid, Endpoint: ep})
	if err != nil {
		t.Fatalf("NewHost: %v", err)
	}
	iid, err := inventory.ParseIdentityID("id-" + id)
	if err != nil {
		t.Fatalf("ParseIdentityID: %v", err)
	}
	user, err := option.ParseUsername("ops")
	if err != nil {
		t.Fatalf("ParseUsername: %v", err)
	}
	ident, err := inventory.NewIdentity(inventory.IdentitySpec{ID: iid, User: user, Auth: auth})
	if err != nil {
		t.Fatalf("NewIdentity: %v", err)
	}
	nid, err := inventory.ParseNodeID(id)
	if err != nil {
		t.Fatalf("ParseNodeID(%q): %v", id, err)
	}
	var proxy option.ProxyRoute = option.NewProxyUnset()
	if jump != "" {
		proxy, err = option.ParseProxyJump(jump)
		if err != nil {
			t.Fatalf("ParseProxyJump(%q): %v", jump, err)
		}
	}
	var privOpt algebraic.Option[inventory.PrivilegePolicy]
	if privRef.IsSome() {
		pp, pErr := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
		if pErr != nil {
			t.Fatalf("NewPrivilegePolicy: %v", pErr)
		}
		privOpt = algebraic.Some(pp)
	}
	node, err := inventory.NewNode(inventory.NodeSpec{
		ID:                   nid,
		HostRef:              hid,
		IdentityRef:          algebraic.Some(iid),
		Proxy:                proxy,
		Options:              option.UnsetOptionLayer(),
		Privilege:            privOpt,
		PrivilegePasswordRef: privRef,
		Origin:               inventory.NewOriginManaged(),
	})
	if err != nil {
		t.Fatalf("NewNode(%q): %v", id, err)
	}
	return graphEntry{host: h, ident: ident, node: node}
}

func mustGraphFromEntries(t *testing.T, entries ...graphEntry) inventory.Graph {
	t.Helper()
	hosts := make([]inventory.Host, 0, len(entries))
	idents := make([]inventory.Identity, 0, len(entries))
	nodes := make([]inventory.Node, 0, len(entries))
	for _, e := range entries {
		hosts = append(hosts, e.host)
		idents = append(idents, e.ident)
		nodes = append(nodes, e.node)
	}
	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts:      hosts,
		Identities: idents,
		Nodes:      nodes,
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	return g
}

// TestCollectReferencedVaultStores_AllAuthVariantsAndZeroRef 验证 CollectReferencedVaultStores：
//   - 零值无效 ResolvedTarget 返回 nil；
//   - 仅使用 AuthAgent 且无提权口令引用的节点返回 nil；
//   - 跨跳板链覆盖 AuthPassword、AuthPrivateKey PassphraseRef、AuthKeyboardInteractive（RuleTOTP + RuleSecretRef）、
//     AuthComposite 及 PrivilegePasswordRef，去重并按字典序返回。
func TestCollectReferencedVaultStores_AllAuthVariantsAndZeroRef(t *testing.T) {
	defer goleak.VerifyNone(t)

	var zeroResolved engine.ResolvedTarget
	if got := muxwire.CollectReferencedVaultStores(zeroResolved); len(got) != 0 {
		t.Fatalf("零值 ResolvedTarget 期望 nil，实际=%v", got)
	}

	// 1. 0 引用节点（AuthAgent）
	agentAuth, err := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	if err != nil {
		t.Fatalf("NewAuthAgent: %v", err)
	}
	gAgent := mustGraphFromEntries(t, mustGraphEntry(t, "agent-only", "10.0.0.1", agentAuth, "", algebraic.None[secret.Ref]()))
	resAgent := resolveGraphTarget(t, gAgent, "agent-only")
	if got := muxwire.CollectReferencedVaultStores(resAgent); len(got) != 0 {
		t.Fatalf("零引用节点期望 nil，实际=%v", got)
	}

	// 2. 多跳 + 复合认证 + 提权凭据引用
	keyPath, err := inventory.ParseKeyPathSpec("/tmp/test_id_ed25519")
	if err != nil {
		t.Fatalf("ParseKeyPathSpec: %v", err)
	}
	fp, err := inventory.ParseKeyFingerprint("SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU")
	if err != nil {
		t.Fatalf("ParseKeyFingerprint: %v", err)
	}
	pb, err := inventory.NewKeyPassphraseBinding(mustRef(t, "keyvault/jump_pass"), fp)
	if err != nil {
		t.Fatalf("NewKeyPassphraseBinding: %v", err)
	}
	jumpAuth, err := inventory.NewAuthPrivateKey(algebraic.NewNonEmpty(keyPath), algebraic.Some(pb), nil)
	if err != nil {
		t.Fatalf("NewAuthPrivateKey: %v", err)
	}
	jumpEntry := mustGraphEntry(t, "bastion", "10.0.0.2", jumpAuth, "", algebraic.None[secret.Ref]())

	pwAuth, err := inventory.NewAuthPassword(mustRef(t, "offline/target_pw"))
	if err != nil {
		t.Fatalf("NewAuthPassword: %v", err)
	}
	rTOTP, err := inventory.NewRuleTOTP(inventory.ChallengeRuleMeta{Name: "otp", PromptPattern: "OTP:"}, mustRef(t, "totpvault/seed"))
	if err != nil {
		t.Fatalf("NewRuleTOTP: %v", err)
	}
	rSec, err := inventory.NewRuleSecretRef(inventory.ChallengeRuleMeta{Name: "token", PromptPattern: "Token:"}, mustRef(t, "offline/dup_secret"))
	if err != nil {
		t.Fatalf("NewRuleSecretRef: %v", err)
	}
	kiAuth, err := inventory.NewAuthKeyboardInteractive(algebraic.NewNonEmpty[inventory.ChallengeRule](rTOTP, rSec))
	if err != nil {
		t.Fatalf("NewAuthKeyboardInteractive: %v", err)
	}
	compAuth, err := inventory.NewAuthComposite(algebraic.NewNonEmpty[inventory.AuthMethod](pwAuth, kiAuth, agentAuth))
	if err != nil {
		t.Fatalf("NewAuthComposite: %v", err)
	}
	targetEntry := mustGraphEntry(t, "app-prod", "10.0.0.3", compAuth, "bastion", algebraic.Some(mustRef(t, "sudo_store/root_pw")))

	gMulti := mustGraphFromEntries(t, jumpEntry, targetEntry)
	resMulti := resolveGraphTarget(t, gMulti, "app-prod")
	gotStores := muxwire.CollectReferencedVaultStores(resMulti)
	wantStores := []string{"keyvault", "offline", "sudo_store", "totpvault"}
	if !slices.Equal(gotStores, wantStores) {
		t.Fatalf("CollectReferencedVaultStores 失配: got=%v want=%v", gotStores, wantStores)
	}
}

type fakeInteractiveVaultEngine struct {
	resolved       engine.ResolvedTarget
	controlled     []string
	statuses       map[string]ports.VaultStatus
	statusErrs     map[string]error
	unlockErrs     map[string]error
	statusCalls    []string
	unlockCalls    []string
	unlockOnValid  bool
	lastResolveReq engine.ResolveTargetRequest
}

func (f *fakeInteractiveVaultEngine) ResolveTarget(_ context.Context, req engine.ResolveTargetRequest) (engine.ResolvedTarget, error) {
	f.lastResolveReq = req
	return f.resolved, nil
}
func (f *fakeInteractiveVaultEngine) ControlledStores() []string {
	return slices.Clone(f.controlled)
}
func (f *fakeInteractiveVaultEngine) VaultStatus(_ context.Context, req engine.VaultOpRequest) (engine.VaultStatus, error) {
	f.statusCalls = append(f.statusCalls, req.Store)
	if err, ok := f.statusErrs[req.Store]; ok && err != nil {
		var zero engine.VaultStatus
		return zero, err
	}
	if st, ok := f.statuses[req.Store]; ok {
		return st, nil
	}
	var zero engine.VaultStatus
	return zero, ports.ErrNotFound
}
func (f *fakeInteractiveVaultEngine) VaultUnlockInteractive(_ context.Context, req engine.InteractiveVaultOpRequest) error {
	f.unlockCalls = append(f.unlockCalls, req.Store)
	if err, ok := f.unlockErrs[req.Store]; ok && err != nil {
		return err
	}
	if f.unlockOnValid {
		unlocked, _ := ports.NewVaultStatus(ports.VaultStatusSpec{State: ports.VaultStateUnlocked})
		f.statuses[req.Store] = unlocked
	}
	return nil
}

func resolvedForSingleStore(t *testing.T, storeName string) engine.ResolvedTarget {
	t.Helper()
	var auth inventory.AuthMethod
	var err error
	if storeName == "" {
		auth, err = inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	} else {
		auth, err = inventory.NewAuthPassword(mustRef(t, storeName+"/pw"))
	}
	if err != nil {
		t.Fatalf("build auth(%q): %v", storeName, err)
	}
	g := mustGraphFromEntries(t, mustGraphEntry(t, "node1", "10.0.0.10", auth, "", algebraic.None[secret.Ref]()))
	return resolveGraphTarget(t, g, "node1")
}

// TestUnlockInteractiveVaults_ScopedRoutingAndErrorPropagation 验证 UnlockInteractiveVaults 全矩阵：
//  1. 0 引用主机 -> 0 次 VaultStatus / 0 次交互提示；
//  2. os_keychain 默认（requireExplicitStore=true）：引用 os_keychain 或未注册别名均 0 提示，显式引用 offline 解锁 offline；
//  3. 多离线库无主默认（controlled=[offline,secondary], requireExplicitStore=false）：
//     引用 secondary 仅解锁 secondary；引用未注册别名在 Store:"" 失败后回退解锁 offline（非死代码且不触碰 secondary）；
//  4. 默认路由别名（Store:"" 成功返回 Locked）直接解锁 ""；
//  5. 交互取消（ErrInteractionCanceled）与口令错误（ErrAuthFailed）立即向上传播，绝不吞并或重复提示。
func TestUnlockInteractiveVaults_ScopedRoutingAndErrorPropagation(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	lockedSt, err := ports.NewVaultStatus(ports.VaultStatusSpec{
		State:      ports.VaultStateLocked,
		UnlockMode: algebraic.Some(ports.VaultUnlockModePassphrase),
	})
	if err != nil {
		t.Fatalf("NewVaultStatus(locked): %v", err)
	}
	spec := muxdaemon.HandshakeSpec{
		Version:           muxdaemon.HandshakeVersion,
		TargetSpec:        "node1",
		InteractiveDetach: true,
	}
	inter := stubInteraction{canInteract: true}

	t.Run("ZeroRefHostPromptsZero", func(t *testing.T) {
		assertUnlockZeroRefHost(t, ctx, inter, spec, lockedSt)
	})
	t.Run("OSKeychainDefaultSkipsKeychainAndAliasUnlocksExplicitOffline", func(t *testing.T) {
		assertUnlockOSKeychainDefault(t, ctx, inter, spec, lockedSt)
	})
	t.Run("MultiStoreWithoutDefaultAndAliasFallback", func(t *testing.T) {
		assertUnlockMultiStoreWithoutDefault(t, ctx, inter, spec, lockedSt)
	})
	t.Run("DefaultRoutedAliasUnlocksDefaultStoreDirectly", func(t *testing.T) {
		assertUnlockDefaultRoutedAlias(t, ctx, inter, spec, lockedSt)
	})
	t.Run("PropagatesCancelAndAuthErrorsWithoutReprompt", func(t *testing.T) {
		assertUnlockPropagatesErrors(t, ctx, inter, spec, lockedSt)
	})
}

func assertUnlockZeroRefHost(t *testing.T, ctx context.Context, inter stubInteraction, spec muxdaemon.HandshakeSpec, lockedSt ports.VaultStatus) {
	t.Helper()
	eng := &fakeInteractiveVaultEngine{
		resolved:   resolvedForSingleStore(t, ""),
		controlled: []string{"offline"},
		statuses:   map[string]ports.VaultStatus{"offline": lockedSt},
	}
	if err := muxwire.UnlockInteractiveVaults(ctx, eng, inter, spec, []string{"offline", "os_keychain"}, false); err != nil {
		t.Fatalf("零引用主机解锁失败: %v", err)
	}
	if len(eng.statusCalls) != 0 || len(eng.unlockCalls) != 0 {
		t.Fatalf("零引用主机严禁查询或提示: status=%v unlock=%v", eng.statusCalls, eng.unlockCalls)
	}
}

func assertUnlockOSKeychainDefault(t *testing.T, ctx context.Context, inter stubInteraction, spec muxdaemon.HandshakeSpec, lockedSt ports.VaultStatus) {
	t.Helper()
	known := []string{"offline", "os_keychain"}

	engKC := &fakeInteractiveVaultEngine{
		resolved:   resolvedForSingleStore(t, "os_keychain"),
		controlled: []string{"offline"},
		statuses:   map[string]ports.VaultStatus{"offline": lockedSt},
	}
	if err := muxwire.UnlockInteractiveVaults(ctx, engKC, inter, spec, known, true); err != nil {
		t.Fatalf("os_keychain 引用不应报错: %v", err)
	}
	if len(engKC.statusCalls) != 0 || len(engKC.unlockCalls) != 0 {
		t.Fatalf("os_keychain 应零查询零提示: status=%v unlock=%v", engKC.statusCalls, engKC.unlockCalls)
	}

	engAlias := &fakeInteractiveVaultEngine{
		resolved:   resolvedForSingleStore(t, "default"),
		controlled: []string{"offline"},
		statuses:   map[string]ports.VaultStatus{"offline": lockedSt},
		statusErrs: map[string]error{"": engine.ErrInvalidRequest},
	}
	if err := muxwire.UnlockInteractiveVaults(ctx, engAlias, inter, spec, known, true); err != nil {
		t.Fatalf("requireExplicitStore=true 下别名不应报错: %v", err)
	}
	if len(engAlias.unlockCalls) != 0 {
		t.Fatalf("默认 os_keychain 时别名严禁误解锁 offline: unlock=%v", engAlias.unlockCalls)
	}

	engOff := &fakeInteractiveVaultEngine{
		resolved:   resolvedForSingleStore(t, "offline"),
		controlled: []string{"offline"},
		statuses:   map[string]ports.VaultStatus{"offline": lockedSt},
	}
	if err := muxwire.UnlockInteractiveVaults(ctx, engOff, inter, spec, known, true); err != nil {
		t.Fatalf("显式引用 offline 解锁失败: %v", err)
	}
	if !slices.Equal(engOff.unlockCalls, []string{"offline"}) {
		t.Fatalf("期望仅解锁 offline，实际=%v", engOff.unlockCalls)
	}
}

func assertUnlockMultiStoreWithoutDefault(t *testing.T, ctx context.Context, inter stubInteraction, spec muxdaemon.HandshakeSpec, lockedSt ports.VaultStatus) {
	t.Helper()
	known := []string{"offline", "secondary"}

	engSec := &fakeInteractiveVaultEngine{
		resolved:   resolvedForSingleStore(t, "secondary"),
		controlled: []string{"offline", "secondary"},
		statuses:   map[string]ports.VaultStatus{"offline": lockedSt, "secondary": lockedSt},
		statusErrs: map[string]error{"": engine.ErrInvalidRequest},
	}
	if err := muxwire.UnlockInteractiveVaults(ctx, engSec, inter, spec, known, false); err != nil {
		t.Fatalf("引用 secondary 失败: %v", err)
	}
	if !slices.Equal(engSec.unlockCalls, []string{"secondary"}) {
		t.Fatalf("期望仅解锁 secondary，实际=%v", engSec.unlockCalls)
	}

	engAlias := &fakeInteractiveVaultEngine{
		resolved:   resolvedForSingleStore(t, "legacy_alias"),
		controlled: []string{"offline", "secondary"},
		statuses:   map[string]ports.VaultStatus{"offline": lockedSt, "secondary": lockedSt},
		statusErrs: map[string]error{"": engine.ErrInvalidRequest},
	}
	if err := muxwire.UnlockInteractiveVaults(ctx, engAlias, inter, spec, known, false); err != nil {
		t.Fatalf("多库别名回退 offline 失败: %v", err)
	}
	if !slices.Equal(engAlias.unlockCalls, []string{"offline"}) {
		t.Fatalf("多库别名期望回退解锁 offline，实际=%v", engAlias.unlockCalls)
	}
}

func assertUnlockDefaultRoutedAlias(t *testing.T, ctx context.Context, inter stubInteraction, spec muxdaemon.HandshakeSpec, lockedSt ports.VaultStatus) {
	t.Helper()
	eng := &fakeInteractiveVaultEngine{
		resolved:   resolvedForSingleStore(t, "default"),
		controlled: []string{"offline"},
		statuses:   map[string]ports.VaultStatus{"": lockedSt, "offline": lockedSt},
	}
	if err := muxwire.UnlockInteractiveVaults(ctx, eng, inter, spec, []string{"offline", "os_keychain"}, false); err != nil {
		t.Fatalf("默认路由别名解锁失败: %v", err)
	}
	if !slices.Equal(eng.unlockCalls, []string{""}) {
		t.Fatalf("默认路由别名期望直接解锁默认受控库 \"\"，实际=%v", eng.unlockCalls)
	}
}

func assertUnlockPropagatesErrors(t *testing.T, ctx context.Context, inter stubInteraction, spec muxdaemon.HandshakeSpec, lockedSt ports.VaultStatus) {
	t.Helper()
	for _, tc := range []struct {
		name     string
		refStore string
		errStore string
		wantErr  error
	}{
		{"explicit_cancel", "offline", "offline", ports.ErrInteractionCanceled},
		{"explicit_auth_failed", "offline", "offline", ports.ErrAuthFailed},
		{"default_alias_cancel", "default", "", ports.ErrInteractionCanceled},
		{"default_alias_auth_failed", "default", "", ports.ErrAuthFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			eng := &fakeInteractiveVaultEngine{
				resolved:   resolvedForSingleStore(t, tc.refStore),
				controlled: []string{"offline", "secondary"},
				statuses:   map[string]ports.VaultStatus{"": lockedSt, "offline": lockedSt, "secondary": lockedSt},
				unlockErrs: map[string]error{tc.errStore: tc.wantErr},
			}
			gotErr := muxwire.UnlockInteractiveVaults(ctx, eng, inter, spec, []string{"offline", "secondary"}, false)
			if !errors.Is(gotErr, tc.wantErr) {
				t.Fatalf("期望立即传播 %v，实际=%v", tc.wantErr, gotErr)
			}
			if len(eng.unlockCalls) != 1 {
				t.Fatalf("失败后严禁继续或重复提示，实际 unlockCalls=%v", eng.unlockCalls)
			}
		})
	}
}

func mustAdHocRuleEngine(t *testing.T) (*engine.Engine, inventory.ProfileID) {
	t.Helper()
	identID, _ := inventory.ParseIdentityID("id-adhoc-pw")
	user, _ := option.ParseUsername("adhocops")
	pwAuth, _ := inventory.NewAuthPassword(mustRef(t, "adhocstore/login_pw"))
	ident, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: identID, User: user, Auth: pwAuth})
	profID, _ := inventory.ParseProfileID("prof-adhoc-10")
	prof, _ := inventory.NewProfile(inventory.ProfileSpec{ID: profID, IdentityRef: algebraic.Some(identID)})
	g, err := inventory.NewGraph(inventory.GraphSpec{
		Identities: []inventory.Identity{ident}, Profiles: []inventory.Profile{prof}, KnownStores: []string{"adhocstore"},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	cidr, _ := netaddr.ParseIPPrefix("10.99.0.0/16")
	rule, _ := inventory.NewAdHocRule(inventory.AdHocRuleSpec{
		Name: "corp-10", CIDRs: []netaddr.IPPrefix{cidr}, Profile: profID,
	})
	ruleSet, _ := inventory.NewAdHocRuleSet([]inventory.AdHocRule{rule})
	entropy := sys.NewCryptoEntropy()
	pid, _ := ports.NewProcessInstanceIDFrom(entropy)
	sink := noopAuditSink{procID: pid}
	homeDir, _ := pathalg.ParseLocalDir(t.TempDir())
	eng, err := engine.New(engine.Config{
		Profile: engine.PolicyProfileDirectOperator, Guardrail: engine.DefaultGuardrailConfig(),
		Clock: sys.NewSystemClock(), Entropy: entropy, AuditSink: sink, Reconciler: sink,
		ScopedFS: osfs.NewScopedRootFS(), HomeDir: algebraic.Some(homeDir),
		InventoryStore: memInvStore{graph: g}, AllowAdHocRules: true, AdHocRules: ruleSet,
	})
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	return eng, profID
}

// TestResolveAndCollectVaultStores_AllowsAdHocRules 验证 muxwire 后台拉起目标解析正向置位 AllowAdHocRules: true（ADR-021 R-B4），
// 能够命中顶层只读 adhoc_rules -> Profile -> Password Identity 并完整收集其引用的凭据库名称。
func TestResolveAndCollectVaultStores_AllowsAdHocRules(t *testing.T) {
	defer goleak.VerifyNone(t)

	ctx := context.Background()
	eng, profID := mustAdHocRuleEngine(t)
	defer func() { _ = eng.Close(ctx) }()

	resolved, err := eng.ResolveTarget(ctx, engine.ResolveTargetRequest{
		Target: "10.99.1.5", AllowDNSResolve: true, AllowAdHocRules: true,
	})
	if err != nil {
		t.Fatalf("ResolveTarget(10.99.1.5): %v", err)
	}
	if matchedProf, ok := resolved.MatchedAdHocProfile().Get(); !ok || !matchedProf.Equal(profID) {
		t.Fatalf("期望命中 AdHocRule 模板 %s，实际 ok=%v matched=%s", profID, ok, matchedProf)
	}
	if stores := muxwire.CollectReferencedVaultStores(resolved); !slices.Equal(stores, []string{"adhocstore"}) {
		t.Fatalf("AdHocRule 命中的密码凭据库必须被收集，期望 [adhocstore]，实际=%v", stores)
	}
	unlockedSt, _ := ports.NewVaultStatus(ports.VaultStatusSpec{State: ports.VaultStateUnlocked})
	fakeEng := &fakeInteractiveVaultEngine{
		resolved: resolved, controlled: []string{"adhocstore"},
		statuses: map[string]ports.VaultStatus{"adhocstore": unlockedSt},
	}
	spec := muxdaemon.HandshakeSpec{Version: muxdaemon.HandshakeVersion, TargetSpec: "10.99.1.5", InteractiveDetach: true}
	if err := muxwire.UnlockInteractiveVaults(ctx, fakeEng, stubInteraction{canInteract: true}, spec, []string{"adhocstore"}, false); err != nil {
		t.Fatalf("UnlockInteractiveVaults(fake): %v", err)
	}
	if !fakeEng.lastResolveReq.AllowAdHocRules || !fakeEng.lastResolveReq.AllowDNSResolve {
		t.Fatalf("muxwire 必须正向置位 AllowAdHocRules=true & AllowDNSResolve=true，实际=%+v", fakeEng.lastResolveReq)
	}
	if err := muxwire.UnlockInteractiveVaults(ctx, eng, stubInteraction{canInteract: true}, spec, []string{"adhocstore"}, false); err != nil {
		t.Fatalf("UnlockInteractiveVaults(AdHocRule): %v", err)
	}
}
