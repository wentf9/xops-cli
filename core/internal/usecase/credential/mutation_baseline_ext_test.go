package credential_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/usecase/credential"
	"github.com/wentf9/xops-cli/core/ports"
)

type credBaselineEnv struct {
	clock  *sim.SimClock
	rng    *sim.SeededRand
	vault  *sim.SimVault
	store  *sim.SimInventoryStore
	signer *stubKeySigner
	gate   *gate.Gate
	svc    *credential.Service
}

func newCredBaselineEnv(t *testing.T, g inventory.Graph, profile gate.PolicyProfileKind, pol gate.GuardrailPolicy) *credBaselineEnv {
	t.Helper()
	clk := sim.NewSimClock(time.Date(2026, 7, 1, 10, 0, 0, 0, time.UTC))
	rng := sim.NewSeededRand(99)
	v := sim.NewSimVault(rng.Fork())
	st, err := sim.NewSimInventoryStore(g)
	if err != nil {
		t.Fatalf("NewSimInventoryStore: %v", err)
	}
	cluster := sim.NewSimAuditCluster()
	pid, _ := ports.ParseProcessInstanceID("proc-cred-baseline-" + profile.String())
	sink, err := cluster.NewSink(pid)
	if err != nil {
		t.Fatalf("NewSink: %v", err)
	}
	t.Cleanup(func() { _ = sink.Close() })
	gt, err := gate.NewGate(gate.GateConfig{
		Profile: profile, Policy: pol, AuditSink: sink, Clock: clk, Entropy: rng.Fork(),
	})
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}
	signer := &stubKeySigner{byKey: make(map[string]inventory.KeyFingerprint), errBy: make(map[string]error)}
	svc, err := credential.NewService(credential.ServiceConfig{
		Gate: gt, Vault: v, VaultControl: v, Store: st, KeySigner: signer,
		Clock: clk, Entropy: rng.Fork(), KnownStores: []string{"vault"},
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	return &credBaselineEnv{clock: clk, rng: rng, vault: v, store: st, signer: signer, gate: gt, svc: svc}
}

func mustStoreRev(t *testing.T, st *sim.SimInventoryStore) ports.Revision {
	t.Helper()
	snap, err := st.Load(context.Background())
	if err != nil {
		t.Fatalf("Store.Load: %v", err)
	}
	return snap.Revision()
}

func mustCredRef(t *testing.T, item string) secret.Ref {
	t.Helper()
	r, err := secret.NewRef("vault", item)
	if err != nil {
		t.Fatalf("NewRef(%s): %v", item, err)
	}
	return r
}

func mustCredHost(t *testing.T, id, ep string) inventory.Host {
	t.Helper()
	hid, _ := inventory.ParseHostID(id)
	endp, _ := netaddr.ParseEndpoint(ep)
	h, err := inventory.NewHost(inventory.HostSpec{ID: hid, Endpoint: endp})
	if err != nil {
		t.Fatalf("NewHost(%s): %v", id, err)
	}
	return h
}

func mustCredIdent(t *testing.T, id, user string, auth inventory.AuthMethod) inventory.Identity {
	t.Helper()
	iid, _ := inventory.ParseIdentityID(id)
	u, _ := option.ParseUsername(user)
	ident, err := inventory.NewIdentity(inventory.IdentitySpec{ID: iid, User: u, Auth: auth})
	if err != nil {
		t.Fatalf("NewIdentity(%s): %v", id, err)
	}
	return ident
}

func mustCredNode(t *testing.T, spec inventory.NodeSpec) inventory.Node {
	t.Helper()
	if spec.Origin == nil {
		spec.Origin = inventory.NewOriginManaged()
	}
	n, err := inventory.NewNode(spec)
	if err != nil {
		t.Fatalf("NewNode(%s): %v", spec.ID, err)
	}
	return n
}

func mustCredFP(t *testing.T, seed byte) inventory.KeyFingerprint {
	t.Helper()
	var sum [32]byte
	for i := range sum {
		sum[i] = seed + byte(i)
	}
	return inventory.KeyFingerprintFromSHA256(sum)
}

func mustPutVaultBytes(t *testing.T, v *sim.SimVault, ref secret.Ref, raw string) {
	t.Helper()
	if err := secret.WithBytes([]byte(raw), func(b *secret.SecretBox) error {
		return v.PutAndVerify(context.Background(), ref, b)
	}); err != nil {
		t.Fatalf("PutAndVerify(%s): %v", ref, err)
	}
}

func buildCredGuardPolicy(t *testing.T, baseThreshold security.RiskLevel) gate.GuardrailPolicy {
	t.Helper()
	rDeny, _ := security.NewNodeOverrideRuleWithFloor("prod-deny*", security.RiskSafe, security.DecisionKindDeny)
	rAppr, _ := security.NewNodeOverrideRuleWithFloor("prod-appr*", security.RiskSafe, security.DecisionKindNeedApproval)
	ov, _ := security.NewNodeOverrides(rDeny, rAppr)
	pol, err := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{
		ApprovalThreshold: baseThreshold,
		NoElicitFallback:  gate.NoElicitFallbackChallenge,
		NodeOverrides:     algebraic.Some(ov),
	})
	if err != nil {
		t.Fatalf("NewGuardrailPolicy: %v", err)
	}
	return pol
}

// TestDiffGraphAffectedNodeIDs_FullClosure 验证 T-03：
// DiffGraphAffectedNodeIDs 完整覆盖直接增删改、Host/Identity(含 Profile 与 DefaultIdentity 继承)/Profile 双向扫描、
// DefaultIdentity 变更兜底节点与 extraNodes，且 CheckGraphMutationBaseline 对无效图/零值基线失败关闭。
func TestDiffGraphAffectedNodeIDs_FullClosure(t *testing.T) {
	defer goleak.VerifyNone(t)
	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	h1 := mustCredHost(t, "h-1", "10.1.0.1:22")
	h2 := mustCredHost(t, "h-2", "10.1.0.2:22")
	idDir := mustCredIdent(t, "id-dir", "ops", agentAuth)
	idProf := mustCredIdent(t, "id-prof", "profu", agentAuth)
	idDef := mustCredIdent(t, "id-def", "defu", agentAuth)
	idDef2 := mustCredIdent(t, "id-def2", "defu2", agentAuth)
	pID, _ := inventory.ParseProfileID("p-shared")
	prof, _ := inventory.NewProfile(inventory.ProfileSpec{ID: pID, IdentityRef: algebraic.Some(idProf.ID())})
	nDirID, _ := inventory.ParseNodeID("n-dir")
	nProfID, _ := inventory.ParseNodeID("n-prof")
	nDefID, _ := inventory.ParseNodeID("n-def")
	nDir := mustCredNode(t, inventory.NodeSpec{ID: nDirID, HostRef: h1.ID(), IdentityRef: algebraic.Some(idDir.ID())})
	nProf := mustCredNode(t, inventory.NodeSpec{ID: nProfID, HostRef: h2.ID(), Profiles: []inventory.ProfileID{pID}})
	nDef := mustCredNode(t, inventory.NodeSpec{ID: nDefID, HostRef: h2.ID()})

	before, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: []inventory.Host{h1, h2}, Identities: []inventory.Identity{idDir, idProf, idDef, idDef2},
		Profiles: []inventory.Profile{prof}, DefaultIdentity: algebraic.Some(idDef.ID()),
		Nodes: []inventory.Node{nDir, nProf, nDef}, KnownStores: []string{"vault"},
	})
	if err != nil {
		t.Fatalf("NewGraph(before): %v", err)
	}

	// 1. 仅变更 DefaultIdentity：仅 n-def 受影响，n-dir 与 n-prof 不受影响。
	afterDef, _ := inventory.NewGraph(inventory.GraphSpec{
		Hosts: before.Hosts(), Identities: before.Identities(), Profiles: before.Profiles(),
		DefaultIdentity: algebraic.Some(idDef2.ID()), Nodes: before.Nodes(), KnownStores: []string{"vault"},
	})
	gotDef := credential.DiffGraphAffectedNodeIDs(before, afterDef)
	if !slices.Equal(gotDef, []inventory.NodeID{nDefID}) {
		t.Fatalf("DefaultIdentity 变更期望仅影响 [n-def]，实际=%v", gotDef)
	}

	// 2. 变更 Profile 继承的 Identity（id-prof）：仅 n-prof 受影响。
	idProf2 := mustCredIdent(t, "id-prof", "profu-next", agentAuth)
	afterProfID, _ := inventory.NewGraph(inventory.GraphSpec{
		Hosts: before.Hosts(), Identities: []inventory.Identity{idDir, idProf2, idDef, idDef2},
		Profiles: before.Profiles(), DefaultIdentity: before.DefaultIdentity(),
		Nodes: before.Nodes(), KnownStores: []string{"vault"},
	})
	gotProf := credential.DiffGraphAffectedNodeIDs(before, afterProfID)
	if !slices.Equal(gotProf, []inventory.NodeID{nProfID}) {
		t.Fatalf("Profile 身份变更期望仅影响 [n-prof]，实际=%v", gotProf)
	}

	// 3. 变更共享 Host h-2：同时覆盖 n-def 与 n-prof，且附带 extraNodes 去重排序。
	h2New := mustCredHost(t, "h-2", "10.1.0.99:22")
	afterH2, _ := inventory.NewGraph(inventory.GraphSpec{
		Hosts: []inventory.Host{h1, h2New}, Identities: before.Identities(), Profiles: before.Profiles(),
		DefaultIdentity: before.DefaultIdentity(), Nodes: before.Nodes(), KnownStores: []string{"vault"},
	})
	gotH2 := credential.DiffGraphAffectedNodeIDs(before, afterH2, nDirID)
	if !slices.Equal(gotH2, []inventory.NodeID{nDefID, nDirID, nProfID}) {
		t.Fatalf("h-2 + extra n-dir 期望 [n-def n-dir n-prof]，实际=%v", gotH2)
	}

	// 4. 无效图与零值基线均严格失败关闭。
	var zeroGraph inventory.Graph
	var zeroBase gate.AuthorizedBaseline
	if err := credential.CheckGraphMutationBaseline(zeroGraph, before, nil, zeroBase); !errors.Is(err, inventory.ErrInvalidGraph) {
		t.Fatalf("无效图期望 ErrInvalidGraph，实际=%v", err)
	}
	if err := credential.CheckGraphMutationBaseline(before, before, nil, zeroBase); !errors.Is(err, gate.ErrAuthorizationDenied) {
		t.Fatalf("零值基线期望 ErrAuthorizationDenied，实际=%v", err)
	}
}

// TestRotateSecret_AllSixLocationsBaselineGuardAndZeroOrphanCompensate 验证 T-04：
// RotateSecret 覆盖资产图全部 6 处凭据位置（AuthPassword、AuthPrivateKey、RuleTOTP、RuleSecretRef、
// Node.PrivilegePasswordRef、Profile.PrivilegePasswordRef），命中 Deny 或高审节点均在 CommitCAS 前拦截，
// 触发 VaultSagaFSM CompensateDeleteNew 零孤儿补偿回滚。
func TestRotateSecret_AllSixLocationsBaselineGuardAndZeroOrphanCompensate(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	refs := [6]secret.Ref{
		mustCredRef(t, "old-pw"),
		mustCredRef(t, "old-key"),
		mustCredRef(t, "old-totp"),
		mustCredRef(t, "old-secrule"),
		mustCredRef(t, "old-node-priv"),
		mustCredRef(t, "old-prof-priv"),
	}
	g := buildSixLocationTestGraph(t, refs)
	pol := buildCredGuardPolicy(t, security.RiskDangerous)
	env := newCredBaselineEnv(t, g, gate.PolicyProfileStrictAgent, pol)
	for i, r := range refs {
		mustPutVaultBytes(t, env.vault, r, "old-secret-"+string(rune('0'+i)))
	}

	cases := []struct {
		name      string
		oldRef    secret.Ref
		newItem   string
		wantDeny  bool
		wantEscal bool
	}{
		{"1_auth_password_direct_deny", refs[0], "new-pw", true, true},
		{"2_auth_private_key_via_profile_deny", refs[1], "new-key", true, true},
		{"3_rule_totp_via_default_ident_deny", refs[2], "new-totp", true, true},
		{"4_rule_secret_ref_need_approval", refs[3], "new-secrule", false, true},
		{"5_node_privilege_password_deny", refs[4], "new-node-priv", true, true},
		{"6_profile_privilege_password_deny", refs[5], "new-prof-priv", true, true},
	}
	for _, tc := range cases {
		newRef := mustCredRef(t, tc.newItem)
		res, err := rotateFromBytes(ctx, env.svc, credential.RotateSecretRequest{
			OldRef: tc.oldRef, NewRef: newRef,
		}, []byte("rotated-secret"))
		if !errors.Is(err, credential.ErrSagaRolledBack) || !res.Compensated() {
			t.Fatalf("%s: 期望 ErrSagaRolledBack + Compensated=true，实际 res=%+v err=%v", tc.name, res, err)
		}
		if tc.wantDeny && !errors.Is(err, gate.ErrAuthorizationDenied) {
			t.Fatalf("%s: 期望 ErrAuthorizationDenied，实际=%v", tc.name, err)
		}
		if tc.wantEscal && !errors.Is(err, gate.ErrScopeEscalated) {
			t.Fatalf("%s: 期望 ErrScopeEscalated，实际=%v", tc.name, err)
		}
		if _, exists := env.vault.CiphertextFor(newRef); exists {
			t.Fatalf("%s: 回滚补偿后新凭据 %s 不得残留在 Vault（零孤儿）", tc.name, newRef)
		}
		if _, exists := env.vault.CiphertextFor(tc.oldRef); !exists {
			t.Fatalf("%s: 回滚后旧凭据 %s 不得被误删", tc.name, tc.oldRef)
		}
	}
}

func rotateFromBytes(ctx context.Context, svc *credential.Service, req credential.RotateSecretRequest, raw []byte) (res credential.SagaResult, err error) {
	err = secret.WithBytes(raw, func(b *secret.SecretBox) error {
		var rErr error
		res, rErr = svc.RotateSecret(ctx, req, b)
		return rErr
	})
	return res, err
}

func buildSixLocationTestGraph(t *testing.T, refs [6]secret.Ref) inventory.Graph {
	t.Helper()
	h := mustCredHost(t, "h-six", "10.9.0.1:22")
	pwAuth, _ := inventory.NewAuthPassword(refs[0])
	kp, _ := inventory.ParseKeyPathSpec("~/.ssh/six_ed25519")
	kb, _ := inventory.NewKeyPassphraseBinding(refs[1], mustCredFP(t, 11))
	keyAuth, _ := inventory.NewAuthPrivateKey(algebraic.NewNonEmpty(kp), algebraic.Some(kb), nil)
	totpRule, _ := inventory.NewRuleTOTP(inventory.ChallengeRuleMeta{Name: "totp", PromptPattern: "OTP:"}, refs[2])
	totpAuth, _ := inventory.NewAuthKeyboardInteractive(algebraic.NewNonEmpty[inventory.ChallengeRule](totpRule))
	secRule, _ := inventory.NewRuleSecretRef(inventory.ChallengeRuleMeta{Name: "pin", PromptPattern: "PIN:"}, refs[3])
	secAuth, _ := inventory.NewAuthKeyboardInteractive(algebraic.NewNonEmpty[inventory.ChallengeRule](secRule))
	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())

	idPW := mustCredIdent(t, "id-pw", "ops", pwAuth)
	idKey := mustCredIdent(t, "id-key", "ops", keyAuth)
	idTOTP := mustCredIdent(t, "id-totp", "ops", totpAuth)
	idSec := mustCredIdent(t, "id-sec", "ops", secAuth)
	idAgent := mustCredIdent(t, "id-agent", "ops", agentAuth)

	privPol, err := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	if err != nil {
		t.Fatalf("NewPrivilegePolicy: %v", err)
	}
	pKeyID, _ := inventory.ParseProfileID("p-key")
	pKey, err := inventory.NewProfile(inventory.ProfileSpec{ID: pKeyID, IdentityRef: algebraic.Some(idKey.ID())})
	if err != nil {
		t.Fatalf("NewProfile(p-key): %v", err)
	}
	pPrivID, _ := inventory.ParseProfileID("p-priv")
	pPriv, err := inventory.NewProfile(inventory.ProfileSpec{
		ID: pPrivID, Privilege: algebraic.Some(privPol), PrivilegePasswordRef: algebraic.Some(refs[5]),
	})
	if err != nil {
		t.Fatalf("NewProfile(p-priv): %v", err)
	}

	mkID := func(s string) inventory.NodeID { id, _ := inventory.ParseNodeID(s); return id }
	nodes := []inventory.Node{
		mustCredNode(t, inventory.NodeSpec{ID: mkID("prod-deny-pw"), HostRef: h.ID(), IdentityRef: algebraic.Some(idPW.ID())}),
		mustCredNode(t, inventory.NodeSpec{ID: mkID("prod-deny-key"), HostRef: h.ID(), Profiles: []inventory.ProfileID{pKeyID}}),
		mustCredNode(t, inventory.NodeSpec{ID: mkID("prod-deny-totp"), HostRef: h.ID()}), // 走 DefaultIdentity=id-totp
		mustCredNode(t, inventory.NodeSpec{ID: mkID("prod-appr-sec"), HostRef: h.ID(), IdentityRef: algebraic.Some(idSec.ID())}),
		mustCredNode(t, inventory.NodeSpec{ID: mkID("prod-deny-npriv"), HostRef: h.ID(), IdentityRef: algebraic.Some(idAgent.ID()), Privilege: algebraic.Some(privPol), PrivilegePasswordRef: algebraic.Some(refs[4])}),
		mustCredNode(t, inventory.NodeSpec{ID: mkID("prod-deny-ppriv"), HostRef: h.ID(), IdentityRef: algebraic.Some(idAgent.ID()), Profiles: []inventory.ProfileID{pPrivID}}),
	}
	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: []inventory.Host{h}, Identities: []inventory.Identity{idPW, idKey, idTOTP, idSec, idAgent},
		Profiles: []inventory.Profile{pKey, pPriv}, DefaultIdentity: algebraic.Some(idTOTP.ID()),
		Nodes: nodes, KnownStores: []string{"vault"},
	})
	if err != nil {
		t.Fatalf("NewGraph(six locations): %v", err)
	}
	return g
}

// TestDoctorFixKeyFingerprint_BaselineGuard 验证 T-05：
// DoctorFix(ClassKeyFingerprint) 回填私钥指纹时在 CommitCAS 前执行全图基线复核，阻断影响 Deny 或高审节点。
func TestDoctorFixKeyFingerprint_BaselineGuard(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	passRef := mustCredRef(t, "k-pass")
	kp, _ := inventory.ParseKeyPathSpec("~/.ssh/doc_fix_key")
	kbOld, _ := inventory.NewKeyPassphraseBinding(passRef, mustCredFP(t, 1))
	keyAuth, _ := inventory.NewAuthPrivateKey(algebraic.NewNonEmpty(kp), algebraic.Some(kbOld), nil)
	h := mustCredHost(t, "h-doc", "10.8.0.1:22")
	idDoc := mustCredIdent(t, "id-doc", "ops", keyAuth)
	nDenyID, _ := inventory.ParseNodeID("prod-deny-doc")
	nDeny := mustCredNode(t, inventory.NodeSpec{ID: nDenyID, HostRef: h.ID(), IdentityRef: algebraic.Some(idDoc.ID())})
	gDeny, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: []inventory.Host{h}, Identities: []inventory.Identity{idDoc}, Nodes: []inventory.Node{nDeny}, KnownStores: []string{"vault"},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}

	pol := buildCredGuardPolicy(t, security.RiskDangerous)
	// DirectOperator 下仍无条件拦截影响 Deny 节点的指纹写回。
	envDirect := newCredBaselineEnv(t, gDeny, gate.PolicyProfileDirectOperator, pol)
	mustPutVaultBytes(t, envDirect.vault, passRef, "secret-pass")
	envDirect.signer.byKey[kp.String()] = mustCredFP(t, 55)
	revBefore := mustStoreRev(t, envDirect.store)
	_, err = envDirect.svc.DoctorFix(ctx, credential.DoctorFixRequest{
		Classes: []credential.DoctorFixClass{credential.DoctorFixClassKeyFingerprint},
	})
	if !errors.Is(err, gate.ErrAuthorizationDenied) || !errors.Is(err, gate.ErrScopeEscalated) {
		t.Fatalf("DoctorFix 影响 Deny 节点期望 ErrAuthorizationDenied+ErrScopeEscalated，实际=%v", err)
	}
	if !mustStoreRev(t, envDirect.store).Equal(revBefore) {
		t.Fatalf("DoctorFix 被拦截时严禁提交配置变更")
	}

	// StrictAgent 下影响需审批节点 prod-appr-doc 同样返回 ErrScopeEscalated 且零写盘。
	nApprID, _ := inventory.ParseNodeID("prod-appr-doc")
	nAppr := mustCredNode(t, inventory.NodeSpec{ID: nApprID, HostRef: h.ID(), IdentityRef: algebraic.Some(idDoc.ID())})
	gAppr, _ := inventory.NewGraph(inventory.GraphSpec{
		Hosts: []inventory.Host{h}, Identities: []inventory.Identity{idDoc}, Nodes: []inventory.Node{nAppr}, KnownStores: []string{"vault"},
	})
	envStrict := newCredBaselineEnv(t, gAppr, gate.PolicyProfileStrictAgent, pol)
	mustPutVaultBytes(t, envStrict.vault, passRef, "secret-pass")
	envStrict.signer.byKey[kp.String()] = mustCredFP(t, 55)
	revStrict := mustStoreRev(t, envStrict.store)
	_, err = envStrict.svc.DoctorFix(ctx, credential.DoctorFixRequest{
		Classes: []credential.DoctorFixClass{credential.DoctorFixClassKeyFingerprint},
	})
	if !errors.Is(err, gate.ErrScopeEscalated) {
		t.Fatalf("StrictAgent DoctorFix 影响需审批节点期望 ErrScopeEscalated，实际=%v", err)
	}
	if !mustStoreRev(t, envStrict.store).Equal(revStrict) {
		t.Fatalf("StrictAgent DoctorFix 被拦截时严禁写盘")
	}
}

// TestCredentialMutations_MinRiskFloorCannotDowngrade 验证 T-06：
// Vault Control(Lock/Unlock/Init)、GCUnreferencedSecrets、ExecuteVaultSaga(含 RotateSecret) 强制 RiskModerate 下界，
// DeleteSecret 强制 RiskDangerous 下界，传入 RiskSafe/RiskModerate 绝不可降级绕过审批。
func TestCredentialMutations_MinRiskFloorCannotDowngrade(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	emptyG, _ := inventory.NewGraph(inventory.GraphSpec{KnownStores: []string{"vault"}})
	polMod := buildCredGuardPolicy(t, security.RiskModerate)
	envMod := newCredBaselineEnv(t, emptyG, gate.PolicyProfileStrictAgent, polMod)
	safeOpt := algebraic.Some(security.RiskSafe)

	// 1. Vault Control (Lock) 传 RiskSafe 仍触发审批挑战。
	assertApprovalChallenge(t, "Lock(RiskSafe)", envMod.svc.Lock(ctx, credential.VaultControlRequest{Risk: safeOpt}))

	// 2. GCUnreferencedSecrets 传 RiskSafe 仍触发审批挑战。
	_, gcErr := envMod.svc.GCUnreferencedSecrets(ctx, credential.GCUnreferencedRequest{Risk: safeOpt})
	assertApprovalChallenge(t, "GCUnreferencedSecrets(RiskSafe)", gcErr)

	// 3. ExecuteVaultSagaFromBytes 传 RiskSafe 仍触发审批挑战。
	_, sagaErr := envMod.svc.ExecuteVaultSagaFromBytes(ctx, credential.VaultSagaRequest{
		NewRef: mustCredRef(t, "floor-saga"),
		Risk:   safeOpt,
		MutateGraph: func(_ context.Context, snap ports.InventorySnapshot, _ secret.Ref) (inventory.Graph, error) {
			return snap.Graph(), nil
		},
	}, []byte("secret"))
	assertApprovalChallenge(t, "ExecuteVaultSaga(RiskSafe)", sagaErr)

	// 4. DeleteSecret 在 ApprovalThreshold=RiskDangerous 下传 RiskSafe 与 RiskModerate 均触发审批挑战（强制 RiskDangerous 下界）。
	polDang := buildCredGuardPolicy(t, security.RiskDangerous)
	envDang := newCredBaselineEnv(t, emptyG, gate.PolicyProfileStrictAgent, polDang)
	delRef := mustCredRef(t, "del-target")
	mustPutVaultBytes(t, envDang.vault, delRef, "to-delete")
	assertApprovalChallenge(t, "DeleteSecret(RiskSafe)", envDang.svc.DeleteSecret(ctx, credential.DeleteSecretRequest{
		Ref: delRef, Risk: safeOpt,
	}))
	assertApprovalChallenge(t, "DeleteSecret(RiskModerate)", envDang.svc.DeleteSecret(ctx, credential.DeleteSecretRequest{
		Ref: delRef, Risk: algebraic.Some(security.RiskModerate),
	}))
}

func assertApprovalChallenge(t *testing.T, label string, err error) {
	t.Helper()
	if ch, ok := errors.AsType[*gate.ApprovalChallengeError](err); !ok || ch == nil || !ch.IsValid() {
		t.Fatalf("%s: 期望 ApprovalChallengeError（不可降级风险绕过审批），实际=%v", label, err)
	}
}
