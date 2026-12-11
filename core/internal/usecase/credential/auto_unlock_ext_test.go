package credential_test

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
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

type recordedSecretPrompt struct {
	titleID      domi18n.MessageID
	subject      string
	promptText   string
	allowAskpass bool
}

type scriptedRecordInteraction struct {
	base    *sim.SimInteractionPort
	mu      sync.Mutex
	replies [][]byte
	idx     int
	prompts []recordedSecretPrompt
}

func newScriptedRecordInteraction(interactive bool, replies ...string) *scriptedRecordInteraction {
	raw := make([][]byte, len(replies))
	for i, r := range replies {
		raw[i] = []byte(r)
	}
	return &scriptedRecordInteraction{
		base:    sim.NewSimInteractionPort(interactive),
		replies: raw,
	}
}

func (s *scriptedRecordInteraction) CanInteract() bool { return s.base.CanInteract() }
func (s *scriptedRecordInteraction) Confirm(ctx context.Context, req ports.ConfirmRequest) (security.Verdict, error) {
	return s.base.Confirm(ctx, req)
}
func (s *scriptedRecordInteraction) PromptText(ctx context.Context, req ports.TextPromptRequest) (string, error) {
	return s.base.PromptText(ctx, req)
}

//xops:syncclosure
//xops:borrowed
func (s *scriptedRecordInteraction) PromptSecret(ctx context.Context, req ports.SecretPromptRequest, fn func(box *secret.SecretBox) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !s.CanInteract() {
		return ports.ErrInteractionUnavailable
	}
	var tid domi18n.MessageID
	if msg, ok := req.TitleMessage().Get(); ok {
		tid = msg.ID()
	}
	s.mu.Lock()
	s.prompts = append(s.prompts, recordedSecretPrompt{
		titleID:      tid,
		subject:      req.Subject(),
		promptText:   req.Prompt(),
		allowAskpass: req.AllowAskpass(),
	})
	var reply []byte
	if s.idx < len(s.replies) {
		reply = append([]byte(nil), s.replies[s.idx]...)
		s.idx++
	}
	s.mu.Unlock()
	return secret.WithBytes(reply, func(box *secret.SecretBox) error { return fn(box) })
}

func (s *scriptedRecordInteraction) snapshotPrompts() []recordedSecretPrompt {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]recordedSecretPrompt, len(s.prompts))
	copy(out, s.prompts)
	return out
}

type storeRoutedSimVault struct {
	stores map[string]*sim.SimVault
}

//xops:syncclosure
//xops:borrowed
func (r *storeRoutedSimVault) WithSecret(ctx context.Context, ref secret.Ref, fn func(box *secret.SecretBox) error) error {
	v, ok := r.stores[ref.Store()]
	if !ok {
		return ports.ErrSecretNotFound
	}
	return v.WithSecret(ctx, ref, func(box *secret.SecretBox) error { return fn(box) })
}

func (r *storeRoutedSimVault) PutAndVerify(ctx context.Context, ref secret.Ref,
	//xops:borrowed
	box *secret.SecretBox,
) error {
	v, ok := r.stores[ref.Store()]
	if !ok {
		return ports.ErrNotFound
	}
	return v.PutAndVerify(ctx, ref, box)
}

func (r *storeRoutedSimVault) Delete(ctx context.Context, ref secret.Ref) error {
	v, ok := r.stores[ref.Store()]
	if !ok {
		return ports.ErrSecretNotFound
	}
	return v.Delete(ctx, ref)
}

func mustInitAndLockVault(t *testing.T, ctx context.Context, v *sim.SimVault, pass string) {
	t.Helper()
	if err := secret.WithBytes([]byte(pass), func(box *secret.SecretBox) error { return v.Init(ctx, box) }); err != nil {
		t.Fatalf("v.Init: %v", err)
	}
	if err := v.Lock(ctx); err != nil {
		t.Fatalf("v.Lock: %v", err)
	}
}

func TestAutoUnlock_InteractiveSagaUnlocksBeforeSecretPrompt(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	t.Run("single_store_unlocks_before_target_secret_prompt", func(t *testing.T) {
		assertSingleStoreSagaInteractiveAutoUnlock(t, ctx)
	})
	t.Run("cross_store_rotate_unlocks_both_before_secret_prompt", func(t *testing.T) {
		assertCrossStoreRotateInteractiveAutoUnlock(t, ctx)
	})
	t.Run("resolve_old_refs_preserves_m10_and_unlocks_old_store", func(t *testing.T) {
		assertDynamicResolveOldRefsCrossStoreAutoUnlock(t, ctx)
	})
	t.Run("non_interactive_saga_never_prompts_and_preserves_locked_error", func(t *testing.T) {
		assertNonInteractiveSagaPreservesVaultLocked(t, ctx)
	})
}

func assertSingleStoreSagaInteractiveAutoUnlock(t *testing.T, ctx context.Context) {
	t.Helper()
	h := newCredHarness(t, inventory.EmptyGraph(), true)
	mustInitAndLockVault(t, ctx, h.vault, "master-pass-1")
	recUI := newScriptedRecordInteraction(true, "master-pass-1", "target-secret-val")
	svc := mustNewCredSvc(t, credential.ServiceConfig{
		Gate: h.gate, Vault: h.vault, VaultControl: h.vault, Store: h.store,
		Interaction: recUI, Clock: h.clock, Entropy: h.rng.Fork(),
	})

	newRef := mustRef(t, "sim-aes256gcm", "enrolled-pass")
	res, err := svc.ExecuteVaultSagaInteractive(ctx, credential.InteractiveVaultSagaRequest{
		Prompt: mustPrompt(t, "Enter target password"),
		Saga: credential.VaultSagaRequest{
			NewRef: newRef,
			MutateGraph: func(_ context.Context, snap ports.InventorySnapshot, _ secret.Ref) (inventory.Graph, error) {
				return snap.Graph(), nil
			},
		},
	})
	if err != nil || res.StateKind() != fsm.VaultSagaKindCompleted {
		t.Fatalf("ExecuteVaultSagaInteractive 自动解锁后应成功: kind=%s err=%v", res.StateKind(), err)
	}
	prompts := recUI.snapshotPrompts()
	if len(prompts) != 2 {
		t.Fatalf("期望精确 2 次弹窗（先解锁库、后采密），实际=%d (%+v)", len(prompts), prompts)
	}
	if prompts[0].titleID != domi18n.KeyUCCredVaultUnlockTitle || prompts[0].allowAskpass {
		t.Fatalf("第 1 次弹窗应为禁 askpass 的凭据库解锁提示: %+v", prompts[0])
	}
	if prompts[1].promptText != "Enter target password" {
		t.Fatalf("第 2 次弹窗应为目标密文提示: %+v", prompts[1])
	}
	mustAssertSecretEquals(t, h.vault, newRef, "target-secret-val")
}

func mustBuildMultiStoreGraph(t *testing.T, rPass secret.Ref, knownStores []string) inventory.Graph {
	t.Helper()
	ep, _ := netaddr.ParseEndpoint("198.51.100.20:22")
	hid, _ := inventory.ParseHostID("h-ms")
	host, _ := inventory.NewHost(inventory.HostSpec{ID: hid, Endpoint: ep})
	user, _ := option.ParseUsername("ops")
	iid, _ := inventory.ParseIdentityID("id-ms")
	auth, _ := inventory.NewAuthPassword(rPass)
	ident, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: iid, User: user, Auth: auth})
	nid, _ := inventory.ParseNodeID("node-ms")
	node, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nid, HostRef: hid, IdentityRef: algebraic.Some(iid), Origin: inventory.NewOriginManaged(),
	})
	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: []inventory.Host{host}, Identities: []inventory.Identity{ident}, Nodes: []inventory.Node{node},
		KnownStores: knownStores,
	})
	if err != nil {
		t.Fatalf("NewGraph(multi): %v", err)
	}
	return g
}

func assertCrossStoreRotateInteractiveAutoUnlock(t *testing.T, ctx context.Context) {
	t.Helper()
	rOld := mustRef(t, "alpha", "rot-old")
	rNew := mustRef(t, "beta", "rot-new")
	g0 := mustBuildMultiStoreGraph(t, rOld, []string{"alpha", "beta"})
	mh := newMultiStoreHarness(t, g0, false, false)
	mustInitAndLockVault(t, ctx, mh.vAlpha, "alpha-master")
	mustInitAndLockVault(t, ctx, mh.vBeta, "beta-master")
	_ = secret.WithBytes([]byte("alpha-master"), func(box *secret.SecretBox) error { return mh.vAlpha.Unlock(ctx, box) })
	mustPutSecret(t, mh.vAlpha, rOld, "old-val")
	_ = mh.vAlpha.Lock(ctx)

	routed := &storeRoutedSimVault{stores: map[string]*sim.SimVault{"alpha": mh.vAlpha, "beta": mh.vBeta}}
	recUI := newScriptedRecordInteraction(true, "beta-master", "alpha-master", "rotated-val-v2")
	svc := mustNewCredSvc(t, credential.ServiceConfig{
		Gate: mh.gate, Vault: routed, VaultControlRouter: mh.router, Store: mh.store,
		Interaction: recUI, Clock: mh.clk, Entropy: mh.rng.Fork(), KnownStores: []string{"alpha", "beta"},
	})
	res, err := svc.RotateSecretInteractive(ctx, credential.InteractiveRotateSecretRequest{
		Prompt: mustPrompt(t, "Enter rotated secret"),
		Rotate: credential.RotateSecretRequest{OldRef: rOld, NewRef: rNew},
	})
	if err != nil || !res.OldDeleted() {
		t.Fatalf("跨库 RotateSecretInteractive 应自动解锁新旧库并完成轮换: kind=%s oldDel=%v err=%v", res.StateKind(), res.OldDeleted(), err)
	}
	prompts := recUI.snapshotPrompts()
	if len(prompts) != 3 || prompts[0].subject != "beta" || prompts[1].subject != "alpha" || prompts[2].promptText != "Enter rotated secret" {
		t.Fatalf("跨库轮换弹窗顺序失配: %+v", prompts)
	}
	mustAssertSecretEquals(t, mh.vBeta, rNew, "rotated-val-v2")
	assertSecretAbsent(t, mh.vAlpha, rOld)
}

func assertDynamicResolveOldRefsCrossStoreAutoUnlock(t *testing.T, ctx context.Context) {
	t.Helper()
	rOld := mustRef(t, "alpha", "dyn-old")
	rNew := mustRef(t, "beta", "dyn-new")
	g0 := mustBuildMultiStoreGraph(t, rOld, []string{"alpha", "beta"})
	mh := newMultiStoreHarness(t, g0, false, false)
	mustInitAndLockVault(t, ctx, mh.vAlpha, "alpha-master")
	mustInitAndLockVault(t, ctx, mh.vBeta, "beta-master")
	_ = secret.WithBytes([]byte("alpha-master"), func(box *secret.SecretBox) error { return mh.vAlpha.Unlock(ctx, box) })
	mustPutSecret(t, mh.vAlpha, rOld, "dyn-old-val")
	_ = mh.vAlpha.Lock(ctx)

	routed := &storeRoutedSimVault{stores: map[string]*sim.SimVault{"alpha": mh.vAlpha, "beta": mh.vBeta}}
	recUI := newScriptedRecordInteraction(true, "beta-master", "dyn-new-val", "alpha-master")
	svc := mustNewCredSvc(t, credential.ServiceConfig{
		Gate: mh.gate, Vault: routed, VaultControlRouter: mh.router, Store: mh.store,
		Interaction: recUI, Clock: mh.clk, Entropy: mh.rng.Fork(), KnownStores: []string{"alpha", "beta"},
	})
	var resolveSawTargetPrompt atomic.Bool
	res, err := svc.ExecuteVaultSagaInteractive(ctx, credential.InteractiveVaultSagaRequest{
		Prompt: mustPrompt(t, "Enter dynamic secret"),
		Saga: credential.VaultSagaRequest{
			NewRef: rNew,
			ResolveOldRefs: func(_ context.Context, _ ports.InventorySnapshot) (algebraic.Option[secret.Ref], []secret.Ref, error) {
				ps := recUI.snapshotPrompts()
				resolveSawTargetPrompt.Store(len(ps) == 2 && ps[1].promptText == "Enter dynamic secret")
				return algebraic.Some(rOld), nil, nil
			},
			MutateGraph: rotateMutator(rOld),
		},
	})
	if err != nil || !res.OldDeleted() || !resolveSawTargetPrompt.Load() {
		t.Fatalf("ResolveOldRefs 须保留 M10 采密后执行并自动解锁旧库: oldDel=%v saw=%v err=%v", res.OldDeleted(), resolveSawTargetPrompt.Load(), err)
	}
	mustAssertSecretEquals(t, mh.vBeta, rNew, "dyn-new-val")
	assertSecretAbsent(t, mh.vAlpha, rOld)
}

func assertNonInteractiveSagaPreservesVaultLocked(t *testing.T, ctx context.Context) {
	t.Helper()
	h := newCredHarness(t, inventory.EmptyGraph(), true)
	mustInitAndLockVault(t, ctx, h.vault, "master-pass-ni")
	recUI := newScriptedRecordInteraction(true, "master-pass-ni")
	svc := mustNewCredSvc(t, credential.ServiceConfig{
		Gate: h.gate, Vault: h.vault, VaultControl: h.vault, Store: h.store,
		Interaction: recUI, Clock: h.clock, Entropy: h.rng.Fork(),
	})
	ref := mustRef(t, "sim-aes256gcm", "ni-locked")
	_, err := svc.ExecuteVaultSagaFromBytes(ctx, credential.VaultSagaRequest{
		NewRef: ref,
		MutateGraph: func(_ context.Context, snap ports.InventorySnapshot, _ secret.Ref) (inventory.Graph, error) {
			return snap.Graph(), nil
		},
	}, []byte("raw-val"))
	if !errors.Is(err, credential.ErrSagaRolledBack) || !errors.Is(err, ports.ErrVaultLocked) || len(recUI.snapshotPrompts()) != 0 {
		t.Fatalf("非交互 ExecuteVaultSagaFromBytes 须零弹窗并返 ErrVaultLocked: err=%v prompts=%d", err, len(recUI.snapshotPrompts()))
	}
}

func TestAutoUnlock_DeleteSecretAndGCInteractiveAndFailClosed(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	t.Run("delete_secret_interactive_unlocks_and_deletes_unreferenced", func(t *testing.T) {
		assertDeleteSecretInteractiveAutoUnlock(t, ctx)
	})
	t.Run("delete_secret_fail_closed_exclusions", func(t *testing.T) {
		assertDeleteSecretFailClosedExclusions(t, ctx)
	})
	t.Run("gc_interactive_unlocks_unique_stores_once_and_non_interactive_fails_locked", func(t *testing.T) {
		assertGCInteractiveAndNonInteractive(t, ctx)
	})
}

func assertDeleteSecretInteractiveAutoUnlock(t *testing.T, ctx context.Context) {
	t.Helper()
	rUsed := mustRef(t, "sim-aes256gcm", "del-used")
	rFree := mustRef(t, "sim-aes256gcm", "del-free")
	g0 := buildFiveLocationGraph(t, rUsed, mustRef(t, "sim-aes256gcm", "k"), mustRef(t, "sim-aes256gcm", "t"), mustRef(t, "sim-aes256gcm", "r"), mustRef(t, "sim-aes256gcm", "p"))
	h := newCredHarness(t, g0, false)
	mustPutSecret(t, h.vault, rUsed, "used-val")
	mustPutSecret(t, h.vault, rFree, "free-val")
	if err := h.vault.Lock(ctx); err != nil {
		t.Fatalf("Lock: %v", err)
	}

	recUI := newScriptedRecordInteraction(true, "sim-default-master")
	svc := mustNewCredSvc(t, credential.ServiceConfig{
		Gate: h.gate, Vault: h.vault, VaultControl: h.vault, Store: h.store,
		Interaction: recUI, Clock: h.clock, Entropy: h.rng.Fork(),
	})

	if err := svc.DeleteSecret(ctx, credential.DeleteSecretRequest{Ref: rUsed}); !errors.Is(err, credential.ErrSecretStillReferenced) || len(recUI.snapshotPrompts()) != 0 {
		t.Fatalf("在用凭据应先报 ErrSecretStillReferenced 且零解锁弹窗: err=%v prompts=%d", err, len(recUI.snapshotPrompts()))
	}
	if err := svc.DeleteSecret(ctx, credential.DeleteSecretRequest{Ref: rFree}); err != nil {
		t.Fatalf("交互式 DeleteSecret 自动解锁删除失败: %v", err)
	}
	if len(recUI.snapshotPrompts()) != 1 || h.vault.IsLocked() {
		t.Fatalf("期望恰好 1 次解锁弹窗并解锁: prompts=%d locked=%v", len(recUI.snapshotPrompts()), h.vault.IsLocked())
	}
	assertSecretAbsent(t, h.vault, rFree)
}

type deleteFailClosedCase struct {
	name           string
	canInteract    bool
	strictAgent    bool
	nonInteractive bool
	keyFileMode    bool
}

func assertDeleteSecretFailClosedExclusions(t *testing.T, ctx context.Context) {
	t.Helper()
	rFree := mustRef(t, "sim-aes256gcm", "del-fc-free")
	cases := []deleteFailClosedCase{
		{name: "cannot_interact_tui_blocked", canInteract: false},
		{name: "strict_agent", canInteract: true, strictAgent: true},
		{name: "store_non_interactive", canInteract: true, nonInteractive: true},
		{name: "store_key_file", canInteract: true, keyFileMode: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runDeleteFailClosedCase(t, ctx, rFree, tc)
		})
	}
}

func runDeleteFailClosedCase(t *testing.T, ctx context.Context, rFree secret.Ref, tc deleteFailClosedCase) {
	t.Helper()
	h := newCredHarness(t, inventory.EmptyGraph(), false)
	mustPutSecret(t, h.vault, rFree, "val")
	if tc.nonInteractive {
		h.vault.SetNonInteractive(true)
	}
	if tc.keyFileMode {
		h.vault.SetUnlockMode(ports.VaultUnlockModeKeyFile)
	}
	_ = h.vault.Lock(ctx)
	g := resolveTestGateProfile(t, h, tc.strictAgent)
	recUI := newScriptedRecordInteraction(tc.canInteract, "sim-default-master")
	svc := mustNewCredSvc(t, credential.ServiceConfig{
		Gate: g, Vault: h.vault, VaultControl: h.vault, Store: h.store,
		Interaction: recUI, Clock: h.clock, Entropy: h.rng.Fork(),
	})
	approver := sim.NewSimApprovalPort(true, ports.ApprovalChannelTTY)
	approver.SetDecision(ports.ApprovalDecisionApproved)
	err := svc.DeleteSecret(ctx, credential.DeleteSecretRequest{Ref: rFree, Approver: approver})
	if !errors.Is(err, ports.ErrVaultLocked) || len(recUI.snapshotPrompts()) != 0 || !h.vault.IsLocked() {
		t.Fatalf("%s 须零弹窗保持锁定并返 ErrVaultLocked: err=%v prompts=%d locked=%v", tc.name, err, len(recUI.snapshotPrompts()), h.vault.IsLocked())
	}
}

func resolveTestGateProfile(t *testing.T, h *credHarness, strictAgent bool) *gate.Gate {
	t.Helper()
	if !strictAgent {
		return h.gate
	}
	pol, _ := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{ApprovalThreshold: security.RiskDangerous})
	g, err := gate.NewGate(gate.GateConfig{
		Profile: gate.PolicyProfileStrictAgent, Policy: pol, AuditSink: h.audit,
		Clock: h.clock, Entropy: h.rng.Fork(),
	})
	if err != nil {
		t.Fatalf("NewGate(strict): %v", err)
	}
	return g
}

func assertGCInteractiveAndNonInteractive(t *testing.T, ctx context.Context) {
	t.Helper()
	rUsed := mustRef(t, "alpha", "gc-used")
	rFreeA1 := mustRef(t, "alpha", "gc-free-a1")
	rFreeA2 := mustRef(t, "alpha", "gc-free-a2")
	rFreeB1 := mustRef(t, "beta", "gc-free-b1")
	g0 := mustBuildMultiStoreGraph(t, rUsed, []string{"alpha", "beta"})
	mh := newMultiStoreHarness(t, g0, false, false)
	mustInitAndLockVault(t, ctx, mh.vAlpha, "alpha-pass")
	mustInitAndLockVault(t, ctx, mh.vBeta, "beta-pass")
	_ = secret.WithBytes([]byte("alpha-pass"), func(box *secret.SecretBox) error { return mh.vAlpha.Unlock(ctx, box) })
	_ = secret.WithBytes([]byte("beta-pass"), func(box *secret.SecretBox) error { return mh.vBeta.Unlock(ctx, box) })
	mustPutSecret(t, mh.vAlpha, rUsed, "u")
	mustPutSecret(t, mh.vAlpha, rFreeA1, "a1")
	mustPutSecret(t, mh.vAlpha, rFreeA2, "a2")
	mustPutSecret(t, mh.vBeta, rFreeB1, "b1")
	_ = mh.vAlpha.Lock(ctx)
	_ = mh.vBeta.Lock(ctx)

	routed := &storeRoutedSimVault{stores: map[string]*sim.SimVault{"alpha": mh.vAlpha, "beta": mh.vBeta}}
	nonInterUI := newScriptedRecordInteraction(false, "alpha-pass", "beta-pass")
	nonInterSvc := mustNewCredSvc(t, credential.ServiceConfig{
		Gate: mh.gate, Vault: routed, VaultControlRouter: mh.router, Store: mh.store,
		Interaction: nonInterUI, Clock: mh.clk, Entropy: mh.rng.Fork(), KnownStores: []string{"alpha", "beta"},
	})
	if _, err := nonInterSvc.GCUnreferencedSecrets(ctx, credential.GCUnreferencedRequest{
		Candidates: []secret.Ref{rUsed, rFreeA1},
	}); !errors.Is(err, ports.ErrVaultLocked) || len(nonInterUI.snapshotPrompts()) != 0 {
		t.Fatalf("非交互 GC 须零弹窗并返 ErrVaultLocked: err=%v prompts=%d", err, len(nonInterUI.snapshotPrompts()))
	}

	recUI := newScriptedRecordInteraction(true, "alpha-pass", "beta-pass")
	interSvc := mustNewCredSvc(t, credential.ServiceConfig{
		Gate: mh.gate, Vault: routed, VaultControlRouter: mh.router, Store: mh.store,
		Interaction: recUI, Clock: mh.clk, Entropy: mh.rng.Fork(), KnownStores: []string{"alpha", "beta"},
	})
	if resOnlyUsed, err := interSvc.GCUnreferencedSecrets(ctx, credential.GCUnreferencedRequest{
		Candidates: []secret.Ref{rUsed},
	}); err != nil || len(resOnlyUsed.Deleted) != 0 || len(recUI.snapshotPrompts()) != 0 {
		t.Fatalf("全在用候选 GC 不应触发解锁弹窗: res=%+v err=%v prompts=%d", resOnlyUsed, err, len(recUI.snapshotPrompts()))
	}

	gcRes, err := interSvc.GCUnreferencedSecrets(ctx, credential.GCUnreferencedRequest{
		Candidates: []secret.Ref{rUsed, rFreeA1, rFreeA2, rFreeB1},
	})
	if err != nil || len(gcRes.Deleted) != 3 || len(gcRes.Retained) != 1 {
		t.Fatalf("交互式多库 GC 失配: deleted=%v retained=%v err=%v", gcRes.Deleted, gcRes.Retained, err)
	}
	if len(recUI.snapshotPrompts()) != 2 {
		t.Fatalf("2 个独立锁库期望恰好弹窗 2 次，实际=%d", len(recUI.snapshotPrompts()))
	}
}

func TestAutoUnlock_DoctorAndWithSecretNeverPrompt(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	ref := mustRef(t, "sim-aes256gcm", "doc-ws-pass")
	g0 := buildFiveLocationGraph(t, ref, mustRef(t, "sim-aes256gcm", "k"), mustRef(t, "sim-aes256gcm", "t"), mustRef(t, "sim-aes256gcm", "r"), mustRef(t, "sim-aes256gcm", "p"))
	h := newCredHarness(t, g0, false)
	mustPutSecret(t, h.vault, ref, "pw-val")
	if err := h.vault.Lock(ctx); err != nil {
		t.Fatalf("Lock: %v", err)
	}
	recUI := newScriptedRecordInteraction(true, "sim-default-master")
	svc := mustNewCredSvc(t, credential.ServiceConfig{
		Gate: h.gate, Vault: h.vault, VaultControl: h.vault, Store: h.store,
		Interaction: recUI, Clock: h.clock, Entropy: h.rng.Fork(),
	})

	if _, err := svc.Doctor(ctx, credential.DoctorRequest{}); err != nil {
		t.Fatalf("Doctor: %v", err)
	}
	if err := svc.WithSecret(ctx, credential.WithSecretRequest{Ref: ref}, func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrVaultLocked) {
		t.Fatalf("WithSecret 锁库期望 ErrVaultLocked，实际=%v", err)
	}
	if len(recUI.snapshotPrompts()) != 0 || !h.vault.IsLocked() {
		t.Fatalf("Doctor 与 WithSecret 严禁触发解锁弹窗: prompts=%d locked=%v", len(recUI.snapshotPrompts()), h.vault.IsLocked())
	}
}
