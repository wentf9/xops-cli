package credential_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/usecase/credential"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestVaultSaga_M10_ResolveOldRefsAfterPromptSingleGateAndTOCTOUFree(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	rOld1 := mustRef(t, "sim-aes256gcm", "m10-old-1")
	rOld2 := mustRef(t, "sim-aes256gcm", "m10-old-2")
	rNew1 := mustRef(t, "sim-aes256gcm", "m10-new-1")
	rNew2 := mustRef(t, "sim-aes256gcm", "m10-new-2")
	g0 := buildFiveLocationGraph(t, rOld1, mustRef(t, "sim-aes256gcm", "k"), mustRef(t, "sim-aes256gcm", "t"), mustRef(t, "sim-aes256gcm", "r"), mustRef(t, "sim-aes256gcm", "p"))
	h := newCredHarness(t, g0, false)
	mustPutSecret(t, h.vault, rOld1, "old-secret-1")
	mustPutSecret(t, h.vault, rOld2, "old-secret-2")

	svc := assertResolveOldRefsRunsAfterPrompt(t, ctx, h, rOld1, rOld2, rNew1)
	assertResolveOldRefsPinsCASRevision(t, ctx, h, svc, rNew1, rNew2)
}

func assertResolveOldRefsRunsAfterPrompt(t *testing.T, ctx context.Context, h *credHarness, rOld1, rOld2, rNew1 secret.Ref) *credential.Service {
	t.Helper()
	var promptRan atomic.Bool
	var resolveSawAfterPrompt atomic.Bool
	hookUI := &promptHookInteraction{
		base: h.ui,
		onPrompt: func(c context.Context) {
			promptRan.Store(true)
			swapGraphSecretInStore(t, c, h.store, rOld1, rOld2)
		},
	}
	svc := mustBuildCredServiceWithUI(t, h, hookUI)
	h.ui.SetReplies("", []byte("rotated-secret-v1"))
	promptReq, err := ports.NewSecretPromptRequest(ports.SecretPromptRequestSpec{Title: "Enroll", Prompt: "Enter secret"})
	if err != nil {
		t.Fatalf("NewSecretPromptRequest: %v", err)
	}
	res, err := svc.ExecuteVaultSagaInteractive(ctx, credential.InteractiveVaultSagaRequest{
		Prompt: promptReq,
		Saga: credential.VaultSagaRequest{
			NewRef: rNew1,
			ResolveOldRefs: func(_ context.Context, snap ports.InventorySnapshot) (algebraic.Option[secret.Ref], []secret.Ref, error) {
				resolveSawAfterPrompt.Store(promptRan.Load())
				if len(snap.Graph().FindSecretReferences(rOld2)) > 0 {
					return algebraic.Some(rOld2), nil, nil
				}
				return algebraic.Some(rOld1), nil, nil
			},
			MutateGraph: rotateMutator(rOld2),
		},
	})
	if err != nil || !res.IsValid() || !res.OldDeleted() {
		t.Fatalf("采密后解析最新快照应成功轮换并回收 rOld2: res=%+v err=%v", res, err)
	}
	if !resolveSawAfterPrompt.Load() {
		t.Fatal("M10 回归：ResolveOldRefs 必须在 PromptSecret 采密完成后才执行")
	}
	if gotOld, ok := res.OldRef().Get(); !ok || !gotOld.Equal(rOld2) {
		t.Fatalf("M10 回归：ResolveOldRefs 应解析采密后最新 rOld2，实际=(%v, %s)", ok, gotOld)
	}
	assertSecretAbsent(t, h.vault, rOld2)
	return svc
}

func swapGraphSecretInStore(t *testing.T, ctx context.Context, store ports.InventoryStore, fromRef, toRef secret.Ref) {
	t.Helper()
	snap, err := store.Load(ctx)
	if err != nil {
		t.Errorf("Load during prompt: %v", err)
		return
	}
	gUpdated, _, err := credential.ReplaceSecretRefInGraph(snap.Graph(), fromRef, toRef)
	if err != nil {
		t.Errorf("ReplaceSecretRefInGraph during prompt: %v", err)
		return
	}
	if _, err := store.CommitCAS(ctx, snap.Revision(), gUpdated); err != nil {
		t.Errorf("CommitCAS during prompt: %v", err)
	}
}

func assertResolveOldRefsPinsCASRevision(t *testing.T, ctx context.Context, h *credHarness, svc *credential.Service, rCur, rNext secret.Ref) {
	t.Helper()
	res2, err2 := svc.ExecuteVaultSagaFromBytes(ctx, credential.VaultSagaRequest{
		NewRef: rNext,
		ResolveOldRefs: func(_ context.Context, _ ports.InventorySnapshot) (algebraic.Option[secret.Ref], []secret.Ref, error) {
			return algebraic.Some(rCur), nil, nil
		},
		VerifyNewRef: func(c context.Context, _ secret.Ref) error {
			snap, lErr := h.store.Load(c)
			if lErr != nil {
				return lErr
			}
			_, cErr := h.store.CommitCAS(c, snap.Revision(), snap.Graph())
			return cErr
		},
		MutateGraph: rotateMutator(rCur),
	}, []byte("conflict-secret-v2"))
	if !errors.Is(err2, credential.ErrSagaRolledBack) || !errors.Is(err2, ports.ErrRevisionConflict) || !res2.Compensated() {
		t.Fatalf("M10 TOCTOU 回归：ResolveOldRefs 后并发修改必须触发 ErrRevisionConflict 并补偿删除新凭据: kind=%s comp=%v err=%v",
			res2.StateKind(), res2.Compensated(), err2)
	}
	assertSecretAbsent(t, h.vault, rNext)
}

type promptHookInteraction struct {
	base     ports.InteractionPort
	onPrompt func(context.Context)
}

func (p *promptHookInteraction) CanInteract() bool { return p.base.CanInteract() }
func (p *promptHookInteraction) Confirm(ctx context.Context, req ports.ConfirmRequest) (security.Verdict, error) {
	return p.base.Confirm(ctx, req)
}
func (p *promptHookInteraction) PromptText(ctx context.Context, req ports.TextPromptRequest) (string, error) {
	return p.base.PromptText(ctx, req)
}

//xops:syncclosure
//xops:borrowed
func (p *promptHookInteraction) PromptSecret(ctx context.Context, req ports.SecretPromptRequest, fn func(*secret.SecretBox) error) error {
	if p.onPrompt != nil {
		p.onPrompt(ctx)
	}
	return p.base.PromptSecret(ctx, req, func(box *secret.SecretBox) error {
		return fn(box)
	})
}

func mustBuildCredServiceWithUI(t *testing.T, h *credHarness, ui ports.InteractionPort) *credential.Service {
	t.Helper()
	svc, err := credential.NewService(credential.ServiceConfig{
		Gate: h.gate, Vault: h.vault, VaultControl: h.vault, Store: h.store,
		Interaction: ui, Clock: h.clock, Entropy: h.rng.Fork(),
	})
	if err != nil {
		t.Fatalf("credential.NewService: %v", err)
	}
	return svc
}

func TestVaultSaga_H1AndH2_LiveRefGuardAndPreWriteExpectedRevision(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	rPass := mustRef(t, "sim-aes256gcm", "h1-live-pass")
	rOtherLive := mustRef(t, "sim-aes256gcm", "h1-other-live-key")
	rFresh := mustRef(t, "sim-aes256gcm", "h1-fresh-ref")
	rStaleNew := mustRef(t, "sim-aes256gcm", "h2-stale-new")
	g0 := buildFiveLocationGraph(t, rPass, rOtherLive, mustRef(t, "sim-aes256gcm", "t"), mustRef(t, "sim-aes256gcm", "r"), mustRef(t, "sim-aes256gcm", "p"))
	h := newCredHarness(t, g0, false)
	mustPutSecret(t, h.vault, rPass, "prod-pass-orig")
	mustPutSecret(t, h.vault, rOtherLive, "prod-key-orig")

	res1, err1 := h.svc.ExecuteVaultSagaFromBytes(ctx, credential.VaultSagaRequest{
		NewRef:      rOtherLive,
		MutateGraph: rotateMutator(rPass),
	}, []byte("overwrite-attempt-1"))
	if !errors.Is(err1, credential.ErrInvalidRequest) || !errors.Is(err1, credential.ErrSecretStillReferenced) || res1.IsValid() {
		t.Fatalf("HIGH #1 回归：NewRef 命中全图在用凭据须写前拒载: res=%+v err=%v", res1, err1)
	}
	mustAssertSecretEquals(t, h.vault, rOtherLive, "prod-key-orig")

	rExtraOnly := mustRef(t, "sim-aes256gcm", "h1-extra-only")
	res2, err2 := h.svc.ExecuteVaultSagaFromBytes(ctx, credential.VaultSagaRequest{
		NewRef: rExtraOnly,
		ResolveOldRefs: func(_ context.Context, _ ports.InventorySnapshot) (algebraic.Option[secret.Ref], []secret.Ref, error) {
			return algebraic.Some(rPass), []secret.Ref{rExtraOnly}, nil
		},
		MutateGraph: rotateMutator(rPass),
	}, []byte("overwrite-attempt-2"))
	if !errors.Is(err2, credential.ErrInvalidRequest) || res2.IsValid() {
		t.Fatalf("HIGH #1 回归：NewRef 等于 extra 旧引用须写前拒载: res=%+v err=%v", res2, err2)
	}
	assertSecretAbsent(t, h.vault, rExtraOnly)

	res3, err3 := h.svc.ExecuteVaultSagaFromBytes(ctx, credential.VaultSagaRequest{
		NewRef: rPass,
		ResolveOldRefs: func(_ context.Context, _ ports.InventorySnapshot) (algebraic.Option[secret.Ref], []secret.Ref, error) {
			return algebraic.Some(rPass), nil, nil
		},
		MutateGraph: rotateMutator(rPass),
	}, []byte("overwrite-attempt-3"))
	if !errors.Is(err3, credential.ErrInvalidRequest) || res3.IsValid() {
		t.Fatalf("HIGH #1 回归：NewRef 等于 primary 旧引用须写前拒载: res=%+v err=%v", res3, err3)
	}
	mustAssertSecretEquals(t, h.vault, rPass, "prod-pass-orig")

	staleRev, _ := ports.ParseRevision("rev-explicit-stale")
	var resolveCalled atomic.Bool
	res4, err4 := h.svc.ExecuteVaultSagaFromBytes(ctx, credential.VaultSagaRequest{
		NewRef:           rStaleNew,
		ExpectedRevision: algebraic.Some(staleRev),
		ResolveOldRefs: func(_ context.Context, _ ports.InventorySnapshot) (algebraic.Option[secret.Ref], []secret.Ref, error) {
			resolveCalled.Store(true)
			return algebraic.Some(rPass), nil, nil
		},
		MutateGraph: rotateMutator(rPass),
	}, []byte("stale-rev-secret"))
	if !errors.Is(err4, ports.ErrRevisionConflict) || res4.IsValid() || resolveCalled.Load() {
		t.Fatalf("HIGH #2 回归：显式过期 ExpectedRevision 须立即返 ErrRevisionConflict 且不写 Vault/不调用 ResolveOldRefs: res=%+v called=%v err=%v",
			res4, resolveCalled.Load(), err4)
	}
	assertSecretAbsent(t, h.vault, rStaleNew)

	curSnap, _ := h.store.Load(ctx)
	resOK, errOK := h.svc.ExecuteVaultSagaFromBytes(ctx, credential.VaultSagaRequest{
		NewRef:           rFresh,
		ExpectedRevision: algebraic.Some(curSnap.Revision()),
		OldRef:           algebraic.Some(rPass),
		MutateGraph:      rotateMutator(rPass),
	}, []byte("fresh-rotated-secret"))
	if errOK != nil || !resOK.IsValid() || !resOK.OldDeleted() {
		t.Fatalf("正例轮换失败: res=%+v err=%v", resOK, errOK)
	}
}
