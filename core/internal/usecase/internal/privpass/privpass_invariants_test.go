package privpass_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/privpass"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestExecute_PromptDenyBlocksImmediateDeferredAndFallbacks(t *testing.T) {
	ctx := context.Background()
	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	agentHop := mustHop(t, agentAuth, false)
	loginRef, _ := secret.ParseRef("vault/login-deny")
	pwAuth, _ := inventory.NewAuthPassword(loginRef)
	pwHop := mustHop(t, pwAuth, false)
	ui := &stubInteraction{canInteract: true, reply: "must-never-prompt"}

	// 1. Deny 阻断无静态凭据的即时与延迟弹窗（即使 DeferPrompt=true 且终端可交互）。
	for _, deferPrompt := range []bool{false, true} {
		res := privpass.Execute(ctx, privpass.Spec{
			Sources:     privpass.CredentialSources{PromptMode: ports.PrivilegePromptDeny, TargetHop: agentHop},
			DeferPrompt: deferPrompt,
			MethodLabel: "sudo",
			NodeID:      "web-01",
			Interaction: ui,
		}, func(box *secret.SecretBox, in privpass.AttemptInput) privpass.AttemptResult[string] {
			if box != nil || in.WillRetryOnAuth {
				t.Fatalf("Deny 态不得传入凭据或标记 WillRetryOnAuth: box=%v in=%+v", box != nil, in)
			}
			return privpass.AttemptResult[string]{
				Value:        "denied-attempt",
				ProbedMethod: ports.PrivilegeMethodSudo,
				Err:          domi18n.EF(ports.ErrAuthFailed, domi18n.KeyPrivPasswordRequired),
			}
		})
		if !errors.Is(res.Err, ports.ErrAuthFailed) || !res.ErrFromAttempt || res.Value != "denied-attempt" || res.NeedsPromptRetry || ui.calls != 0 {
			t.Fatalf("Deny(defer=%v) 须阻断一切弹窗与延迟重试: res=%+v ui=%d", deferPrompt, res, ui.calls)
		}
	}

	// 2. Deny 下隐式登录密码被拒与锁库均零弹窗，锁库覆写 ErrVaultLocked 时 ErrFromAttempt=false 且零值 Value。
	assertPromptDenyLoginFallbackCases(t, ctx, loginRef, pwHop, ui)
}

func assertPromptDenyLoginFallbackCases(t *testing.T, ctx context.Context, loginRef secret.Ref, pwHop plan.HopSpec, ui *stubInteraction) {
	t.Helper()
	vault := &stubVault{secrets: map[string]string{loginRef.String(): "wrong-login-pw"}}
	resRej := privpass.Execute(ctx, privpass.Spec{
		Sources:            privpass.CredentialSources{PromptMode: ports.PrivilegePromptDeny, TargetHop: pwHop},
		AllowLoginFallback: true,
		DeferPrompt:        true,
		MethodLabel:        "sudo",
		NodeID:             "web-01",
		Vault:              vault,
		Interaction:        ui,
	}, func(_ *secret.SecretBox, in privpass.AttemptInput) privpass.AttemptResult[string] {
		if !in.LoginFallbackOnly || in.WillRetryOnAuth {
			t.Fatalf("Deny 隐式登录回退状态异常: %+v", in)
		}
		return privpass.AttemptResult[string]{
			Value:        "rej-val",
			ProbedMethod: ports.PrivilegeMethodSudo,
			Err:          domi18n.EF(ports.ErrAuthFailed, domi18n.KeyPrivAuthRejected),
		}
	})
	if !errors.Is(resRej.Err, ports.ErrAuthFailed) || !resRej.ErrFromAttempt || resRej.Value != "rej-val" || resRej.NeedsPromptRetry || ui.calls != 0 {
		t.Fatalf("Deny 隐式拒密不得弹窗或延迟重试: res=%+v ui=%d", resRej, ui.calls)
	}

	lockedVault := &stubVault{err: ports.ErrVaultLocked}
	resLocked := privpass.Execute(ctx, privpass.Spec{
		Sources:            privpass.CredentialSources{PromptMode: ports.PrivilegePromptDeny, TargetHop: pwHop},
		AllowLoginFallback: true,
		DeferPrompt:        true,
		MethodLabel:        "sudo",
		NodeID:             "web-01",
		Vault:              lockedVault,
		Interaction:        ui,
	}, func(_ *secret.SecretBox, in privpass.AttemptInput) privpass.AttemptResult[string] {
		if in.WillRetryOnAuth {
			t.Fatalf("Deny 锁库试探 WillRetryOnAuth 须为 false: %+v", in)
		}
		return privpass.AttemptResult[string]{
			Value:        "stale-round1",
			ProbedMethod: ports.PrivilegeMethodSudo,
			Err:          domi18n.EF(ports.ErrAuthFailed, domi18n.KeyPrivPasswordRequired),
		}
	})
	if !errors.Is(resLocked.Err, ports.ErrVaultLocked) || resLocked.ErrFromAttempt || resLocked.Value != "" || resLocked.NeedsPromptRetry || ui.calls != 0 {
		t.Fatalf("Deny 锁库覆写须返回 ErrVaultLocked 且 ErrFromAttempt=false + 零值 Value: res=%+v ui=%d", resLocked, ui.calls)
	}
}

func TestExecute_LoginFallbackPostCallbackVaultErrNeverSwallowed(t *testing.T) {
	ctx := context.Background()
	loginRef, _ := secret.ParseRef("vault/login-post-err")
	pwAuth, _ := inventory.NewAuthPassword(loginRef)
	hop := mustHop(t, pwAuth, false)
	postErr := domi18n.EF(ports.ErrCorruptData, domi18n.KeyCommonInternalError)

	// 1. ADR-016：attempt 已进入并返回 nil，WithSecret 回调收尾返回 vaultErr ->
	// 绝不吞错，且必须保留 res.Value 与 ErrFromAttempt=true，防止外层把已执行命令误合成为 OutcomeNotStarted。
	vault1 := &stubVault{
		secrets:       map[string]string{loginRef.String(): "ok-pw"},
		postCallbackE: postErr,
	}
	res1 := privpass.Execute(ctx, privpass.Spec{
		Sources:            privpass.CredentialSources{TargetHop: hop},
		AllowLoginFallback: true,
		MethodLabel:        "sudo",
		NodeID:             "web-01",
		Vault:              vault1,
	}, func(*secret.SecretBox, privpass.AttemptInput) privpass.AttemptResult[string] {
		return privpass.AttemptResult[string]{Value: "attempt-ok", ProbedMethod: ports.PrivilegeMethodSudo}
	})
	if !errors.Is(res1.Err, ports.ErrCorruptData) || !res1.ErrFromAttempt || res1.Value != "attempt-ok" {
		t.Fatalf("ADR-016：entered==true 且回调后 vaultErr 必须保留 Value 与 ErrFromAttempt=true 并暴露 vaultErr: res=%+v", res1)
	}

	// 2. attempt 返回非空错误且 WithSecret 回调后也有错误 -> 优先保留 attempt 错误且 ErrFromAttempt=true。
	attemptErr := domi18n.EF(ports.ErrPermissionDenied, domi18n.KeyPrivPermissionDenied)
	res2 := privpass.Execute(ctx, privpass.Spec{
		Sources:            privpass.CredentialSources{TargetHop: hop},
		AllowLoginFallback: true,
		MethodLabel:        "sudo",
		NodeID:             "web-01",
		Vault:              vault1,
	}, func(*secret.SecretBox, privpass.AttemptInput) privpass.AttemptResult[string] {
		return privpass.AttemptResult[string]{Value: "attempt-denied", ProbedMethod: ports.PrivilegeMethodSudo, Err: attemptErr}
	})
	if !errors.Is(res2.Err, ports.ErrPermissionDenied) || !res2.ErrFromAttempt || res2.Value != "attempt-denied" {
		t.Fatalf("attempt 错误应优先保留且 ErrFromAttempt=true: res=%+v", res2)
	}

	// 3. 显式 RequestRef 与 PromptSecret 回调收尾错误同样严守 ADR-016（保留 Value + ErrFromAttempt=true + 暴露 outerErr），
	// 且隐式回退即使 vaultErr 携带认证哨兵也绝不重试已成功的 attempt。
	assertScopedPostCallbackPreservesValue(t, ctx, loginRef, hop, vault1, postErr)
}

func assertScopedPostCallbackPreservesValue(
	t *testing.T, ctx context.Context, ref secret.Ref, hop plan.HopSpec, vault *stubVault, postErr error,
) {
	t.Helper()
	resExplicit := privpass.Execute(ctx, privpass.Spec{
		Sources: privpass.CredentialSources{RequestRef: algebraic.Some(ref), TargetHop: hop}, MethodLabel: "sudo", NodeID: "web-01", Vault: vault,
	}, func(*secret.SecretBox, privpass.AttemptInput) privpass.AttemptResult[string] {
		return privpass.AttemptResult[string]{Value: "explicit-ok", ProbedMethod: ports.PrivilegeMethodSudo}
	})
	if !errors.Is(resExplicit.Err, ports.ErrCorruptData) || !resExplicit.ErrFromAttempt || resExplicit.Value != "explicit-ok" {
		t.Fatalf("显式 Ref 回调后 vaultErr 须保留 Value 且 ErrFromAttempt=true: res=%+v", resExplicit)
	}
	resPrompt := privpass.Execute(ctx, privpass.Spec{
		Sources: privpass.CredentialSources{PromptMode: ports.PrivilegePromptForce, TargetHop: hop}, MethodLabel: "sudo", NodeID: "web-01",
		Interaction: &stubInteraction{canInteract: true, reply: "prompt-pw", postCallbackE: postErr},
	}, func(*secret.SecretBox, privpass.AttemptInput) privpass.AttemptResult[string] {
		return privpass.AttemptResult[string]{Value: "prompt-ok", ProbedMethod: ports.PrivilegeMethodSudo}
	})
	if !errors.Is(resPrompt.Err, ports.ErrCorruptData) || !resPrompt.ErrFromAttempt || resPrompt.Value != "prompt-ok" {
		t.Fatalf("PromptSecret 回调后错误须保留 Value 且 ErrFromAttempt=true: res=%+v", resPrompt)
	}
	authPostVault := &stubVault{secrets: map[string]string{ref.String(): "ok-pw"}, postCallbackE: domi18n.EF(ports.ErrAuthFailed, domi18n.KeyPrivAuthRejected)}
	retryUI := &stubInteraction{canInteract: true, reply: "must-not-retry"}
	resNoRetry := privpass.Execute(ctx, privpass.Spec{
		Sources: privpass.CredentialSources{TargetHop: hop}, AllowLoginFallback: true, MethodLabel: "sudo", NodeID: "web-01", Vault: authPostVault, Interaction: retryUI,
	}, func(*secret.SecretBox, privpass.AttemptInput) privpass.AttemptResult[string] {
		return privpass.AttemptResult[string]{Value: "already-ran", ProbedMethod: ports.PrivilegeMethodSudo}
	})
	if !errors.Is(resNoRetry.Err, ports.ErrAuthFailed) || !resNoRetry.ErrFromAttempt || resNoRetry.Value != "already-ran" || retryUI.calls != 0 {
		t.Fatalf("attempt 成功后回调尾错误绝不可触发重试弹窗: res=%+v ui=%d", resNoRetry, retryUI.calls)
	}
}

func TestExecute_ErrFromAttemptAndZeroValueOnPrivpassOverrides(t *testing.T) {
	ctx := context.Background()
	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	hop := mustHop(t, agentAuth, false)

	// 1. 首轮 attempt 返回非零 Value + 缺密，次轮用户取消弹窗 -> ErrFromAttempt=false 且不得泄漏首轮 Value。
	cancelUI := &stubInteraction{canInteract: true, err: ports.ErrInteractionCanceled}
	resCancel := privpass.Execute(ctx, privpass.Spec{
		Sources:     privpass.CredentialSources{TargetHop: hop},
		MethodLabel: "sudo",
		NodeID:      "web-01",
		Interaction: cancelUI,
	}, func(_ *secret.SecretBox, in privpass.AttemptInput) privpass.AttemptResult[string] {
		if !in.WillRetryOnAuth {
			t.Fatalf("首轮应标记 WillRetryOnAuth=true: %+v", in)
		}
		return privpass.AttemptResult[string]{
			Value:        "stale-round1-value",
			ProbedMethod: ports.PrivilegeMethodSudo,
			Err:          domi18n.EF(ports.ErrAuthFailed, domi18n.KeyPrivPasswordRequired),
		}
	})
	if !errors.Is(resCancel.Err, ports.ErrInteractionCanceled) || resCancel.ErrFromAttempt || resCancel.Value != "" {
		t.Fatalf("取消弹窗须返回 ErrFromAttempt=false 与零值 Value: res=%+v", resCancel)
	}

	// 2. PromptGuard 加锁因 ctx 取消失败 -> ErrFromAttempt=false 且零值 Value。
	guard := conc.NewCtxMutex()
	if err := guard.Lock(ctx); err != nil {
		t.Fatalf("guard.Lock: %v", err)
	}
	defer guard.Unlock()
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	resGuard := privpass.Execute(canceledCtx, privpass.Spec{
		Sources:     privpass.CredentialSources{PromptMode: ports.PrivilegePromptForce, TargetHop: hop},
		MethodLabel: "sudo",
		NodeID:      "web-01",
		Interaction: &stubInteraction{canInteract: true, reply: "unused"},
		PromptGuard: guard,
	}, func(*secret.SecretBox, privpass.AttemptInput) privpass.AttemptResult[string] {
		t.Fatal("PromptGuard 锁失败时不得调用 attempt")
		return privpass.AttemptResult[string]{}
	})
	if !errors.Is(resGuard.Err, context.Canceled) || resGuard.ErrFromAttempt || resGuard.Value != "" {
		t.Fatalf("PromptGuard 锁失败须返回 ErrFromAttempt=false 与零值 Value: res=%+v", resGuard)
	}

	// 3. 显式凭据缺 SecretVault、nil ctx、nil attempt 及非认证硬拒绝均满足精确归属。
	assertMissingDepAndHardDenials(t, ctx, hop)
}

func assertMissingDepAndHardDenials(t *testing.T, ctx context.Context, hop plan.HopSpec) {
	t.Helper()
	reqRef, _ := secret.ParseRef("vault/explicit")
	resNoVault := privpass.Execute(ctx, privpass.Spec{
		Sources:     privpass.CredentialSources{RequestRef: algebraic.Some(reqRef), TargetHop: hop},
		MethodLabel: "sudo",
	}, func(*secret.SecretBox, privpass.AttemptInput) privpass.AttemptResult[string] {
		t.Fatal("缺 Vault 时不得调用 attempt")
		return privpass.AttemptResult[string]{}
	})
	if !errors.Is(resNoVault.Err, ports.ErrUnsupported) || resNoVault.ErrFromAttempt || resNoVault.Value != "" {
		t.Fatalf("缺 SecretVault 须返回 ErrFromAttempt=false: res=%+v", resNoVault)
	}

	var nilCtx context.Context
	resNilCtx := privpass.Execute[string](nilCtx, privpass.Spec{MethodLabel: "sudo"}, func(*secret.SecretBox, privpass.AttemptInput) privpass.AttemptResult[string] {
		return privpass.AttemptResult[string]{}
	})
	if !errors.Is(resNilCtx.Err, ports.ErrNilContext) || resNilCtx.ErrFromAttempt {
		t.Fatalf("nil ctx 须失败关闭: res=%+v", resNilCtx)
	}
	resNilAttempt := privpass.Execute[string](ctx, privpass.Spec{MethodLabel: "sudo"}, nil)
	if !errors.Is(resNilAttempt.Err, ports.ErrNilCallback) || resNilAttempt.ErrFromAttempt {
		t.Fatalf("nil attempt 须失败关闭: res=%+v", resNilAttempt)
	}

	// 策略拒绝（KeyPrivPermissionDenied）与缺 TTY（KeyPrivTTYRequired）绝不触发按需弹窗。
	ui := &stubInteraction{canInteract: true, reply: "unused"}
	for _, hardErr := range []error{
		domi18n.EF(ports.ErrPermissionDenied, domi18n.KeyPrivPermissionDenied),
		domi18n.EF(ports.ErrUnsupported, domi18n.KeyPrivTTYRequired),
	} {
		res := privpass.Execute(ctx, privpass.Spec{
			Sources:     privpass.CredentialSources{TargetHop: hop},
			MethodLabel: "sudo",
			NodeID:      "web-01",
			Interaction: ui,
		}, func(*secret.SecretBox, privpass.AttemptInput) privpass.AttemptResult[string] {
			return privpass.AttemptResult[string]{Value: "hard-denied", ProbedMethod: ports.PrivilegeMethodSudo, Err: hardErr}
		})
		if !errors.Is(res.Err, hardErr) || !res.ErrFromAttempt || res.Value != "hard-denied" || ui.calls != 0 {
			t.Fatalf("非认证硬拒绝不得触发弹窗: err=%v res=%+v ui=%d", hardErr, res, ui.calls)
		}
	}
}

func TestExecute_DeferPromptGroupsAndBatchModeIsolation(t *testing.T) {
	ctx := context.Background()
	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	hop := mustHop(t, agentAuth, false)
	batchHop := mustHop(t, agentAuth, true)
	ui := &stubInteraction{canInteract: true, reply: "unused"}

	if privpass.PromptGroupForMethod(ports.PrivilegeMethodSudo) != privpass.PromptGroupUser ||
		privpass.PromptGroupForMethod(ports.PrivilegeMethodDoas) != privpass.PromptGroupUser ||
		privpass.PromptGroupForMethod(ports.PrivilegeMethodSu) != privpass.PromptGroupTarget ||
		privpass.PromptGroupForMethod(ports.PrivilegeMethodInvalid) != privpass.PromptGroupUnknown ||
		privpass.PromptGroupUser >= privpass.PromptGroupTarget {
		t.Fatal("PromptGroupForMethod 映射或分组序异常")
	}

	for _, tc := range []struct {
		label     string
		probed    ports.PrivilegeMethod
		wantGroup privpass.PromptGroup
		wantLabel string
	}{
		{"sudo", ports.PrivilegeMethodSudo, privpass.PromptGroupUser, "sudo"},
		{"doas", ports.PrivilegeMethodDoas, privpass.PromptGroupUser, "doas"},
		{"auto", ports.PrivilegeMethodSu, privpass.PromptGroupTarget, "su"},
		{"sudo", ports.PrivilegeMethodInvalid, privpass.PromptGroupUser, "sudo"},
		{"doas", ports.PrivilegeMethodInvalid, privpass.PromptGroupUser, "doas"},
		{"su", ports.PrivilegeMethodInvalid, privpass.PromptGroupTarget, "su"},
		{"auto", ports.PrivilegeMethodInvalid, privpass.PromptGroupUnknown, "auto"},
		{"", ports.PrivilegeMethodInvalid, privpass.PromptGroupUnknown, ""},
	} {
		res := privpass.Execute(ctx, privpass.Spec{
			Sources:     privpass.CredentialSources{TargetHop: hop},
			DeferPrompt: true,
			MethodLabel: tc.label,
			NodeID:      "web-01",
			Interaction: ui,
		}, func(_ *secret.SecretBox, in privpass.AttemptInput) privpass.AttemptResult[string] {
			if in.WillRetryOnAuth {
				t.Fatalf("DeferPrompt=true 时当前调用不自动重试，WillRetryOnAuth 须为 false: %+v", in)
			}
			return privpass.AttemptResult[string]{
				Value:        "deferred",
				ProbedMethod: tc.probed,
				Err:          domi18n.EF(ports.ErrAuthFailed, domi18n.KeyPrivPasswordRequired),
			}
		})
		if !res.NeedsPromptRetry || res.RetryGroup != tc.wantGroup || res.MethodLabel != tc.wantLabel || !res.ErrFromAttempt || ui.calls != 0 {
			t.Fatalf("DeferPrompt(%+v) 异常: res=%+v ui=%d", tc, res, ui.calls)
		}
	}

	// BatchMode=yes 严禁按需或延迟弹窗。
	resBatch := privpass.Execute(ctx, privpass.Spec{
		Sources:     privpass.CredentialSources{TargetHop: batchHop},
		DeferPrompt: true,
		MethodLabel: "sudo",
		NodeID:      "web-01",
		Interaction: ui,
	}, func(_ *secret.SecretBox, in privpass.AttemptInput) privpass.AttemptResult[string] {
		if in.WillRetryOnAuth {
			t.Fatal("BatchMode=yes 时 WillRetryOnAuth 须为 false")
		}
		return privpass.AttemptResult[string]{
			Value:        "batch-mode",
			ProbedMethod: ports.PrivilegeMethodSudo,
			Err:          domi18n.EF(ports.ErrAuthFailed, domi18n.KeyPrivPasswordRequired),
		}
	})
	if resBatch.NeedsPromptRetry || resBatch.RetryGroup != privpass.PromptGroupUnknown || !resBatch.ErrFromAttempt || ui.calls != 0 {
		t.Fatalf("BatchMode=yes 严禁延迟弹窗: res=%+v ui=%d", resBatch, ui.calls)
	}

	assertForceDeferPromptBehavior(t, ctx, hop, batchHop)
}

func assertForceDeferPromptBehavior(t *testing.T, ctx context.Context, hop, batchHop plan.HopSpec) {
	t.Helper()
	ui := &stubInteraction{canInteract: true, reply: "unused"}
	for _, tc := range []struct {
		label     string
		wantGroup privpass.PromptGroup
	}{
		{"sudo", privpass.PromptGroupUser},
		{"doas", privpass.PromptGroupUser},
		{"su", privpass.PromptGroupTarget},
		{"auto", privpass.PromptGroupUnknown},
		{"", privpass.PromptGroupUnknown},
	} {
		res := privpass.Execute(ctx, privpass.Spec{
			Sources:     privpass.CredentialSources{PromptMode: ports.PrivilegePromptForce, TargetHop: hop},
			DeferPrompt: true,
			MethodLabel: tc.label,
			NodeID:      "web-01",
			Interaction: ui,
		}, func(*secret.SecretBox, privpass.AttemptInput) privpass.AttemptResult[string] {
			t.Fatalf("Force+DeferPrompt(%q) 不得直接调用 attempt", tc.label)
			return privpass.AttemptResult[string]{}
		})
		if !res.NeedsPromptRetry || res.ErrFromAttempt || !privpass.IsPasswordRequired(res.Err) ||
			res.RetryGroup != tc.wantGroup || res.MethodLabel != tc.label || ui.calls != 0 {
			t.Fatalf("Force+DeferPrompt(%q) 应干净延迟重试: res=%+v ui=%d", tc.label, res, ui.calls)
		}
	}

	// PrivilegePromptForce 在不可交互或 BatchMode=yes 时无论 DeferPrompt 为 true 或 false 均必须失败关闭（0 弹窗）。
	for _, spec := range []privpass.Spec{
		{Sources: privpass.CredentialSources{PromptMode: ports.PrivilegePromptForce, TargetHop: batchHop}, DeferPrompt: true, MethodLabel: "sudo", Interaction: ui},
		{Sources: privpass.CredentialSources{PromptMode: ports.PrivilegePromptForce, TargetHop: batchHop}, DeferPrompt: false, MethodLabel: "sudo", Interaction: ui},
		{Sources: privpass.CredentialSources{PromptMode: ports.PrivilegePromptForce, TargetHop: hop}, DeferPrompt: true, MethodLabel: "sudo", Interaction: &stubInteraction{canInteract: false}},
		{Sources: privpass.CredentialSources{PromptMode: ports.PrivilegePromptForce, TargetHop: hop}, DeferPrompt: false, MethodLabel: "sudo", Interaction: &stubInteraction{canInteract: false}},
		{Sources: privpass.CredentialSources{PromptMode: ports.PrivilegePromptForce, TargetHop: hop}, DeferPrompt: false, MethodLabel: "sudo"},
	} {
		res := privpass.Execute(ctx, spec, func(*secret.SecretBox, privpass.AttemptInput) privpass.AttemptResult[string] {
			t.Fatalf("Force(defer=%v) 不可交互/BatchMode 态不得调用 attempt", spec.DeferPrompt)
			return privpass.AttemptResult[string]{}
		})
		if res.NeedsPromptRetry || res.ErrFromAttempt || !errors.Is(res.Err, ports.ErrInteractionUnavailable) || ui.calls != 0 {
			t.Fatalf("Force(defer=%v) 不可交互/BatchMode 态须返回 ErrInteractionUnavailable: res=%+v ui=%d", spec.DeferPrompt, res, ui.calls)
		}
	}
}

// TestExecute_PromptGuardReleasedBeforeAttemptRuns 验证 executeWithPrompt 仅在终端读取口令期间持有 PromptGuard，
// 进入 PromptSecret 回调调用 attempt(box, ...) 前即释放锁，允许并发节点立即获取 PromptGuard；
// 且回调前报错时仍由 defer 兜底释放（0 goleak）。
func TestExecute_PromptGuardReleasedBeforeAttemptRuns(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	hop := mustHop(t, agentAuth, false)
	guard := conc.NewCtxMutex()

	g1InAttempt := make(chan struct{})
	releaseG1 := make(chan struct{})
	g2Done := make(chan privpass.ExecuteResult[string], 1)
	g1Done := make(chan privpass.ExecuteResult[string], 1)

	err := conc.RunWait(ctx, func(nCtx context.Context, n *conc.Nursery) error {
		if err := n.Go(func(wCtx context.Context) error {
			res := privpass.Execute(wCtx, privpass.Spec{
				Sources: privpass.CredentialSources{PromptMode: ports.PrivilegePromptForce, TargetHop: hop}, MethodLabel: "sudo", NodeID: "web-01",
				Interaction: &stubInteraction{canInteract: true, reply: "pw-1"}, PromptGuard: guard,
			}, func(box *secret.SecretBox, _ privpass.AttemptInput) privpass.AttemptResult[string] {
				assertBoxEquals(t, box, "pw-1")
				close(g1InAttempt)
				<-releaseG1
				return privpass.AttemptResult[string]{Value: "g1-ok", ProbedMethod: ports.PrivilegeMethodSudo}
			})
			g1Done <- res
			return nil
		}); err != nil {
			return err
		}
		select {
		case <-g1InAttempt:
		case <-nCtx.Done():
			return nCtx.Err()
		}
		// 协程 1 正阻塞于 attempt(box, ...) 内；协程 2 必须立即获取同一 PromptGuard 并完成执行。
		g2Done <- privpass.Execute(nCtx, privpass.Spec{
			Sources: privpass.CredentialSources{PromptMode: ports.PrivilegePromptForce, TargetHop: hop}, MethodLabel: "sudo", NodeID: "web-02",
			Interaction: &stubInteraction{canInteract: true, reply: "pw-2"}, PromptGuard: guard,
		}, func(box *secret.SecretBox, _ privpass.AttemptInput) privpass.AttemptResult[string] {
			assertBoxEquals(t, box, "pw-2")
			return privpass.AttemptResult[string]{Value: "g2-ok", ProbedMethod: ports.PrivilegeMethodSudo}
		})
		close(releaseG1)
		return nil
	})
	if err != nil {
		t.Fatalf("RunWait: %v", err)
	}
	res1, res2 := <-g1Done, <-g2Done
	if res1.Err != nil || res1.Value != "g1-ok" || !res1.ErrFromAttempt {
		t.Fatalf("协程 1 执行结果异常: %+v", res1)
	}
	if res2.Err != nil || res2.Value != "g2-ok" || !res2.ErrFromAttempt {
		t.Fatalf("协程 2 执行结果异常: %+v", res2)
	}

	// 回调前取消弹窗须通过 defer 释放 PromptGuard，后续立即加锁成功。
	resCancel := privpass.Execute(ctx, privpass.Spec{
		Sources:     privpass.CredentialSources{PromptMode: ports.PrivilegePromptForce, TargetHop: hop},
		MethodLabel: "sudo",
		NodeID:      "web-03",
		Interaction: &stubInteraction{canInteract: true, err: ports.ErrInteractionCanceled},
		PromptGuard: guard,
	}, func(*secret.SecretBox, privpass.AttemptInput) privpass.AttemptResult[string] {
		t.Fatal("取消弹窗不得调用 attempt")
		return privpass.AttemptResult[string]{}
	})
	if !errors.Is(resCancel.Err, ports.ErrInteractionCanceled) || resCancel.ErrFromAttempt {
		t.Fatalf("取消弹窗结果异常: %+v", resCancel)
	}
	if lErr := guard.Lock(ctx); lErr != nil {
		t.Fatalf("回调前失败后 PromptGuard 未释放: %v", lErr)
	}
	guard.Unlock()
}
