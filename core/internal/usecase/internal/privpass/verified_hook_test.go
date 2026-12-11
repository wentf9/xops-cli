package privpass_test

import (
	"context"
	"errors"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/privpass"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestExecute_OnVerifiedSecretFiresOnReadyFrameEvenWithNonZeroExit(t *testing.T) {
	ctx := context.Background()
	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	hop := mustHop(t, agentAuth, false)

	t.Run("mark_ready_callback_nonzero_exit_and_nonfatal_hook_err", func(t *testing.T) {
		assertMarkReadyNonZeroExitHook(t, ctx, hop)
	})
	t.Run("result_flag_priv_ready_observed_on_demand_prompt", func(t *testing.T) {
		assertResultFlagOnDemandHook(t, ctx, hop)
	})
}

func assertMarkReadyNonZeroExitHook(t *testing.T, ctx context.Context, hop plan.HopSpec) {
	t.Helper()
	inter := &stubInteraction{canInteract: true, reply: "sudo-secret-42"}
	var (
		hookCalls  int
		hookMethod ports.PrivilegeMethod
		hookMatch  bool
		order      []string
	)
	cmdExitErr := errors.New("remote command exited with status 2")
	res := privpass.Execute(ctx, privpass.Spec{
		Sources:     privpass.CredentialSources{PromptMode: ports.PrivilegePromptForce, TargetHop: hop},
		MethodLabel: "auto",
		NodeID:      "web-01",
		Interaction: inter,
		OnVerifiedSecret: func(_ context.Context, method ports.PrivilegeMethod, box *secret.SecretBox) error {
			order = append(order, "hook")
			hookCalls++
			hookMethod = method
			assertBoxEquals(t, box, "sudo-secret-42")
			hookMatch = true
			return errors.New("non-fatal vault save error")
		},
	}, func(passBox *secret.SecretBox, in privpass.AttemptInput) privpass.AttemptResult[int] {
		assertBoxEquals(t, passBox, "sudo-secret-42")
		if in.OnPrivReady == nil {
			t.Fatal("executeWithPrompt 必须注入 OnPrivReady 回调")
		}
		in.OnPrivReady(ports.PrivilegeMethodSudo, true)
		order = append(order, "attempt_done")
		return privpass.AttemptResult[int]{
			Value:        2,
			ProbedMethod: ports.PrivilegeMethodSudo,
			Unretryable:  true,
			Err:          cmdExitErr,
		}
	})
	if !res.ErrFromAttempt || res.Value != 2 || !errors.Is(res.Err, cmdExitErr) {
		t.Fatalf("OnVerifiedSecret 非致命错误不得覆盖主命令结果: res=%+v", res)
	}
	if hookCalls != 1 || hookMethod != ports.PrivilegeMethodSudo || !hookMatch {
		t.Fatalf("OnVerifiedSecret 回调失配: calls=%d method=%v match=%v", hookCalls, hookMethod, hookMatch)
	}
	if len(order) != 2 || order[0] != "attempt_done" || order[1] != "hook" {
		t.Fatalf("OnVerifiedSecret 必须在内层 attempt 返回后触发（确保退出 WithLease 与 raw TTY），实际顺序=%v", order)
	}
}

func assertResultFlagOnDemandHook(t *testing.T, ctx context.Context, hop plan.HopSpec) {
	t.Helper()
	inter := &stubInteraction{canInteract: true, reply: "su-root-pass"}
	var (
		hookCalls  int
		hookMethod ports.PrivilegeMethod
		hookMatch  bool
		attemptIdx int
	)
	res := privpass.Execute(ctx, privpass.Spec{
		Sources:     privpass.CredentialSources{PromptMode: ports.PrivilegePromptOnDemand, TargetHop: hop},
		MethodLabel: "su",
		NodeID:      "db-01",
		Interaction: inter,
		OnVerifiedSecret: func(_ context.Context, method ports.PrivilegeMethod, box *secret.SecretBox) error {
			hookCalls++
			hookMethod = method
			assertBoxEquals(t, box, "su-root-pass")
			hookMatch = true
			return nil
		},
	}, func(passBox *secret.SecretBox, in privpass.AttemptInput) privpass.AttemptResult[string] {
		attemptIdx++
		if attemptIdx == 1 {
			return privpass.AttemptResult[string]{
				ProbedMethod: ports.PrivilegeMethodSu,
				Err:          domi18n.EF(ports.ErrAuthFailed, domi18n.KeyPrivPasswordRequired),
			}
		}
		assertBoxEquals(t, passBox, "su-root-pass")
		if in.OnPrivReady == nil {
			t.Fatal("按需提示重试必须注入 OnPrivReady 回调")
		}
		in.OnPrivReady(ports.PrivilegeMethodSu, true)
		return privpass.AttemptResult[string]{
			Value:        "exit-1",
			ProbedMethod: ports.PrivilegeMethodSu,
			Unretryable:  true,
		}
	})
	if res.Err != nil || res.Value != "exit-1" {
		t.Fatalf("按需重试提权结果失配: res=%+v", res)
	}
	if hookCalls != 1 || hookMethod != ports.PrivilegeMethodSu || !hookMatch {
		t.Fatalf("按需重试 OnVerifiedSecret 失配: calls=%d method=%v match=%v", hookCalls, hookMethod, hookMatch)
	}
}

func TestExecute_OnVerifiedSecretSkippedWhenFailedBeforeReadyFrameOrStaticVault(t *testing.T) {
	ctx := context.Background()
	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	hop := mustHop(t, agentAuth, false)

	t.Run("failed_before_ready_frame_never_fires", func(t *testing.T) {
		inter := &stubInteraction{canInteract: true, reply: "wrong-sudo-pw"}
		hookCalls := 0
		authErr := domi18n.EF(ports.ErrAuthFailed, domi18n.KeyPrivAuthRejected)
		res := privpass.Execute(ctx, privpass.Spec{
			Sources:     privpass.CredentialSources{PromptMode: ports.PrivilegePromptForce, TargetHop: hop},
			MethodLabel: "sudo",
			NodeID:      "web-01",
			Interaction: inter,
			OnVerifiedSecret: func(context.Context, ports.PrivilegeMethod, *secret.SecretBox) error {
				hookCalls++
				return nil
			},
		}, func(passBox *secret.SecretBox, _ privpass.AttemptInput) privpass.AttemptResult[string] {
			assertBoxEquals(t, passBox, "wrong-sudo-pw")
			return privpass.AttemptResult[string]{
				ProbedMethod: ports.PrivilegeMethodSudo,
				Err:          authErr,
			}
		})
		if !errors.Is(res.Err, ports.ErrAuthFailed) {
			t.Fatalf("期望认证拒绝错误，实际=%v", res.Err)
		}
		if hookCalls != 0 {
			t.Fatalf("未观测到就绪帧时绝不能触发 OnVerifiedSecret，实际=%d", hookCalls)
		}
	})

	t.Run("static_vault_ref_never_fires_prompted_hook", func(t *testing.T) {
		ref, _ := secret.ParseRef("vault/priv-pw")
		v := &stubVault{secrets: map[string]string{ref.String(): "stored-priv-pw"}}
		hookCalls := 0
		res := privpass.Execute(ctx, privpass.Spec{
			Sources:     privpass.CredentialSources{RequestRef: algebraic.Some(ref), TargetHop: hop},
			MethodLabel: "sudo",
			NodeID:      "web-01",
			Vault:       v,
			OnVerifiedSecret: func(context.Context, ports.PrivilegeMethod, *secret.SecretBox) error {
				hookCalls++
				return nil
			},
		}, func(passBox *secret.SecretBox, in privpass.AttemptInput) privpass.AttemptResult[string] {
			assertBoxEquals(t, passBox, "stored-priv-pw")
			if in.OnPrivReady != nil {
				t.Fatal("静态 Vault 口令路径不应注入交互 OnPrivReady 回调")
			}
			return privpass.AttemptResult[string]{
				Value:        "ok",
				ProbedMethod: ports.PrivilegeMethodSudo,
			}
		})
		if res.Err != nil || res.Value != "ok" {
			t.Fatalf("静态 Vault 提权失败: res=%+v", res)
		}
		if hookCalls != 0 {
			t.Fatalf("已入库静态 Vault 口令不应触发交互口令 OnVerifiedSecret，实际=%d", hookCalls)
		}
	})
}

func TestExecute_H5_MarkPrivReadyImmediatelyWipesPlaintextWhilePreservingHook(t *testing.T) {
	ctx := context.Background()
	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	hop := mustHop(t, agentAuth, false)

	t.Run("with_verified_hook_wipes_attempt_box_on_ready_and_reopens_after_exit", func(t *testing.T) {
		assertH5WipesWithVerifiedHook(t, ctx, hop)
	})
	t.Run("without_verified_hook_also_wipes_on_ready", func(t *testing.T) {
		assertH5WipesWithoutHook(t, ctx, hop)
	})
	t.Run("nopasswd_secret_not_submitted_wipes_immediately_and_skips_hook", func(t *testing.T) {
		assertH5NoPasswdWipesAndSkipsHook(t, ctx, hop)
	})
}

func assertH5WipesWithVerifiedHook(t *testing.T, ctx context.Context, hop plan.HopSpec) {
	t.Helper()
	inter := &stubInteraction{canInteract: true, reply: "ephemeral-sudo-pw"}
	var (
		wipedDuringSession bool
		hookCalls          int
	)
	res := privpass.Execute(ctx, privpass.Spec{
		Sources:     privpass.CredentialSources{PromptMode: ports.PrivilegePromptForce, TargetHop: hop},
		MethodLabel: "sudo",
		NodeID:      "web-h5",
		Interaction: inter,
		OnVerifiedSecret: func(_ context.Context, method ports.PrivilegeMethod, box *secret.SecretBox) error {
			hookCalls++
			if method != ports.PrivilegeMethodSudo {
				t.Fatalf("期望 method=sudo，实际=%v", method)
			}
			assertBoxEquals(t, box, "ephemeral-sudo-pw")
			return nil
		},
	}, func(passBox *secret.SecretBox, in privpass.AttemptInput) privpass.AttemptResult[string] {
		assertBoxEquals(t, passBox, "ephemeral-sudo-pw")
		in.OnPrivReady(ports.PrivilegeMethodSudo, true)
		wipedDuringSession = !passBox.IsValid() && passBox.IsWiped()
		return privpass.AttemptResult[string]{Value: "done", ProbedMethod: ports.PrivilegeMethodSudo, Unretryable: true}
	})
	if res.Err != nil || res.Value != "done" || !wipedDuringSession || hookCalls != 1 {
		t.Fatalf("H5 回归失配: res=%+v wipedDuringSession=%v hookCalls=%d", res, wipedDuringSession, hookCalls)
	}
}

func assertH5WipesWithoutHook(t *testing.T, ctx context.Context, hop plan.HopSpec) {
	t.Helper()
	inter := &stubInteraction{canInteract: true, reply: "ephemeral-no-hook"}
	var wipedDuringSession bool
	res := privpass.Execute(ctx, privpass.Spec{
		Sources:     privpass.CredentialSources{PromptMode: ports.PrivilegePromptForce, TargetHop: hop},
		MethodLabel: "sudo",
		NodeID:      "web-h5-nohook",
		Interaction: inter,
	}, func(passBox *secret.SecretBox, in privpass.AttemptInput) privpass.AttemptResult[string] {
		in.OnPrivReady(ports.PrivilegeMethodSudo, true)
		wipedDuringSession = !passBox.IsValid() && passBox.IsWiped()
		return privpass.AttemptResult[string]{Value: "ok", ProbedMethod: ports.PrivilegeMethodSudo, Unretryable: true}
	})
	if res.Err != nil || !wipedDuringSession {
		t.Fatalf("无 OnVerifiedSecret 时 OnPrivReady 也必须立即零化明文盒: err=%v wiped=%v", res.Err, wipedDuringSession)
	}
}

func assertH5NoPasswdWipesAndSkipsHook(t *testing.T, ctx context.Context, hop plan.HopSpec) {
	t.Helper()
	inter := &stubInteraction{canInteract: true, reply: "unverified-nopasswd-input"}
	var (
		wipedDuringSession bool
		hookCalls          int
	)
	res := privpass.Execute(ctx, privpass.Spec{
		Sources:     privpass.CredentialSources{PromptMode: ports.PrivilegePromptForce, TargetHop: hop},
		MethodLabel: "sudo",
		NodeID:      "web-h5-nopasswd",
		Interaction: inter,
		OnVerifiedSecret: func(context.Context, ports.PrivilegeMethod, *secret.SecretBox) error {
			hookCalls++
			return nil
		},
	}, func(passBox *secret.SecretBox, in privpass.AttemptInput) privpass.AttemptResult[string] {
		assertBoxEquals(t, passBox, "unverified-nopasswd-input")
		in.OnPrivReady(ports.PrivilegeMethodSudo, false)
		wipedDuringSession = !passBox.IsValid() && passBox.IsWiped()
		in.OnPrivReady(ports.PrivilegeMethodSudo, true)
		return privpass.AttemptResult[string]{Value: "nopass-ok", ProbedMethod: ports.PrivilegeMethodSudo, Unretryable: true}
	})
	if res.Err != nil || res.Value != "nopass-ok" || !wipedDuringSession || hookCalls != 0 {
		t.Fatalf("NOPASSWD 路径必须立即零化明文盒且绝不触发 OnVerifiedSecret: res=%+v wiped=%v hookCalls=%d",
			res, wipedDuringSession, hookCalls)
	}
}
