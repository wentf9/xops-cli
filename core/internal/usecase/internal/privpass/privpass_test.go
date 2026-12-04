package privpass_test

import (
	"context"
	"errors"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/privpass"
	"github.com/wentf9/xops-cli/core/ports"
)

type stubVault struct {
	secrets       map[string]string
	err           error
	postCallbackE error
	calls         int
}

//xops:syncclosure
//xops:borrowed
func (v *stubVault) WithSecret(_ context.Context, ref secret.Ref, fn func(box *secret.SecretBox) error) error {
	v.calls++
	if v.err != nil {
		return v.err
	}
	plain, ok := v.secrets[ref.String()]
	if !ok {
		return ports.ErrSecretNotFound
	}
	cbErr := secret.WithBytes([]byte(plain), func(box *secret.SecretBox) error {
		return fn(box)
	})
	if cbErr != nil {
		return cbErr
	}
	return v.postCallbackE
}

func (*stubVault) PutAndVerify(context.Context, secret.Ref, *secret.SecretBox) error {
	return ports.ErrUnsupported
}
func (*stubVault) Delete(context.Context, secret.Ref) error { return ports.ErrUnsupported }
func (*stubVault) List(context.Context, string) ([]secret.Ref, error) {
	return nil, ports.ErrUnsupported
}

type stubInteraction struct {
	canInteract   bool
	reply         string
	err           error
	postCallbackE error
	calls         int
	lastReq       ports.SecretPromptRequest
}

func (u *stubInteraction) CanInteract() bool { return u.canInteract }
func (*stubInteraction) Confirm(context.Context, ports.ConfirmRequest) (security.Verdict, error) {
	return security.VerdictDeny, ports.ErrUnsupported
}
func (*stubInteraction) PromptApproval(context.Context, security.ApprovalEnvelope) (ports.ApprovalDecisionResponse, error) {
	var zero ports.ApprovalDecisionResponse
	return zero, ports.ErrUnsupported
}
func (*stubInteraction) PromptText(context.Context, ports.TextPromptRequest) (string, error) {
	return "", ports.ErrUnsupported
}

//xops:syncclosure
//xops:borrowed
func (u *stubInteraction) PromptSecret(_ context.Context, req ports.SecretPromptRequest, fn func(box *secret.SecretBox) error) error {
	u.calls++
	u.lastReq = req
	if !u.canInteract {
		return ports.ErrInteractionUnavailable
	}
	if u.err != nil {
		return u.err
	}
	cbErr := secret.WithBytes([]byte(u.reply), func(box *secret.SecretBox) error {
		return fn(box)
	})
	if cbErr != nil {
		return cbErr
	}
	return u.postCallbackE
}

func mustHop(t *testing.T, auth inventory.AuthMethod, batchMode bool) plan.HopSpec {
	t.Helper()
	ch, err := netaddr.ParseCanonicalHost("198.51.100.10")
	if err != nil {
		t.Fatalf("ParseCanonicalHost: %v", err)
	}
	ep, err := netaddr.NewEndpoint(ch, 22)
	if err != nil {
		t.Fatalf("NewEndpoint: %v", err)
	}
	u, err := option.ParseUsername("ops")
	if err != nil {
		t.Fatalf("ParseUsername: %v", err)
	}
	orig, err := option.ParseOriginalHost("web-01")
	if err != nil {
		t.Fatalf("ParseOriginalHost: %v", err)
	}
	layer := option.UnsetOptionLayer()
	if batchMode {
		layer = layer.WithBatchMode(true)
	}
	pol, err := option.ResolveEffectivePolicyWithOriginalHost(option.OriginManaged, orig, 22, layer, option.UnsetOptionLayer().WithHostName(mustHostName(t, ch)), option.UnsetOptionLayer(), option.UnsetOptionLayer())
	if err != nil {
		t.Fatalf("ResolveEffectivePolicyWithOriginalHost: %v", err)
	}
	hop, err := plan.NewHopSpecFromAuth(0, "web-01", u, auth, pol)
	if err != nil {
		t.Fatalf("NewHopSpecFromAuth: %v", err)
	}
	if hop.Endpoint().String() != ep.String() {
		t.Fatalf("endpoint mismatch: %s != %s", hop.Endpoint(), ep)
	}
	return hop
}

func mustHostName(t *testing.T, ch netaddr.CanonicalHost) option.HostNameSpec {
	t.Helper()
	hn, err := option.HostNameSpecFromHost(ch)
	if err != nil {
		t.Fatalf("HostNameSpecFromHost: %v", err)
	}
	return hn
}

func assertBoxEquals(t *testing.T, box *secret.SecretBox, want string) {
	t.Helper()
	if box == nil {
		t.Fatalf("期望非空 SecretBox(%q)，实际为 nil", want)
	}
	var matched bool
	if err := secret.WithBytes([]byte(want), func(exp *secret.SecretBox) error {
		matched = box.Equal(exp)
		return nil
	}); err != nil {
		t.Fatalf("WithBytes: %v", err)
	}
	if !matched {
		t.Fatalf("SecretBox 内容与期望 %q 不符", want)
	}
}

func TestExecute_LoginPasswordFallbackSudoDoasAndSuIsolation(t *testing.T) {
	ctx := context.Background()
	loginRef, _ := secret.ParseRef("vault/login-pw")
	pwAuth, _ := inventory.NewAuthPassword(loginRef)
	hop := mustHop(t, pwAuth, false)
	vault := &stubVault{secrets: map[string]string{loginRef.String(): "login-secret"}}
	ui := &stubInteraction{canInteract: true, reply: "prompted-secret"}

	for _, method := range []ports.PrivilegeMethod{ports.PrivilegeMethodSudo, ports.PrivilegeMethodDoas} {
		attempts := 0
		res := privpass.Execute(ctx, privpass.Spec{
			Sources:            privpass.CredentialSources{TargetHop: hop},
			AllowLoginFallback: true,
			MethodLabel:        method.String(),
			NodeID:             "web-01",
			Vault:              vault,
			Interaction:        ui,
		}, func(box *secret.SecretBox, in privpass.AttemptInput) privpass.AttemptResult[string] {
			attempts++
			if !in.LoginFallbackOnly || !in.WillRetryOnAuth || !privpass.ShouldUseBoxForMethod(method, in.LoginFallbackOnly) {
				t.Fatalf("%s 应走 loginFallbackOnly+WillRetryOnAuth: %+v", method, in)
			}
			assertBoxEquals(t, box, "login-secret")
			return privpass.AttemptResult[string]{Value: "ok-" + method.String(), ProbedMethod: method}
		})
		if res.Err != nil || !res.ErrFromAttempt || res.Value != "ok-"+method.String() || attempts != 1 || ui.calls != 0 {
			t.Fatalf("%s 自动复用登录密码异常: res=%+v attempts=%d ui=%d", method, res, attempts, ui.calls)
		}
	}

	assertAutoProbeSuIsolation(t, ctx, hop, vault, ui)
}

func assertAutoProbeSuIsolation(t *testing.T, ctx context.Context, hop plan.HopSpec, vault *stubVault, ui *stubInteraction) {
	t.Helper()
	attempts := 0
	resSu := privpass.Execute(ctx, privpass.Spec{
		Sources:            privpass.CredentialSources{TargetHop: hop},
		AllowLoginFallback: true,
		MethodLabel:        "auto",
		NodeID:             "web-01",
		Vault:              vault,
		Interaction:        ui,
	}, func(box *secret.SecretBox, in privpass.AttemptInput) privpass.AttemptResult[string] {
		attempts++
		var eff *secret.SecretBox
		if privpass.ShouldUseBoxForMethod(ports.PrivilegeMethodSu, in.LoginFallbackOnly) {
			eff = box
		}
		if attempts == 1 {
			if eff != nil || !in.WillRetryOnAuth {
				t.Fatalf("auto 探测为 su 首轮绝不可传登录密码且应标记 WillRetryOnAuth: in=%+v", in)
			}
			return privpass.AttemptResult[string]{
				Value:        "round1",
				ProbedMethod: ports.PrivilegeMethodSu,
				Err:          domi18n.EF(ports.ErrAuthFailed, domi18n.KeyPrivPasswordRequired),
			}
		}
		if in.LoginFallbackOnly || in.WillRetryOnAuth {
			t.Fatalf("交互重试轮次 LoginFallbackOnly/WillRetryOnAuth 均应为 false: %+v", in)
		}
		assertBoxEquals(t, eff, "prompted-secret")
		return privpass.AttemptResult[string]{Value: "round2-su", ProbedMethod: ports.PrivilegeMethodSu}
	})
	if resSu.Err != nil || !resSu.ErrFromAttempt || resSu.Value != "round2-su" || attempts != 2 || ui.calls != 1 {
		t.Fatalf("auto->su 按需交互失败: res=%+v attempts=%d ui=%d", resSu, attempts, ui.calls)
	}
	if ui.lastReq.Prompt() != "Enter su password for web-01" {
		t.Fatalf("auto->su 交互提示应显示具体方法 su，实际=%q", ui.lastReq.Prompt())
	}
}

func TestExecute_FourSlotPrecedenceAndExplicitRefIsolation(t *testing.T) {
	ctx := context.Background()
	reqRef, _ := secret.ParseRef("vault/req-pw")
	nodeRef, _ := secret.ParseRef("vault/node-pw")
	loginRef, _ := secret.ParseRef("vault/login-pw")
	pwAuth, _ := inventory.NewAuthPassword(loginRef)
	hop := mustHop(t, pwAuth, false)
	vault := &stubVault{secrets: map[string]string{
		reqRef.String():   "req-secret",
		nodeRef.String():  "node-secret",
		loginRef.String(): "login-secret",
	}}

	// 1. RequestRef > PromptMode==Force > NodeRef > TargetHop 登录密码。
	ui1 := &stubInteraction{canInteract: true, reply: "prompt-unused"}
	res1 := privpass.Execute(ctx, privpass.Spec{
		Sources: privpass.CredentialSources{
			RequestRef: algebraic.Some(reqRef),
			PromptMode: ports.PrivilegePromptForce,
			NodeRef:    algebraic.Some(nodeRef),
			TargetHop:  hop,
		},
		AllowLoginFallback: true,
		MethodLabel:        "sudo",
		NodeID:             "web-01",
		Vault:              vault,
		Interaction:        ui1,
	}, func(box *secret.SecretBox, in privpass.AttemptInput) privpass.AttemptResult[string] {
		if in.LoginFallbackOnly || in.WillRetryOnAuth {
			t.Fatalf("RequestRef 轮次状态异常: %+v", in)
		}
		assertBoxEquals(t, box, "req-secret")
		return privpass.AttemptResult[string]{Value: "used-req", ProbedMethod: ports.PrivilegeMethodSudo}
	})
	if res1.Err != nil || !res1.ErrFromAttempt || res1.Value != "used-req" || ui1.calls != 0 {
		t.Fatalf("RequestRef 须压过 Force 与 NodeRef: res=%+v ui=%d", res1, ui1.calls)
	}

	// 2. PromptMode==Force > NodeRef > TargetHop 登录密码（不触碰 Vault）。
	vault2 := &stubVault{secrets: vault.secrets}
	ui2 := &stubInteraction{canInteract: true, reply: "force-prompt-secret"}
	res2 := privpass.Execute(ctx, privpass.Spec{
		Sources: privpass.CredentialSources{
			PromptMode: ports.PrivilegePromptForce,
			NodeRef:    algebraic.Some(nodeRef),
			TargetHop:  hop,
		},
		AllowLoginFallback: true,
		MethodLabel:        "sudo",
		NodeID:             "web-01",
		Vault:              vault2,
		Interaction:        ui2,
	}, func(box *secret.SecretBox, in privpass.AttemptInput) privpass.AttemptResult[string] {
		if in.LoginFallbackOnly || in.WillRetryOnAuth {
			t.Fatalf("Force 轮次状态异常: %+v", in)
		}
		assertBoxEquals(t, box, "force-prompt-secret")
		return privpass.AttemptResult[string]{Value: "used-force", ProbedMethod: ports.PrivilegeMethodSudo}
	})
	if res2.Err != nil || !res2.ErrFromAttempt || res2.Value != "used-force" || ui2.calls != 1 || vault2.calls != 0 {
		t.Fatalf("Force 须压过 NodeRef 且不触碰 Vault: res=%+v ui=%d vault=%d", res2, ui2.calls, vault2.calls)
	}

	// 3. NodeRef > TargetHop（且显式凭据拒密绝不降级弹窗）。
	assertNodeRefWinsAndNeverFallsBack(t, ctx, nodeRef, hop, vault)
}

func assertNodeRefWinsAndNeverFallsBack(t *testing.T, ctx context.Context, nodeRef secret.Ref, hop plan.HopSpec, vault *stubVault) {
	t.Helper()
	for _, mode := range []ports.PrivilegePromptMode{ports.PrivilegePromptUnset, ports.PrivilegePromptOnDemand, ports.PrivilegePromptDeny} {
		ui := &stubInteraction{canInteract: true, reply: "never-used"}
		res := privpass.Execute(ctx, privpass.Spec{
			Sources: privpass.CredentialSources{
				PromptMode: mode,
				NodeRef:    algebraic.Some(nodeRef),
				TargetHop:  hop,
			},
			AllowLoginFallback: true,
			MethodLabel:        "sudo",
			NodeID:             "web-01",
			Vault:              vault,
			Interaction:        ui,
		}, func(box *secret.SecretBox, in privpass.AttemptInput) privpass.AttemptResult[string] {
			if in.LoginFallbackOnly || in.WillRetryOnAuth {
				t.Fatalf("NodeRef(%v) 轮次状态异常: %+v", mode, in)
			}
			assertBoxEquals(t, box, "node-secret")
			return privpass.AttemptResult[string]{
				Value:        "rejected-node",
				ProbedMethod: ports.PrivilegeMethodSudo,
				Err:          domi18n.EF(ports.ErrAuthFailed, domi18n.KeyPrivAuthRejected),
			}
		})
		if !errors.Is(res.Err, ports.ErrAuthFailed) || !res.ErrFromAttempt || res.Value != "rejected-node" || ui.calls != 0 {
			t.Fatalf("NodeRef(%v) 拒密绝不得降级弹窗: res=%+v ui=%d", mode, res, ui.calls)
		}
	}
}

func TestExecute_ImplicitLoginRejectedFallsBackToPrompt(t *testing.T) {
	ctx := context.Background()
	loginRef, _ := secret.ParseRef("vault/login-pw")
	pwAuth, _ := inventory.NewAuthPassword(loginRef)
	hop := mustHop(t, pwAuth, false)
	vault := &stubVault{secrets: map[string]string{loginRef.String(): "login-wrong-for-sudo"}}
	ui := &stubInteraction{canInteract: true, reply: "real-sudo-pw"}

	attempts := 0
	res := privpass.Execute(ctx, privpass.Spec{
		Sources:            privpass.CredentialSources{TargetHop: hop},
		AllowLoginFallback: true,
		MethodLabel:        "sudo",
		NodeID:             "web-01",
		Vault:              vault,
		Interaction:        ui,
	}, func(box *secret.SecretBox, in privpass.AttemptInput) privpass.AttemptResult[string] {
		attempts++
		if attempts == 1 {
			if !in.LoginFallbackOnly || !in.WillRetryOnAuth {
				t.Fatalf("首轮状态异常: %+v", in)
			}
			assertBoxEquals(t, box, "login-wrong-for-sudo")
			return privpass.AttemptResult[string]{
				Value:        "r1",
				ProbedMethod: ports.PrivilegeMethodSudo,
				Err:          domi18n.EF(ports.ErrAuthFailed, domi18n.KeyPrivAuthRejected),
			}
		}
		if in.LoginFallbackOnly || in.WillRetryOnAuth {
			t.Fatalf("重试轮状态异常: %+v", in)
		}
		assertBoxEquals(t, box, "real-sudo-pw")
		return privpass.AttemptResult[string]{Value: "r2-ok", ProbedMethod: ports.PrivilegeMethodSudo}
	})
	if res.Err != nil || !res.ErrFromAttempt || res.Value != "r2-ok" || attempts != 2 || ui.calls != 1 {
		t.Fatalf("隐式登录密码拒密降级交互失败: res=%+v attempts=%d ui=%d", res, attempts, ui.calls)
	}
}
