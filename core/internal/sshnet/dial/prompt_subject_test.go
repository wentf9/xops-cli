package dial

import (
	"context"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
)

type captureDialPromptUI struct {
	textSubjects []string
}

func (*captureDialPromptUI) CanInteract() bool { return true }
func (*captureDialPromptUI) Confirm(context.Context, ports.ConfirmRequest) (security.Verdict, error) {
	return security.VerdictDeny, nil
}
func (u *captureDialPromptUI) PromptText(_ context.Context, req ports.TextPromptRequest) (string, error) {
	u.textSubjects = append(u.textSubjects, req.Subject())
	return "123456", nil
}

//xops:syncclosure
//xops:borrowed
func (*captureDialPromptUI) PromptSecret(context.Context, ports.SecretPromptRequest, func(box *secret.SecretBox) error) error {
	return ports.ErrInteractionCanceled
}

func makeDialPromptHop(t *testing.T, user, host string, port uint16) plan.HopSpec {
	t.Helper()
	ch, err := netaddr.ParseCanonicalHost(host)
	if err != nil {
		t.Fatalf("ParseCanonicalHost(%q): %v", host, err)
	}
	ep, err := netaddr.NewEndpoint(ch, port)
	if err != nil {
		t.Fatalf("NewEndpoint: %v", err)
	}
	u, err := option.ParseUsername(user)
	if err != nil {
		t.Fatalf("ParseUsername: %v", err)
	}
	unset := option.UnsetOptionLayer()
	pol, err := option.ResolveEffectivePolicy(option.OriginManaged, ep, unset, unset, unset, unset)
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy: %v", err)
	}
	auth, err := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	if err != nil {
		t.Fatalf("NewAuthAgent: %v", err)
	}
	hop, err := plan.NewHopSpecFromAuth(0, "node-7a3c9e1b", u, auth, pol)
	if err != nil {
		t.Fatalf("NewHopSpecFromAuth: %v", err)
	}
	return hop
}

func TestDialCredentialPrompts_UseUserHostPortSubject(t *testing.T) {
	ctx := context.Background()
	hop := makeDialPromptHop(t, "ops", "198.51.100.15", 2222)

	pwReq, err := newLoginPasswordPrompt(hop)
	if err != nil {
		t.Fatalf("newLoginPasswordPrompt: %v", err)
	}
	if pwReq.Subject() != "ops@198.51.100.15:2222" {
		t.Fatalf("登录密码提示 Subject 应为 user@host:port，实际=%q", pwReq.Subject())
	}

	ui := &captureDialPromptUI{}
	d := &Dialer{interaction: ui}

	secretPlan, err := d.planInteractiveKIQuestion(ctx, hop, "", "Password:", false, nil)
	if err != nil || secretPlan.action != kiActionPromptSecret {
		t.Fatalf("KI 无回显问题规划失败: plan=%+v err=%v", secretPlan, err)
	}
	if secretPlan.promptReq.Subject() != "ops@198.51.100.15:2222" {
		t.Fatalf("KI 无回显提示 Subject 应为 user@host:port，实际=%q", secretPlan.promptReq.Subject())
	}

	textPlan, err := d.planInteractiveKIQuestion(ctx, hop, "", "Verification code:", true, nil)
	if err != nil || textPlan.action != kiActionLiteral || textPlan.answer != "123456" {
		t.Fatalf("KI 回显问题规划失败: plan=%+v err=%v", textPlan, err)
	}
	if len(ui.textSubjects) != 1 || ui.textSubjects[0] != "ops@198.51.100.15:2222" {
		t.Fatalf("KI 回显提示 Subject 应为 user@host:port，实际=%q", ui.textSubjects)
	}

	longHost := strings.Repeat("h", 50) + "." + strings.Repeat("x", 50) + "." + strings.Repeat("z", 50) + ".example.com"
	longHop := makeDialPromptHop(t, "admin", longHost, 2200)
	longReq, err := newLoginPasswordPrompt(longHop)
	if err != nil {
		t.Fatalf("超长 FQDN newLoginPasswordPrompt 不得拒载: %v", err)
	}
	if len(longReq.Subject()) > maxDialPromptSubjectBytes || !utf8.ValidString(longReq.Subject()) ||
		!strings.HasPrefix(longReq.Subject(), "admin@...") || !strings.HasSuffix(longReq.Subject(), ".example.com:2200") {
		t.Fatalf("超长 FQDN Subject 裁剪异常: len=%d subject=%q", len(longReq.Subject()), longReq.Subject())
	}
}
