package interact_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck"
	"github.com/wentf9/xops-cli/internal/host/sys/interact"
	"go.uber.org/goleak"
)

var (
	_ ports.InteractionPort     = (*interact.Interaction)(nil)
	_ ports.ApprovalPort        = (*interact.Interaction)(nil)
	_ ports.SecretPromptCapable = (*interact.Interaction)(nil)
)

func TestTCKInteraction(t *testing.T) {
	defer goleak.VerifyNone(t)
	askpassProg := writeAskpassWrapper(t)
	tck.RunInteractionSuite(t, tck.InteractionFixture{
		NewInteraction: func(t *testing.T) ports.InteractionPort {
			t.Helper()
			in := strings.NewReader("yes\ntck-tag-ok\n")
			if strings.Contains(t.Name(), "PromptSecret") {
				in = strings.NewReader(tck.TestSecretTokenA + "\n")
			}
			var out bytes.Buffer
			ui, err := interact.NewStreamInteraction(interact.StreamSpec{
				In:          in,
				Out:         &out,
				Interactive: true,
			})
			if err != nil {
				t.Fatalf("NewStreamInteraction 失败: %v", err)
			}
			return ui
		},
		NewHeadlessAskpassInteraction: func(t *testing.T) ports.InteractionPort {
			t.Helper()
			var out bytes.Buffer
			ui, err := interact.NewStreamInteraction(interact.StreamSpec{
				In:          strings.NewReader(""),
				Out:         &out,
				Interactive: false,
				Askpass: interact.AskpassConfig{
					Env: newAskpassStubEnv(t, map[string]string{
						"SSH_ASKPASS":          askpassProg,
						"DISPLAY":              ":0",
						askpassHelperModeEnv:   "tck",
						askpassHelperSecretEnv: tck.TestSecretTokenA,
					}),
				},
			})
			if err != nil {
				t.Fatalf("NewStreamInteraction(headless askpass) 失败: %v", err)
			}
			return ui
		},
		ExpectedSecret: tck.TestSecretTokenA,
		ExpectedText:   "tck-tag-ok",
	})
}

func TestInteractionFailClosedAndPipeUnavailable(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	var zero interact.Interaction
	if zero.CanInteract() {
		t.Fatal("零值 Interaction.CanInteract() 必须为 false")
	}
	cReq, err := ports.NewConfirmRequest(ports.ConfirmRequestSpec{Message: "Delete host?", Risk: security.RiskDangerous})
	if err != nil {
		t.Fatalf("NewConfirmRequest 失败: %v", err)
	}
	if v, err := zero.Confirm(ctx, cReq); v != security.VerdictDeny || !errors.Is(err, ports.ErrInteractionUnavailable) {
		t.Fatalf("零值 Confirm 期望 (VerdictDeny, ErrInteractionUnavailable)，实际得到 (%v, %v)", v, err)
	}

	rPipe, wPipe, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe 失败: %v", err)
	}
	defer func() {
		_ = rPipe.Close()
		_ = wPipe.Close()
	}()
	fileUI, err := interact.NewFileInteraction(rPipe, wPipe)
	if err != nil {
		t.Fatalf("NewFileInteraction 失败: %v", err)
	}
	if fileUI.CanInteract() {
		t.Fatal("管道文件句柄 CanInteract() 必须为 false")
	}
	if v, err := fileUI.Confirm(ctx, cReq); v != security.VerdictDeny || !errors.Is(err, ports.ErrInteractionUnavailable) {
		t.Fatalf("非 TTY Confirm 期望 ErrInteractionUnavailable，实际得到 (%v, %v)", v, err)
	}
}

func TestInteractionDefaultDenyAndEmptySecretReject(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	cReq, err := ports.NewConfirmRequest(ports.ConfirmRequestSpec{Message: "Delete host?", Risk: security.RiskDangerous})
	if err != nil {
		t.Fatalf("NewConfirmRequest 失败: %v", err)
	}
	for _, ans := range []string{"\n", "no\n", "maybe\n", "yess\n"} {
		var out bytes.Buffer
		ui, sErr := interact.NewStreamInteraction(interact.StreamSpec{
			In:          strings.NewReader(ans),
			Out:         &out,
			Interactive: true,
		})
		if sErr != nil {
			t.Fatalf("NewStreamInteraction 失败: %v", sErr)
		}
		v, cErr := ui.Confirm(ctx, cReq)
		if cErr != nil || v != security.VerdictDeny {
			t.Fatalf("Confirm(%q) 期望 (VerdictDeny, nil)，实际得到 (%v, %v)", ans, v, cErr)
		}
	}

	sReq, err := ports.NewSecretPromptRequest(ports.SecretPromptRequestSpec{Prompt: "Passphrase:"})
	if err != nil {
		t.Fatalf("NewSecretPromptRequest 失败: %v", err)
	}
	var out bytes.Buffer
	ui, err := interact.NewStreamInteraction(interact.StreamSpec{
		In:          strings.NewReader("\r\n"),
		Out:         &out,
		Interactive: true,
	})
	if err != nil {
		t.Fatalf("NewStreamInteraction 失败: %v", err)
	}
	if err := ui.PromptSecret(ctx, sReq, func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("空机密输入期望 ErrInvalidArgument，实际得到: %v", err)
	}
}

func TestInteraction_OverlongLineRejectsAndDrains(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	overlong := strings.Repeat("a", 4100) + "y\nno\n"
	var out bytes.Buffer
	ui, err := interact.NewStreamInteraction(interact.StreamSpec{
		In:          strings.NewReader(overlong),
		Out:         &out,
		Interactive: true,
	})
	if err != nil {
		t.Fatalf("NewStreamInteraction 失败: %v", err)
	}
	tReq, err := ports.NewTextPromptRequest(ports.TextPromptRequestSpec{Prompt: "Input:"})
	if err != nil {
		t.Fatalf("NewTextPromptRequest 失败: %v", err)
	}
	if _, err := ui.PromptText(ctx, tReq); !errors.Is(err, ports.ErrLimitExceeded) {
		t.Fatalf("超长输入行 PromptText = %v, 期望 ErrLimitExceeded", err)
	}
	cReq, err := ports.NewConfirmRequest(ports.ConfirmRequestSpec{Message: "Proceed?", Risk: security.RiskDangerous})
	if err != nil {
		t.Fatalf("NewConfirmRequest 失败: %v", err)
	}
	v, err := ui.Confirm(ctx, cReq)
	if err != nil || v != security.VerdictDeny {
		t.Fatalf("排空后后续 Confirm 应读取下一行 no 并返回 VerdictDeny，实际得到 (%v, %v)", v, err)
	}
}

func TestTCKApprovalPort(t *testing.T) {
	defer goleak.VerifyNone(t)
	tck.RunApprovalPortTCK(t, tck.ApprovalPortFactory{
		NewApprove: func(t *testing.T) ports.ApprovalPort {
			return mustStreamApprovalPort(t, "approve\n", true)
		},
		NewDeny: func(t *testing.T) ports.ApprovalPort {
			return mustStreamApprovalPort(t, "no\n", true)
		},
		NewCancel: func(t *testing.T) ports.ApprovalPort {
			return mustStreamApprovalPort(t, "cancel\n", true)
		},
		NewUnavailable: func(t *testing.T) ports.ApprovalPort {
			return mustStreamApprovalPort(t, "approve\n", false)
		},
		ExpectedChannel: ports.ApprovalChannelTTY,
	})
	assertApprovalPortZeroAndHeadlessAskpassFailClosed(t)
}

func mustStreamApprovalPort(t *testing.T, input string, interactive bool) *interact.Interaction {
	t.Helper()
	var out bytes.Buffer
	ui, err := interact.NewStreamInteraction(interact.StreamSpec{
		In:          strings.NewReader(input),
		Out:         &out,
		Interactive: interactive,
	})
	if err != nil {
		t.Fatalf("NewStreamInteraction 失败: %v", err)
	}
	return ui
}

func assertApprovalPortZeroAndHeadlessAskpassFailClosed(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	req := tck.MustApprovalPromptRequest(t, tck.NewDeterministicEntropy(201))

	var zero interact.Interaction
	if zero.CanApprove() || zero.Channel() != ports.ApprovalChannelInvalid {
		t.Fatalf("零值 Interaction 审批能力异常: canApprove=%v channel=%v", zero.CanApprove(), zero.Channel())
	}
	if resp, err := zero.PromptApproval(ctx, req); resp.IsValid() || !errors.Is(err, ports.ErrApprovalChannelUnavailable) {
		t.Fatalf("零值 PromptApproval 期望 (invalid, ErrApprovalChannelUnavailable)，实际=(%v, %v)", resp.IsValid(), err)
	}

	askpassProg := writeAskpassWrapper(t)
	var out bytes.Buffer
	headlessUI, err := interact.NewStreamInteraction(interact.StreamSpec{
		In:          strings.NewReader(""),
		Out:         &out,
		Interactive: false,
		Askpass: interact.AskpassConfig{
			Env: newAskpassStubEnv(t, map[string]string{
				"SSH_ASKPASS":          askpassProg,
				"DISPLAY":              ":0",
				askpassHelperModeEnv:   "tck",
				askpassHelperSecretEnv: tck.TestSecretTokenA,
			}),
		},
	})
	if err != nil {
		t.Fatalf("NewStreamInteraction(headless askpass) 失败: %v", err)
	}
	if !headlessUI.CanPromptSecret() {
		t.Fatal("已配置可用 SSH_ASKPASS 的无头适配器 CanPromptSecret() 必须为 true")
	}
	if headlessUI.CanApprove() {
		t.Fatal("无头 SSH_ASKPASS 下 CanApprove() 必须为 false，严禁将 askpass 用于高风险审批")
	}
	if headlessUI.Channel() != ports.ApprovalChannelTTY {
		t.Fatalf("有效 Interaction.Channel() = %v，期望 ApprovalChannelTTY", headlessUI.Channel())
	}
	if resp, pErr := headlessUI.PromptApproval(ctx, req); resp.IsValid() || !errors.Is(pErr, ports.ErrApprovalChannelUnavailable) {
		t.Fatalf("无头 SSH_ASKPASS 下 PromptApproval 期望 (invalid, ErrApprovalChannelUnavailable)，实际=(%v, %v)", resp.IsValid(), pErr)
	}

	eofUI := mustStreamApprovalPort(t, "", true)
	eofResp, eofErr := eofUI.PromptApproval(ctx, req)
	if eofErr != nil || !eofResp.IsValid() || !eofResp.Canceled() || !eofResp.EnvelopeDigest().Equal(req.EnvelopeDigest()) {
		t.Fatalf("EOF PromptApproval 期望 (Canceled, nil, digestMatch)，实际=(%v, %v)", eofResp.Decision(), eofErr)
	}
}
