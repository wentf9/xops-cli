package interact_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/sys/interact"
	"github.com/wentf9/xops-cli/internal/termstyle"
	"go.uber.org/goleak"
)

func TestAskpass_ZeroANSIEvenWithColorModeAlways(t *testing.T) {
	defer goleak.VerifyNone(t)
	askpassProg := writeAskpassWrapper(t)
	ctx := context.Background()

	assertAskpassConfirmZeroANSI(t, ctx, askpassProg)
	assertAskpassSecretZeroANSIAndTTYStyled(t, ctx, askpassProg)
}

func assertAskpassConfirmZeroANSI(t *testing.T, ctx context.Context, askpassProg string) {
	t.Helper()
	confirmRec := filepath.Join(t.TempDir(), "confirm-rec.txt")
	var out bytes.Buffer
	confirmUI, err := interact.NewStreamInteraction(interact.StreamSpec{
		In:          strings.NewReader(""),
		Out:         &out,
		Interactive: false,
		ColorPolicy: termstyle.Policy{Mode: termstyle.ModeAlways},
		Askpass: interact.AskpassConfig{
			Env: newAskpassStubEnv(t, map[string]string{
				"SSH_ASKPASS":          askpassProg,
				"SSH_ASKPASS_REQUIRE":  "force",
				"DISPLAY":              ":0",
				askpassHelperModeEnv:   "confirm-allow",
				askpassHelperRecordEnv: confirmRec,
			}),
		},
	})
	if err != nil {
		t.Fatalf("NewStreamInteraction(confirm askpass) 失败: %v", err)
	}
	cReq, err := ports.NewConfirmRequest(ports.ConfirmRequestSpec{
		Title:        "Host Key",
		Subject:      "10.0.0.1:22",
		Message:      "Trust host key?",
		Risk:         security.RiskDangerous,
		AllowAskpass: true,
	})
	if err != nil {
		t.Fatalf("NewConfirmRequest 失败: %v", err)
	}
	v, err := confirmUI.Confirm(ctx, cReq)
	if err != nil || v != security.VerdictAllow {
		t.Fatalf("askpass Confirm = (%v, %v), want (VerdictAllow, nil)", v, err)
	}
	confirmRecorded, err := os.ReadFile(confirmRec)
	if err != nil {
		t.Fatalf("读取 askpass confirm 记录失败: %v", err)
	}
	if strings.Contains(string(confirmRecorded), "\x1b") {
		t.Fatalf("SSH_ASKPASS Confirm 提示泄露了 ANSI 转义序列: %q", string(confirmRecorded))
	}
	if !strings.Contains(string(confirmRecorded), "[dangerous] Host Key: (10.0.0.1:22) Trust host key?") {
		t.Fatalf("SSH_ASKPASS Confirm 纯文本提示内容不符: %q", string(confirmRecorded))
	}
}

func assertAskpassSecretZeroANSIAndTTYStyled(t *testing.T, ctx context.Context, askpassProg string) {
	t.Helper()
	secretRec := filepath.Join(t.TempDir(), "secret-rec.txt")
	var out bytes.Buffer
	secretUI, err := interact.NewStreamInteraction(interact.StreamSpec{
		In:          strings.NewReader("tty-fallback\n"),
		Out:         &out,
		Interactive: true,
		ColorPolicy: termstyle.Policy{Mode: termstyle.ModeAlways},
		Askpass: interact.AskpassConfig{
			Env: newAskpassStubEnv(t, map[string]string{
				"SSH_ASKPASS":          askpassProg,
				"SSH_ASKPASS_REQUIRE":  "force",
				"DISPLAY":              ":0",
				askpassHelperModeEnv:   "secret",
				askpassHelperSecretEnv: "askpass-secret-val",
				askpassHelperRecordEnv: secretRec,
			}),
		},
	})
	if err != nil {
		t.Fatalf("NewStreamInteraction(secret askpass) 失败: %v", err)
	}
	sReq, err := ports.NewSecretPromptRequest(ports.SecretPromptRequestSpec{
		Title:        "SSH Key",
		Subject:      "web-01",
		Prompt:       "Passphrase:",
		AllowAskpass: true,
	})
	if err != nil {
		t.Fatalf("NewSecretPromptRequest 失败: %v", err)
	}
	if err := secretUI.PromptSecret(ctx, sReq, func(*secret.SecretBox) error { return nil }); err != nil {
		t.Fatalf("askpass PromptSecret 失败: %v", err)
	}
	secretRecorded, err := os.ReadFile(secretRec)
	if err != nil {
		t.Fatalf("读取 askpass secret 记录失败: %v", err)
	}
	if strings.Contains(string(secretRecorded), "\x1b") {
		t.Fatalf("SSH_ASKPASS Secret 提示泄露了 ANSI 转义序列: %q", string(secretRecorded))
	}
	if !strings.Contains(string(secretRecorded), "SSH Key (web-01) — Passphrase:") {
		t.Fatalf("SSH_ASKPASS Secret 纯文本提示内容不符: %q", string(secretRecorded))
	}

	ttySecretReq, err := ports.NewSecretPromptRequest(ports.SecretPromptRequestSpec{
		Title:   "Vault unlock",
		Subject: "local",
		Prompt:  "Master passphrase:",
	})
	if err != nil {
		t.Fatalf("NewSecretPromptRequest(vault) 失败: %v", err)
	}
	if err := secretUI.PromptSecret(ctx, ttySecretReq, func(*secret.SecretBox) error { return nil }); err != nil {
		t.Fatalf("TTY PromptSecret 失败: %v", err)
	}
	if !strings.Contains(out.String(), "\x1b[1mVault unlock\x1b[0m") {
		t.Fatalf("非 askpass 本地提示未应用着色: %q", out.String())
	}
}
