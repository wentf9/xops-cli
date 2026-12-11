package interact_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/sys/interact"
	"go.uber.org/goleak"
)

const (
	askpassHelperModeEnv   = "XOPS_INTERACT_ASKPASS_MODE"
	askpassHelperBinEnv    = "XOPS_INTERACT_ASKPASS_BIN"
	askpassHelperSecretEnv = "XOPS_INTERACT_ASKPASS_SECRET"
	askpassHelperRecordEnv = "XOPS_INTERACT_ASKPASS_RECORD"
)

func TestHelperAskpass(t *testing.T) {
	mode := os.Getenv(askpassHelperModeEnv)
	if mode == "" {
		return
	}
	promptMode := os.Getenv("SSH_ASKPASS_PROMPT")
	promptArg := ""
	if len(os.Args) > 0 {
		promptArg = os.Args[len(os.Args)-1]
	}
	if recPath := os.Getenv(askpassHelperRecordEnv); recPath != "" {
		_ = os.WriteFile(recPath, []byte("mode="+promptMode+"\narg="+promptArg+"\n"), 0o600)
	}
	switch mode {
	case "tck":
		if promptMode == "confirm" {
			os.Exit(0)
		}
		_, _ = io.WriteString(os.Stdout, os.Getenv(askpassHelperSecretEnv)+"\nignored-second-line\n")
		os.Exit(0)
	case "secret":
		if promptMode != "" {
			os.Exit(3)
		}
		_, _ = io.WriteString(os.Stdout, os.Getenv(askpassHelperSecretEnv)+"\r\nsecond-line-ignored\n")
		os.Exit(0)
	case "confirm-allow":
		if promptMode != "confirm" {
			os.Exit(4)
		}
		os.Exit(0)
	case "confirm-deny":
		if promptMode != "confirm" {
			os.Exit(4)
		}
		os.Exit(1)
	case "cancel":
		os.Exit(1)
	case "empty":
		_, _ = io.WriteString(os.Stdout, "\n")
		os.Exit(0)
	case "oversized":
		_, _ = os.Stdout.Write(bytes.Repeat([]byte("X"), 65*1024))
		os.Exit(0)
	case "hang":
		// Use a live timer instead of select{} so compiled test binaries without -test.timeout or cgo do not trigger runtime deadlock detection before context cancellation.
		time.Sleep(30 * time.Second)
		os.Exit(2)
	default:
		os.Exit(2)
	}
}

func writeAskpassWrapper(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if runtime.GOOS == "windows" {
		p := filepath.Join(dir, "askpass.bat")
		body := "@echo off\r\n\"%" + askpassHelperBinEnv + "%\" -test.run=^TestHelperAskpass$ -- %*\r\n"
		if err := os.WriteFile(p, []byte(body), 0o700); err != nil {
			t.Fatalf("写入 Windows askpass 包装脚本失败: %v", err)
		}
		return p
	}
	p := filepath.Join(dir, "askpass.sh")
	body := "#!/bin/sh\nexec \"$" + askpassHelperBinEnv + "\" -test.run='^TestHelperAskpass$' -- \"$1\"\n"
	if err := os.WriteFile(p, []byte(body), 0o700); err != nil {
		t.Fatalf("写入 Unix askpass 包装脚本失败: %v", err)
	}
	return p
}

type askpassStubEnv struct {
	vars map[string]string
}

func newAskpassStubEnv(t *testing.T, extra map[string]string) ports.EnvPort {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable 失败: %v", err)
	}
	m := make(map[string]string, len(extra)+4)
	for _, kv := range os.Environ() {
		if k, v, ok := strings.Cut(kv, "="); ok && k != "" {
			if k == "SSH_ASKPASS" || k == "SSH_ASKPASS_REQUIRE" || k == "DISPLAY" || k == "WAYLAND_DISPLAY" || k == "SSH_ASKPASS_PROMPT" {
				continue
			}
			m[k] = v
		}
	}
	m[askpassHelperBinEnv] = exe
	maps.Copy(m, extra)
	return askpassStubEnv{vars: m}
}

func (e askpassStubEnv) LookupEnv(key string) (string, bool) {
	v, ok := e.vars[key]
	return v, ok
}

func (e askpassStubEnv) Environ() map[string]string {
	return maps.Clone(e.vars)
}

func (e askpassStubEnv) LookupLocalIdentity() (ports.LocalIdentityInfo, error) {
	var zero ports.LocalIdentityInfo
	return zero, ports.ErrUnsupported
}

func TestInteractionAskpassTriggerMatrixAndIsolation(t *testing.T) {
	defer goleak.VerifyNone(t)
	askpassProg := writeAskpassWrapper(t)

	t.Run("TriggerMatrix", func(t *testing.T) { verifyAskpassTriggerMatrix(t, askpassProg) })
	t.Run("ForceNeverBypassesAllowAskpassFalse", func(t *testing.T) { verifyAskpassForceIsolation(t, askpassProg) })
	t.Run("ConfirmSecretLimitsAndCancel", func(t *testing.T) { verifyAskpassConfirmLimitsAndCancel(t, askpassProg) })
}

type askpassMatrixCase struct {
	name        string
	hasTTY      bool
	env         map[string]string
	wantPrompt  bool
	expectAsk   bool
	expectUnavl bool
}

func verifyAskpassTriggerMatrix(t *testing.T, askpassProg string) {
	t.Helper()
	cases := []askpassMatrixCase{
		{name: "default_headless_display_uses_askpass", hasTTY: false, env: map[string]string{"SSH_ASKPASS": askpassProg, "DISPLAY": ":0"}, wantPrompt: true, expectAsk: true},
		{name: "default_headless_wayland_uses_askpass", hasTTY: false, env: map[string]string{"SSH_ASKPASS": askpassProg, "WAYLAND_DISPLAY": "wayland-0"}, wantPrompt: true, expectAsk: true},
		{name: "default_with_tty_prefers_tty", hasTTY: true, env: map[string]string{"SSH_ASKPASS": askpassProg, "DISPLAY": ":0"}, wantPrompt: true, expectAsk: false},
		{name: "default_headless_no_display_unavailable", hasTTY: false, env: map[string]string{"SSH_ASKPASS": askpassProg}, wantPrompt: false, expectUnavl: true},
		{
			name:       "prefer_with_tty_and_display_uses_askpass",
			hasTTY:     true,
			env:        map[string]string{"SSH_ASKPASS": askpassProg, "SSH_ASKPASS_REQUIRE": "prefer", "DISPLAY": ":1"},
			wantPrompt: true,
			expectAsk:  true,
		},
		{name: "prefer_with_tty_no_display_falls_back_tty", hasTTY: true, env: map[string]string{"SSH_ASKPASS": askpassProg, "SSH_ASKPASS_REQUIRE": "prefer"}, wantPrompt: true, expectAsk: false},
		{name: "force_with_tty_no_display_uses_askpass", hasTTY: true, env: map[string]string{"SSH_ASKPASS": askpassProg, "SSH_ASKPASS_REQUIRE": "force"}, wantPrompt: true, expectAsk: true},
		{name: "force_without_program_fails_closed", hasTTY: true, env: map[string]string{"SSH_ASKPASS_REQUIRE": "force"}, wantPrompt: false, expectUnavl: true},
		{
			name:        "never_headless_disables_askpass",
			hasTTY:      false,
			env:         map[string]string{"SSH_ASKPASS": askpassProg, "SSH_ASKPASS_REQUIRE": "never", "DISPLAY": ":0"},
			wantPrompt:  false,
			expectUnavl: true,
		},
		{name: "never_with_tty_uses_tty", hasTTY: true, env: map[string]string{"SSH_ASKPASS": askpassProg, "SSH_ASKPASS_REQUIRE": "never", "DISPLAY": ":0"}, wantPrompt: true, expectAsk: false},
	}
	sReq, err := ports.NewSecretPromptRequest(ports.SecretPromptRequestSpec{Prompt: "SSH password:", AllowAskpass: true})
	if err != nil {
		t.Fatalf("NewSecretPromptRequest 失败: %v", err)
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) { runAskpassMatrixCase(t, sReq, tc) })
	}
}

func runAskpassMatrixCase(t *testing.T, sReq ports.SecretPromptRequest, tc askpassMatrixCase) {
	t.Helper()
	envMap := maps.Clone(tc.env)
	envMap[askpassHelperModeEnv] = "secret"
	envMap[askpassHelperSecretEnv] = "from-askpass"
	var out bytes.Buffer
	ui, uErr := interact.NewStreamInteraction(interact.StreamSpec{
		In:          strings.NewReader("from-tty\n"),
		Out:         &out,
		Interactive: tc.hasTTY,
		Askpass:     interact.AskpassConfig{Env: newAskpassStubEnv(t, envMap)},
	})
	if uErr != nil {
		t.Fatalf("NewStreamInteraction 失败: %v", uErr)
	}
	if got := ui.CanPromptSecret(); got != tc.wantPrompt {
		t.Fatalf("CanPromptSecret() = %v, 期望 %v", got, tc.wantPrompt)
	}
	wantVal := "from-tty"
	if tc.expectAsk {
		wantVal = "from-askpass"
	}
	var matched bool
	pErr := secret.WithBytes([]byte(wantVal), func(wantBox *secret.SecretBox) error {
		return ui.PromptSecret(context.Background(), sReq, func(got *secret.SecretBox) error {
			matched = got.IsValid() && got.Equal(wantBox)
			return nil
		})
	})
	if tc.expectUnavl {
		if !errors.Is(pErr, ports.ErrInteractionUnavailable) {
			t.Fatalf("期望 ErrInteractionUnavailable，实际=%v", pErr)
		}
		return
	}
	if pErr != nil || !matched {
		t.Fatalf("PromptSecret 失配: err=%v matched=%v want=%q", pErr, matched, wantVal)
	}
}

func verifyAskpassForceIsolation(t *testing.T, askpassProg string) {
	t.Helper()
	ctx := context.Background()
	recFile := filepath.Join(t.TempDir(), "should-not-exist")
	env := newAskpassStubEnv(t, map[string]string{
		"SSH_ASKPASS":          askpassProg,
		"SSH_ASKPASS_REQUIRE":  "force",
		"DISPLAY":              ":0",
		askpassHelperModeEnv:   "secret",
		askpassHelperSecretEnv: "askpass-leak",
		askpassHelperRecordEnv: recFile,
	})
	vaultReq, err := ports.NewSecretPromptRequest(ports.SecretPromptRequestSpec{Prompt: "Vault master:"})
	if err != nil {
		t.Fatalf("NewSecretPromptRequest 失败: %v", err)
	}
	verifyAskpassForceTTYVaultUsesTTY(t, ctx, env, vaultReq, recFile)
	verifyAskpassForceHeadlessPipeRejects(t, ctx, env, vaultReq, recFile)
}

func verifyAskpassForceTTYVaultUsesTTY(t *testing.T, ctx context.Context, env ports.EnvPort, vaultReq ports.SecretPromptRequest, recFile string) {
	t.Helper()
	var out bytes.Buffer
	ttyUI, err := interact.NewStreamInteraction(interact.StreamSpec{
		In:          strings.NewReader("vault-tty-secret\nyes\n"),
		Out:         &out,
		Interactive: true,
		Askpass:     interact.AskpassConfig{Env: env},
	})
	if err != nil {
		t.Fatalf("NewStreamInteraction 失败: %v", err)
	}
	var vaultOK bool
	err = secret.WithBytes([]byte("vault-tty-secret"), func(wantBox *secret.SecretBox) error {
		return ttyUI.PromptSecret(ctx, vaultReq, func(got *secret.SecretBox) error {
			vaultOK = got.Equal(wantBox)
			return nil
		})
	})
	if err != nil || !vaultOK {
		t.Fatalf("force 下有 TTY Vault 解锁应走 TTY，实际 err=%v ok=%v", err, vaultOK)
	}
	if _, statErr := os.Stat(recFile); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatal("AllowAskpass=false 的 Vault 解锁竟触发了 askpass 子进程")
	}
}

func verifyAskpassForceHeadlessPipeRejects(t *testing.T, ctx context.Context, env ports.EnvPort, vaultReq ports.SecretPromptRequest, recFile string) {
	t.Helper()
	rPipe, wPipe, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe 失败: %v", err)
	}
	defer func() { _ = rPipe.Close(); _ = wPipe.Close() }()
	fileUI, err := interact.NewFileInteraction(rPipe, wPipe)
	if err != nil {
		t.Fatalf("NewFileInteraction 失败: %v", err)
	}
	fileUI.SetAskpassConfig(interact.AskpassConfig{Env: env})
	if fileUI.CanInteract() || !fileUI.CanPromptSecret() {
		t.Fatalf("无头管道 + force: CanInteract=%v CanPromptSecret=%v", fileUI.CanInteract(), fileUI.CanPromptSecret())
	}
	if err := fileUI.PromptSecret(ctx, vaultReq, func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrInteractionUnavailable) {
		t.Fatalf("无头 Vault 解锁 = %v, 期望 ErrInteractionUnavailable", err)
	}
	txtReq, _ := ports.NewTextPromptRequest(ports.TextPromptRequestSpec{Prompt: "Tag:"})
	if _, err := fileUI.PromptText(ctx, txtReq); !errors.Is(err, ports.ErrInteractionUnavailable) {
		t.Fatalf("无头 PromptText = %v, 期望 ErrInteractionUnavailable", err)
	}
	if _, statErr := os.Stat(recFile); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatal("无头 AllowAskpass=false / PromptText 竟触发了 askpass 子进程")
	}
}

func verifyAskpassConfirmLimitsAndCancel(t *testing.T, askpassProg string) {
	t.Helper()
	ctx := context.Background()
	recFile := filepath.Join(t.TempDir(), "askpass.rec")
	mkHeadless := func(mode string) *interact.Interaction {
		var out bytes.Buffer
		ui, err := interact.NewStreamInteraction(interact.StreamSpec{
			In:          strings.NewReader(""),
			Out:         &out,
			Interactive: false,
			Askpass: interact.AskpassConfig{
				Env: newAskpassStubEnv(t, map[string]string{
					"SSH_ASKPASS":          askpassProg,
					"DISPLAY":              ":0",
					"SSH_ASKPASS_PROMPT":   "stale-inherited",
					askpassHelperModeEnv:   mode,
					askpassHelperSecretEnv: "s3cr3t-line",
					askpassHelperRecordEnv: recFile,
				}),
			},
		})
		if err != nil {
			t.Fatalf("NewStreamInteraction 失败: %v", err)
		}
		return ui
	}

	cAsk, _ := ports.NewConfirmRequest(ports.ConfirmRequestSpec{Message: "Trust host key?", Risk: security.RiskModerate, AllowAskpass: true})
	if v, err := mkHeadless("confirm-allow").Confirm(ctx, cAsk); err != nil || v != security.VerdictAllow {
		t.Fatalf("Confirm(allow) = (%v, %v), 期望 (VerdictAllow, nil)", v, err)
	}
	recBytes, err := os.ReadFile(recFile)
	if err != nil || !strings.Contains(string(recBytes), "mode=confirm\n") {
		t.Fatalf("Confirm 未设置 SSH_ASKPASS_PROMPT=confirm: %q (err=%v)", string(recBytes), err)
	}
	if v, err := mkHeadless("confirm-deny").Confirm(ctx, cAsk); err != nil || v != security.VerdictDeny {
		t.Fatalf("Confirm(deny exit 1) = (%v, %v), 期望 (VerdictDeny, nil)", v, err)
	}

	sAsk, _ := ports.NewSecretPromptRequest(ports.SecretPromptRequestSpec{Prompt: "Passphrase:", AllowAskpass: true})
	if err := mkHeadless("cancel").PromptSecret(ctx, sAsk, func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrInteractionCanceled) {
		t.Fatalf("askpass 非零退出期望 ErrInteractionCanceled，实际=%v", err)
	}
	if err := mkHeadless("empty").PromptSecret(ctx, sAsk, func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("askpass 空输出期望 ErrInvalidArgument，实际=%v", err)
	}
	if err := mkHeadless("oversized").PromptSecret(ctx, sAsk, func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrLimitExceeded) {
		t.Fatalf("askpass 超 64KiB 输出期望 ErrLimitExceeded，实际=%v", err)
	}

	cCtx, cancel := context.WithTimeout(ctx, 150*time.Millisecond)
	defer cancel()
	if err := mkHeadless("hang").PromptSecret(cCtx, sAsk, func(*secret.SecretBox) error { return nil }); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("askpass 超时取消期望 DeadlineExceeded，实际=%v", err)
	}
}
