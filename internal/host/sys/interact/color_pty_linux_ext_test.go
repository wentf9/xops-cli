//go:build linux

package interact_test

import (
	"context"
	"io"
	"strings"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/sys/interact"
	"github.com/wentf9/xops-cli/internal/termstyle"
	"go.uber.org/goleak"
)

func TestLinuxRealPTY_ColorPolicyResolution(t *testing.T) {
	defer goleak.VerifyNone(t)
	master, slave := openLinuxInteractPTYPair(t)
	ui, err := interact.NewFileInteraction(slave, slave)
	if err != nil {
		t.Fatalf("NewFileInteraction 失败: %v", err)
	}
	req, err := ports.NewConfirmRequest(ports.ConfirmRequestSpec{
		Title:   "Deploy",
		Subject: "web-01",
		Message: "Proceed?",
		Risk:    security.RiskDangerous,
	})
	if err != nil {
		t.Fatalf("NewConfirmRequest 失败: %v", err)
	}

	if _, err := io.WriteString(master, "n\n"); err != nil {
		t.Fatalf("写入 PTY master 失败: %v", err)
	}
	if _, err := ui.Confirm(context.Background(), req); err != nil {
		t.Fatalf("默认无色 Confirm 失败: %v", err)
	}
	plainOut := readAvailablePTY(t, master)
	if strings.Contains(plainOut, "\x1b[1;31m") {
		t.Fatalf("未配置 ColorPolicy 时不应输出 SGR 着色: %q", plainOut)
	}

	ui.SetColorPolicy(termstyle.Policy{Mode: termstyle.ModeAuto})
	if _, err := io.WriteString(master, "y\n"); err != nil {
		t.Fatalf("写入 PTY master 失败: %v", err)
	}
	v, err := ui.Confirm(context.Background(), req)
	if err != nil || v != security.VerdictAllow {
		t.Fatalf("着色 Confirm = (%v, %v), want (VerdictAllow, nil)", v, err)
	}
	styledOut := readAvailablePTY(t, master)
	if !strings.Contains(styledOut, "\x1b[1;31m[dangerous]\x1b[0m") || !strings.Contains(styledOut, "\x1b[36mweb-01\x1b[0m") {
		t.Fatalf("真实 Linux PTY 未按 ModeAuto 渲染预期语义 SGR: %q", styledOut)
	}

	ui.SetColorPolicy(termstyle.Policy{
		Mode: termstyle.ModeAuto,
		Host: termstyle.HostCaps{Env: termstyle.EnvSnapshot{NoColor: "1"}},
	})
	if _, err := io.WriteString(master, "n\n"); err != nil {
		t.Fatalf("写入 PTY master 失败: %v", err)
	}
	if _, err := ui.Confirm(context.Background(), req); err != nil {
		t.Fatalf("NO_COLOR Confirm 失败: %v", err)
	}
	noColorOut := readAvailablePTY(t, master)
	if strings.Contains(noColorOut, "\x1b[1;31m") {
		t.Fatalf("NO_COLOR=1 下不应输出 SGR 着色: %q", noColorOut)
	}
}
