//go:build unix

package main

import (
	"context"
	"io"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/entry/cli"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

func TestWireRuntimeWithColor_InteractionPolicyRealPTY(t *testing.T) {
	defer goleak.VerifyNone(t)
	clearProcessColorEnv(t)
	setupInitializedRootEnv(t)

	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("i18n.LoadCatalog: %v", err)
	}
	loc := cat.For(domi18n.LocaleEn)
	ctx := context.Background()

	req, err := ports.NewConfirmRequest(ports.ConfirmRequestSpec{
		Title:   "Delete node",
		Subject: "web-01",
		Message: "Confirm destructive action?",
		Risk:    security.RiskDangerous,
	})
	if err != nil {
		t.Fatalf("NewConfirmRequest: %v", err)
	}

	alwaysOut := runWiredInteractionConfirmOnPTY(t, ctx, loc, cli.EngineInitOptions{
		ColorMode: termstyle.ModeAlways,
	}, termstyle.HostCaps{
		Env: termstyle.EnvSnapshot{NoColor: "1"},
	}, false, req)
	if !strings.Contains(alwaysOut, "\x1b[1;31m[dangerous]\x1b[0m") || !strings.Contains(alwaysOut, "\x1b[36mweb-01\x1b[0m") {
		t.Fatalf("CLI ModeAlways 应在 PTY 交互提示输出粗红 [dangerous] 与青色主体 SGR: got=%q", alwaysOut)
	}

	neverOut := runWiredInteractionConfirmOnPTY(t, ctx, loc, cli.EngineInitOptions{
		ColorMode: termstyle.ModeNever,
	}, termstyle.HostCaps{
		Stdout: termstyle.StreamCaps{IsTTY: true, VTEnabled: true},
		Stderr: termstyle.StreamCaps{IsTTY: true, VTEnabled: true},
	}, false, req)
	assertNoSGR(t, "CLI ModeNever PTY prompt", neverOut)
	if !strings.Contains(neverOut, "[dangerous]") {
		t.Fatalf("CLI ModeNever PTY 提示缺少文本: %q", neverOut)
	}

	noColorOut := runWiredInteractionConfirmOnPTY(t, ctx, loc, cli.EngineInitOptions{
		ColorMode: termstyle.ModeUnset,
	}, termstyle.HostCaps{
		Env:    termstyle.EnvSnapshot{NoColor: "1"},
		Stdout: termstyle.StreamCaps{IsTTY: true, VTEnabled: true},
	}, false, req)
	assertNoSGR(t, "CLI NO_COLOR=1 PTY prompt", noColorOut)

	autoOut := runWiredInteractionConfirmOnPTY(t, ctx, loc, cli.EngineInitOptions{
		ColorMode: termstyle.ModeUnset,
	}, termstyle.HostCaps{
		Stdout: termstyle.StreamCaps{IsTTY: true, VTEnabled: true},
	}, false, req)
	if !strings.Contains(autoOut, "\x1b[1;31m[dangerous]\x1b[0m") {
		t.Fatalf("CLI ModeUnset 正常 PTY 应自动启用粗红 SGR: got=%q", autoOut)
	}

	muxOut := runWiredInteractionConfirmOnPTY(t, ctx, loc, cli.EngineInitOptions{
		ColorMode: termstyle.ModeAlways,
	}, termstyle.HostCaps{}, true, req)
	assertNoSGR(t, "muxdaemon ModeAlways PTY prompt", muxOut)

	masterJSON, slaveJSON := openRealUnixPTYPair(t, 80, 24)
	defer func() {
		_ = slaveJSON.Close()
		_ = masterJSON.Close()
	}()
	rtJSON, err := wireRuntimeWith(ctx, cli.EngineInitOptions{
		ColorMode: termstyle.ModeAlways,
		JSONOut:   true,
	}, runtimeModeCLI, slaveJSON, slaveJSON, runtimeWireExtra{
		stderr: slaveJSON,
		loc:    loc,
		hostColor: termstyle.HostCaps{
			Stdout: termstyle.StreamCaps{IsTTY: true, VTEnabled: true},
			Stderr: termstyle.StreamCaps{IsTTY: true, VTEnabled: true},
		},
	})
	if err != nil {
		t.Fatalf("wireRuntimeWith(JSONOut): %v", err)
	}
	defer func() { _ = rtJSON.Close(ctx) }()
	if rtJSON.interaction.CanInteract() {
		t.Fatal("JSONOut=true 下 rt.interaction.CanInteract() 必须为 false")
	}

	rtMCP, err := wireRuntimeWith(ctx, cli.EngineInitOptions{
		ColorMode: termstyle.ModeAlways,
	}, runtimeModeMCP, slaveJSON, slaveJSON, runtimeWireExtra{
		stderr: slaveJSON,
		loc:    loc,
		hostColor: termstyle.HostCaps{
			Stdout: termstyle.StreamCaps{IsTTY: true, VTEnabled: true},
		},
	})
	if err != nil {
		t.Fatalf("wireRuntimeWith(MCP PTY): %v", err)
	}
	defer func() { _ = rtMCP.Close(ctx) }()
	if rtMCP.interaction != nil || rtMCP.engineCfg.Runtime.Interaction != nil || rtMCP.engineCfg.Security.Approver != nil {
		t.Fatal("MCP 模式在真实 PTY 下也必须保持零 Interaction / Approver")
	}
}

func runWiredInteractionConfirmOnPTY(
	t *testing.T,
	ctx context.Context,
	loc *i18n.Localizer,
	opts cli.EngineInitOptions,
	hostColor termstyle.HostCaps,
	forMuxDaemon bool,
	req ports.ConfirmRequest,
) string {
	t.Helper()
	master, slave := openRealUnixPTYPair(t, 80, 24)
	defer func() {
		_ = master.Close()
	}()

	var (
		rt  *wiredRuntime
		err error
	)
	if forMuxDaemon {
		rt, err = wireRuntimeForMuxDaemon(ctx, opts, slave, slave, loc)
	} else {
		rt, err = wireRuntimeWith(ctx, opts, runtimeModeCLI, slave, slave, runtimeWireExtra{stderr: slave, loc: loc, hostColor: hostColor})
	}
	if err != nil {
		_ = slave.Close()
		t.Fatalf("wire runtime on PTY: %v", err)
	}
	defer func() {
		_ = slave.Close()
		_ = rt.Close(ctx)
	}()

	collector := newPipeCollector()
	promptCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	var verdict security.Verdict
	nErr := conc.RunScoped(promptCtx, func(_ context.Context, n *conc.Nursery) error {
		if err := n.Go(func(context.Context) error {
			collector.drain(master)
			return nil
		}); err != nil {
			return err
		}
		if err := n.Go(func(context.Context) error {
			waitPTYContains(t, collector, "[y/N]:", 3*time.Second)
			_, wErr := io.WriteString(master, "n\n")
			return wErr
		}); err != nil {
			return err
		}
		var cErr error
		verdict, cErr = rt.interaction.Confirm(promptCtx, req)
		_ = slave.Close()
		return cErr
	})
	if nErr != nil {
		t.Fatalf("PTY Confirm 失败: err=%v out=%q", nErr, collector.String())
	}
	if verdict != security.VerdictDeny {
		t.Fatalf("输入 n 后 Confirm 应返回 VerdictDeny，实际=%v out=%q", verdict, collector.String())
	}
	return collector.String()
}

func waitPTYContains(t *testing.T, c *pipeCollector, substr string, timeout time.Duration) {
	t.Helper()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		plain := security.StripTerminalEscapes(c.String(), security.TerminalStripOptions{})
		if strings.Contains(plain, substr) {
			return
		}
		select {
		case <-c.notify:
		case <-timer.C:
			t.Fatalf("等待 PTY 输出 %q 超时: out=%q", substr, c.String())
		}
	}
}

func assertNoSGR(t *testing.T, label, s string) {
	t.Helper()
	for i := 0; i < len(s); i++ {
		if s[i] != '\x1b' || i+2 >= len(s) || s[i+1] != '[' {
			continue
		}
		j := i + 2
		for j < len(s) && ((s[j] >= '0' && s[j] <= '9') || s[j] == ';') {
			j++
		}
		if j < len(s) && s[j] == 'm' {
			t.Fatalf("%s 严禁包含 ANSI SGR 序列 %q: full=%q", label, s[i:j+1], s)
		}
	}
}
