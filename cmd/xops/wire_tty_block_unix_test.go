//go:build unix

package main

import (
	"context"
	"io"
	"os"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli"
)

func TestWireRuntime_TTYBlockingForJSONAndStrictAgentNonTTY(t *testing.T) {
	defer goleak.VerifyNone(t)
	setupInitializedRootEnv(t)

	master, slave := openRealUnixPTYPair(t, 80, 24)
	defer func() {
		_ = slave.Close()
		_ = master.Close()
	}()
	devNull, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatalf("open %s: %v", os.DevNull, err)
	}
	defer func() { _ = devNull.Close() }()

	cases := []struct {
		name           string
		opts           cli.EngineInitOptions
		stdin          io.Reader
		stdout         io.Writer
		wantCanApprove bool
	}{
		{
			name:           "json_strict_agent_on_tty_blocks_tty",
			opts:           cli.EngineInitOptions{PolicyProfile: engine.PolicyProfileStrictAgent, JSONOut: true},
			stdin:          slave,
			stdout:         slave,
			wantCanApprove: false,
		},
		{
			name:           "json_strict_operator_on_tty_blocks_tty",
			opts:           cli.EngineInitOptions{PolicyProfile: engine.PolicyProfileStrictOperator, JSONOut: true},
			stdin:          slave,
			stdout:         slave,
			wantCanApprove: false,
		},
		{
			name:           "json_direct_operator_on_tty_blocks_tty",
			opts:           cli.EngineInitOptions{PolicyProfile: engine.PolicyProfileDirectOperator, JSONOut: true},
			stdin:          slave,
			stdout:         slave,
			wantCanApprove: false,
		},
		{
			name:           "strict_agent_non_tty_stdin_blocks_tty",
			opts:           cli.EngineInitOptions{PolicyProfile: engine.PolicyProfileStrictAgent},
			stdin:          devNull,
			stdout:         slave,
			wantCanApprove: false,
		},
		{
			name:           "strict_agent_interactive_tty_keeps_approval",
			opts:           cli.EngineInitOptions{PolicyProfile: engine.PolicyProfileStrictAgent},
			stdin:          slave,
			stdout:         slave,
			wantCanApprove: true,
		},
		{
			name:           "strict_operator_interactive_tty_keeps_approval",
			opts:           cli.EngineInitOptions{PolicyProfile: engine.PolicyProfileStrictOperator},
			stdin:          slave,
			stdout:         slave,
			wantCanApprove: true,
		},
		{
			name:           "direct_operator_interactive_tty_keeps_approval",
			opts:           cli.EngineInitOptions{PolicyProfile: engine.PolicyProfileDirectOperator},
			stdin:          slave,
			stdout:         slave,
			wantCanApprove: true,
		},
	}

	ctx := context.Background()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertWireTTYBlockCase(t, ctx, tc.opts, tc.stdin, tc.stdout, tc.wantCanApprove)
		})
	}
}

func assertWireTTYBlockCase(
	t *testing.T,
	ctx context.Context,
	opts cli.EngineInitOptions,
	stdin io.Reader,
	stdout io.Writer,
	wantCanApprove bool,
) {
	t.Helper()
	rt, err := wireRuntime(ctx, opts, runtimeModeCLI, stdin, stdout)
	if err != nil {
		t.Fatalf("wireRuntime: %v", err)
	}
	defer func() {
		if cErr := rt.Close(ctx); cErr != nil {
			t.Errorf("rt.Close: %v", cErr)
		}
	}()
	if rt.interaction == nil || rt.engineCfg.Security.Approver == nil {
		t.Fatal("CLI mode must still wire interaction and approver adapters")
	}
	if got := rt.interaction.CanApprove(); got != wantCanApprove {
		t.Fatalf("CanApprove() = %v, want %v", got, wantCanApprove)
	}
	if got := rt.interaction.CanInteract(); got != wantCanApprove {
		t.Fatalf("CanInteract() = %v, want %v", got, wantCanApprove)
	}
	if !wantCanApprove && rt.engineCfg.Storage.RememberPrompted != engine.RememberNever {
		t.Fatalf("RememberPrompted = %v, want RememberNever when TTY is blocked", rt.engineCfg.Storage.RememberPrompted)
	}
}
