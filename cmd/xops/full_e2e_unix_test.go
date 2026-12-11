//go:build !windows && e2e

package main_test

import (
	"context"
	"os"
	"os/exec"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
)

func terminateChildOnEarlyFailure(cmd *exec.Cmd, cancel context.CancelFunc) {
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Signal(os.Interrupt)
		return
	}
	cancel()
}

func stopChildAndVerifyShutdown(
	t *testing.T,
	_ string,
	_ []string,
	xopsHome pathalg.LocalDir,
	cmd *exec.Cmd,
	cancel context.CancelFunc,
	label string,
	readStderr func() string,
) {
	t.Helper()
	if cmd.Process != nil {
		_ = cmd.Process.Signal(os.Interrupt)
	} else {
		cancel()
	}
	if err := cmd.Wait(); err != nil {
		stderrText := ""
		if readStderr != nil {
			stderrText = readStderr()
		}
		t.Fatalf("%s 收到 SIGINT 期望退出码 0，实际=%v stderr=%q", label, err, stderrText)
	}
	assertNoRemainingLocks(t, xopsHome)
}
