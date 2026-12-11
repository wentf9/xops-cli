//go:build windows && e2e

package main_test

import (
	"context"
	"errors"
	"os/exec"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
)

func terminateChildOnEarlyFailure(_ *exec.Cmd, cancel context.CancelFunc) {
	cancel()
}

func stopChildAndVerifyShutdown(
	t *testing.T,
	binPath string,
	env []string,
	xopsHome pathalg.LocalDir,
	cmd *exec.Cmd,
	cancel context.CancelFunc,
	label string,
	_ func() string,
) {
	t.Helper()
	cancel()
	_ = cmd.Wait()

	if countRemainingLocks(t, xopsHome) == 0 {
		t.Fatalf("%s Windows TerminateProcess 硬终止后应遗留死亡锁文件供对账验证", label)
	}
	stdout, stderr, code, err := runCompiledXops(binPath, env, nil, "audit", "reconcile", "--json")
	if err != nil || code != 0 {
		t.Fatalf("%s 硬终止后执行 audit reconcile 失败: code=%d err=%v stdout=%q stderr=%q", label, code, err, stdout, stderr)
	}
	assertNoRemainingLocks(t, xopsHome)
}

func countRemainingLocks(t *testing.T, xopsHome pathalg.LocalDir) int {
	t.Helper()
	rootFS := osfs.NewScopedRootFS()
	runDirDest, _ := pathalg.ParseLocalRootedDest("run")
	count := 0
	err := rootFS.WithRoot(xopsHome, func(root ports.RootHandle) error {
		entries, rErr := root.ReadDir(algebraic.Some(runDirDest))
		if rErr != nil {
			return rErr
		}
		count = len(entries)
		return nil
	})
	if err != nil && !errors.Is(err, ports.ErrNotFound) {
		t.Fatalf("扫描 run 锁目录失败: %v", err)
	}
	return count
}
