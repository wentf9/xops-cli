//go:build linux

package vaultagent_test

import (
	"testing"

	"github.com/wentf9/xops-cli/internal/host/sys/vaultagent"
	"go.uber.org/goleak"
	"golang.org/x/sys/unix"
)

func TestHardenProcessMemoryLinuxKernelState(t *testing.T) {
	defer goleak.VerifyNone(t)
	if err := vaultagent.HardenProcessMemory(); err != nil {
		t.Fatalf("HardenProcessMemory 失败: %v", err)
	}
	dumpable, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
	if err != nil {
		t.Fatalf("Prctl(PR_GET_DUMPABLE) 失败: %v", err)
	}
	if dumpable != 0 {
		t.Fatalf("PR_GET_DUMPABLE = %d, 期望 0", dumpable)
	}
	var rl unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_CORE, &rl); err != nil {
		t.Fatalf("Getrlimit(RLIMIT_CORE) 失败: %v", err)
	}
	if rl.Cur != 0 || rl.Max != 0 {
		t.Fatalf("RLIMIT_CORE = %+v, 期望 Cur=0 Max=0", rl)
	}
}
