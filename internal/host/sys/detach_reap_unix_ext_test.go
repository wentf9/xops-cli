//go:build unix

package sys_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/internal/host/sys"
	"go.uber.org/goleak"
	"golang.org/x/sys/unix"
)

func TestDetachedMuxSpawnerReapsExitedChildWithoutZombie(t *testing.T) {
	defer goleak.VerifyNone(t)
	spawner, _ := newTestDetachedSpawner(t)
	defer func() { _ = spawner.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	res, err := spawner.Spawn(ctx, sys.DetachedSpawnRequest{
		ArgsSpec: &sys.DetachedFixedArgs{Args: []string{"-test.run=^TestHelperProcess$", "--"}},
		Env:      map[string]string{helperEnvModeKey: "detached-noninteractive"},
		Payload:  []byte(`{"target":"reap-check"}`),
	})
	if err != nil {
		t.Fatalf("Spawn 失败: %v", err)
	}

	deadline := time.Now().Add(5 * time.Second)
	ticker := time.NewTicker(15 * time.Millisecond)
	defer ticker.Stop()
	for {
		if kErr := unix.Kill(res.PID, 0); errors.Is(kErr, unix.ESRCH) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("脱离的后台子进程 pid=%d 在父进程存活期内未被回收（疑似残留僵尸进程）", res.PID)
		}
		<-ticker.C
	}
}
