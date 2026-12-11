//go:build unix

package sys

import (
	"bytes"
	"os"
	"os/exec"
	"testing"

	"github.com/wentf9/xops-cli/core/ports"
)

func TestConfigureInteractiveCmdPlatform_NonTTYUsesProcessGroup(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	defer func() {
		_ = r.Close()
		_ = w.Close()
	}()
	if probeStreamTTY(r).isTTY || probeStreamTTY(w).isTTY || probeStreamTTY(&bytes.Buffer{}).isTTY {
		t.Fatal("管道与内存缓冲不得被误判为 TTY")
	}
	cmd := exec.Command("true")
	configureInteractiveCmdPlatform(cmd, ports.InteractiveProcessIO{
		Stdin:  r,
		Stdout: &bytes.Buffer{},
		Stderr: &bytes.Buffer{},
	})
	if cmd.SysProcAttr == nil || !cmd.SysProcAttr.Setpgid {
		t.Fatal("非 TTY 交互命令须启用独立进程组（Setpgid=true）以支持整组取消回收")
	}
	if cmd.Cancel == nil {
		t.Fatal("非 TTY 交互命令须绑定进程组取消回调")
	}
}
