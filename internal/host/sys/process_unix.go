//go:build unix

package sys

import (
	"errors"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"syscall"

	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/ports"
	"golang.org/x/sys/unix"
)

type streamTTYProbe struct {
	isTTY bool
}

func probeStreamTTY(stream any) streamTTYProbe {
	f, ok := stream.(*os.File)
	if !ok || f == nil {
		return streamTTYProbe{}
	}
	_, err := unix.IoctlGetTermios(int(f.Fd()), TermiosReadIoctl)
	runtime.KeepAlive(f)
	return streamTTYProbe{isTTY: err == nil}
}

func hasInteractiveTTY(ioCfg ports.InteractiveProcessIO) bool {
	return probeStreamTTY(ioCfg.Stdin).isTTY ||
		probeStreamTTY(ioCfg.Stdout).isTTY ||
		probeStreamTTY(ioCfg.Stderr).isTTY
}

// configureInteractiveCmdPlatform 在任一标准流为真实 TTY 时严禁 Setpgid（避免子进程落入后台进程组触发 SIGTTIN/SIGTTOU 挂起）且仅杀单 PID 绝不发 -pid；纯非 TTY 流才启用独立进程组整组清理。
func configureInteractiveCmdPlatform(cmd *exec.Cmd, ioCfg ports.InteractiveProcessIO) {
	if !hasInteractiveTTY(ioCfg) {
		configureCmdPlatform(cmd, true)
		return
	}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return cmd.Process.Kill()
	}
}

func configureCmdPlatform(cmd *exec.Cmd, bindCancel bool) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if !bindCancel {
		return
	}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		if err := unix.Kill(-cmd.Process.Pid, unix.SIGKILL); err == nil || errors.Is(err, unix.ESRCH) {
			return nil
		}
		return cmd.Process.Kill()
	}
}

func attachRunCleanup(*exec.Cmd) func() {
	return func() {}
}

func attachDialCleanup(cmd *exec.Cmd) func() {
	var once sync.Once
	return func() {
		once.Do(func() {
			if cmd.Process != nil {
				_ = unix.Kill(-cmd.Process.Pid, unix.SIGKILL)
			}
		})
	}
}

func exitStatusFromState(ps *os.ProcessState) (execution.ExitStatus, error) {
	if ps == nil {
		return execution.NewExitUnknown("process exit status unavailable"), nil
	}
	if ws, ok := ps.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		sigName := strings.TrimPrefix(strings.ToUpper(unix.SignalName(ws.Signal())), "SIG")
		if sigName == "" {
			sigName = "UNKNOWN"
		}
		return execution.NewExitSignal(sigName, ws.CoreDump(), "")
	}
	return execution.NewExitCode(int32(ps.ExitCode())), nil
}
