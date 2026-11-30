//go:build windows

package interact

import (
	"context"
	"os/exec"
	"sync"
	"unsafe"

	"github.com/wentf9/xops-cli/core/ports"
	"golang.org/x/sys/windows"
)

func resolveAskpassCommandOS(ctx context.Context, rawProg, prompt string, readFS ports.OperatorReadFS) (string, []string, error) {
	return resolveWindowsAskpassCommand(ctx, rawProg, prompt, readFS, exec.LookPath)
}

func configureAskpassCmdOS(cmd *exec.Cmd) {
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return cmd.Process.Kill()
	}
}

// attachAskpassCleanupOS 为 Windows SSH_ASKPASS 子进程绑定 KILL_ON_JOB_CLOSE Job Object，
// 确保取消时整棵含孙进程树同步回收且零句柄泄漏。
func attachAskpassCleanupOS(cmd *exec.Cmd) func() {
	if cmd == nil || cmd.Process == nil {
		return func() {}
	}
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return func() {}
	}
	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	_, err = windows.SetInformationJobObject(
		job,
		windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)),
		uint32(unsafe.Sizeof(info)),
	)
	if err != nil {
		_ = windows.CloseHandle(job)
		return func() {}
	}
	procHandle, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid))
	if err != nil {
		_ = windows.CloseHandle(job)
		return func() {}
	}
	assignErr := windows.AssignProcessToJobObject(job, procHandle)
	_ = windows.CloseHandle(procHandle)
	if assignErr != nil {
		_ = windows.CloseHandle(job)
		return func() {}
	}
	var once sync.Once
	return func() {
		once.Do(func() { _ = windows.CloseHandle(job) })
	}
}
