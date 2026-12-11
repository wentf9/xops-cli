//go:build unix

package interact

import (
	"context"
	"errors"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
	"golang.org/x/sys/unix"
)

func resolveAskpassCommandOS(_ context.Context, rawProg, prompt string, _ ports.OperatorReadFS) (string, []string, error) {
	prog := strings.TrimSpace(rawProg)
	if !isSafeAskpassToken(prog) {
		return "", nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "SSH_ASKPASS"))
	}
	if !strings.ContainsRune(prog, '/') {
		resolved, err := exec.LookPath(prog)
		if err != nil {
			if errors.Is(err, exec.ErrDot) {
				return "", nil, domi18n.WrapSentinel(ports.ErrInvalidArgument, err)
			}
			return "", nil, err
		}
		prog = resolved
	}
	cleaned := filepath.Clean(prog)
	if !filepath.IsAbs(cleaned) {
		return "", nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "SSH_ASKPASS"))
	}
	if lp, err := pathalg.ParseLocalSourcePath(cleaned); err != nil || !lp.IsAbs() {
		return "", nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "SSH_ASKPASS"))
	}
	return cleaned, []string{prompt}, nil
}

func configureAskpassCmdOS(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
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

func attachAskpassCleanupOS(*exec.Cmd) func() {
	return func() {}
}
