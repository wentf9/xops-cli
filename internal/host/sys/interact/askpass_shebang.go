package interact

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os/exec"
	"strings"
	"unicode"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// resolveWindowsAskpassCommand 解析 Windows 下的 SSH_ASKPASS 可执行路径与可选 #! shebang 首行（<= 512B）。
// 独立于构建标签以便在全部平台上执行严格单元测试（相对解释器拒绝、exec.ErrDot 拒绝、512B 上界与 OperatorReadFS 路径）。
func resolveWindowsAskpassCommand(
	ctx context.Context,
	rawProg string,
	prompt string,
	readFS ports.OperatorReadFS,
	lookPathFn func(string) (string, error),
) (string, []string, error) {
	prog, err := resolveWindowsAskpassPath(rawProg, lookPathFn)
	if err != nil {
		return "", nil, err
	}
	if readFS == nil {
		return "", nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNilDependency, i18n.Str("field", "OperatorReadFS"))
	}
	srcPath, err := pathalg.ParseLocalSourcePath(prog)
	if err != nil || srcPath.Kind() != pathalg.LocalPathWindowsDrive {
		return "", nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "SSH_ASKPASS"))
	}
	header, fileSize, err := readAskpassHeader(ctx, readFS, srcPath)
	if err != nil {
		return "", nil, err
	}
	interp, optArg, hasShebang, err := parseWindowsShebangHeader(header, fileSize)
	if err != nil {
		return "", nil, err
	}
	if !hasShebang {
		return prog, []string{prompt}, nil
	}
	resolvedInterp, err := resolveWindowsShebangInterpreter(interp, lookPathFn)
	if err != nil {
		return "", nil, err
	}
	args := make([]string, 0, 3)
	if optArg != "" {
		args = append(args, optArg)
	}
	args = append(args, prog, prompt)
	return resolvedInterp, args, nil
}

func resolveWindowsAskpassPath(rawProg string, lookPathFn func(string) (string, error)) (string, error) {
	prog := strings.TrimSpace(rawProg)
	if !isSafeAskpassToken(prog) {
		return "", i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "SSH_ASKPASS"))
	}
	if !strings.ContainsAny(prog, `/\:`) {
		if lookPathFn == nil {
			return "", i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "SSH_ASKPASS"))
		}
		resolved, err := lookPathFn(prog)
		if err != nil {
			if errors.Is(err, exec.ErrDot) {
				return "", domi18n.WrapSentinel(ports.ErrInvalidArgument, err)
			}
			return "", err
		}
		prog = resolved
	}
	if !isWindowsDriveAbsPath(prog) {
		return "", i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "SSH_ASKPASS"))
	}
	return prog, nil
}

func readAskpassHeader(ctx context.Context, readFS ports.OperatorReadFS, srcPath pathalg.LocalSourcePath) ([]byte, int64, error) {
	var header []byte
	var fileSize int64
	err := readFS.WithOperatorRead(ctx, srcPath, pathalg.SymlinkFollowOperatorSource, func(r ports.BoundedReadHandle, size int64) error {
		fileSize = size
		buf := make([]byte, maxAskpassShebangBytes+1)
		n, rErr := io.ReadFull(r, buf)
		if rErr != nil && !errors.Is(rErr, io.EOF) && !errors.Is(rErr, io.ErrUnexpectedEOF) {
			return rErr
		}
		header = buf[:n]
		return nil
	})
	return header, fileSize, err
}

func parseWindowsShebangHeader(header []byte, fileSize int64) (interp, optArg string, isShebang bool, err error) {
	if len(header) < 2 || header[0] != '#' || header[1] != '!' {
		return "", "", false, nil
	}
	line := header
	if nl := bytes.IndexByte(header, '\n'); nl >= 0 {
		if nl > maxAskpassShebangBytes {
			return "", "", true, i18n.EF(ports.ErrLimitExceeded, i18n.KeyHostSizeExceedsLimit, i18n.Int("max", maxAskpassShebangBytes))
		}
		line = header[:nl]
	} else if len(header) > maxAskpassShebangBytes || fileSize > maxAskpassShebangBytes {
		return "", "", true, i18n.EF(ports.ErrLimitExceeded, i18n.KeyHostSizeExceedsLimit, i18n.Int("max", maxAskpassShebangBytes))
	}
	body := strings.TrimSpace(strings.TrimSuffix(string(line[2:]), "\r"))
	if body == "" {
		return "", "", true, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "shebang"))
	}
	interp, optArg, err = splitShebangInterpreterAndArg(body)
	if err != nil {
		return "", "", true, err
	}
	return interp, optArg, true, nil
}

func splitShebangInterpreterAndArg(body string) (string, string, error) {
	if strings.HasPrefix(body, `"`) {
		end := strings.IndexByte(body[1:], '"')
		if end <= 0 {
			return "", "", i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "shebang"))
		}
		interp := body[1 : 1+end]
		rest := strings.TrimSpace(body[2+end:])
		return interp, rest, nil
	}
	idx := strings.IndexAny(body, " \t")
	if idx < 0 {
		return body, "", nil
	}
	return body[:idx], strings.TrimSpace(body[idx+1:]), nil
}

func resolveWindowsShebangInterpreter(interp string, lookPathFn func(string) (string, error)) (string, error) {
	if !isSafeAskpassToken(interp) || !isWindowsDriveAbsPath(interp) {
		return "", i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "shebang_interpreter"))
	}
	if lp, err := pathalg.ParseLocalSourcePath(interp); err != nil || lp.Kind() != pathalg.LocalPathWindowsDrive {
		return "", i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "shebang_interpreter"))
	}
	if lookPathFn == nil {
		return interp, nil
	}
	resolved, err := lookPathFn(interp)
	if err != nil {
		if errors.Is(err, exec.ErrDot) {
			return "", domi18n.WrapSentinel(ports.ErrInvalidArgument, err)
		}
		return "", err
	}
	if !isWindowsDriveAbsPath(resolved) {
		return "", i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "shebang_interpreter"))
	}
	return resolved, nil
}

func isSafeAskpassToken(s string) bool {
	if s == "" {
		return false
	}
	for _, ch := range s {
		if ch < 0x20 || ch == 0x7f {
			return false
		}
	}
	return true
}

func isWindowsDriveAbsPath(p string) bool {
	if len(p) < 4 {
		return false
	}
	if !unicode.IsLetter(rune(p[0])) || p[0] > 0x7f || p[1] != ':' || (p[2] != '\\' && p[2] != '/') {
		return false
	}
	return true
}
