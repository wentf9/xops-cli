package sftpshell

import (
	"context"
	"errors"
	"io"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/lineedit"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/sftpparse"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// confirmRemoteOverwrite 在未指定 -f 且未指定 -n 时探测远端目标是否已存在：
//   - 若目标为已存在目录且 expandIntoDir 为 true，则进一步探测 <dest>/<baseName>；
//   - 若最终目标已存在：交互模式（已退出 WithRaw 处于 cooked 态）提示确认，非交互模式严格失败关闭（需 -f）。
func (s *Shell) confirmRemoteOverwrite(
	ctx context.Context,
	dest pathalg.RemotePath,
	expandIntoDir bool,
	baseName string,
	force, noClobber bool,
) error {
	if force || noClobber {
		return nil
	}
	checkPath, exists, err := s.probeRemoteTargetExists(ctx, dest, expandIntoDir, baseName)
	if err != nil || !exists {
		return err
	}
	return s.promptOverwriteConfirm(ctx, checkPath.String())
}

func (s *Shell) probeRemoteTargetExists(
	ctx context.Context,
	dest pathalg.RemotePath,
	expandIntoDir bool,
	baseName string,
) (pathalg.RemotePath, bool, error) {
	st, err := s.eng.StatRemoteFile(ctx, engine.RemoteStatRequest{
		RemoteCall:     s.remoteCall(nil),
		Privilege:      s.privilege,
		Path:           dest,
		FollowSymlinks: false,
	})
	if errors.Is(err, engine.ErrNotFound) {
		return dest, false, nil
	}
	if err != nil {
		// 远端探测报错时交由后续实际写操作返回精确错误。
		return dest, false, nil
	}
	if expandIntoDir && st.IsDir() && baseName != "" {
		name, nErr := pathalg.ParseRemoteName(baseName)
		if nErr != nil {
			return dest, false, nil
		}
		joined, jErr := dest.Join(name)
		if jErr != nil {
			return dest, false, nil
		}
		return s.probeRemoteTargetExists(ctx, joined, false, "")
	}
	return dest, true, nil
}

// confirmLocalOverwrite 在未指定 -f 且未指定 -n 时经只读 LocalFS 检查本机落盘目标是否已存在并执行覆写确认。
func (s *Shell) confirmLocalOverwrite(
	ctx context.Context,
	localRoot pathalg.LocalDir,
	localDest pathalg.LocalRootedDest,
	force, noClobber bool,
) error {
	if force || noClobber || s.localFS == nil {
		return nil
	}
	exists, err := s.localTargetExists(ctx, localRoot, localDest)
	if err != nil || !exists {
		return nil
	}
	display := strings.TrimRight(localRoot.String(), "/") + "/" + localDest.String()
	return s.promptOverwriteConfirm(ctx, display)
}

func (s *Shell) localTargetExists(ctx context.Context, localRoot pathalg.LocalDir, localDest pathalg.LocalRootedDest) (bool, error) {
	parentDir := localRoot
	if parent, hasParent := localDest.Parent(); hasParent {
		segs := strings.Split(parent.String(), "/")
		joined, err := sftpparse.JoinLocalDirSegments(localRoot, segs)
		if err != nil {
			return false, err
		}
		parentDir = joined
	}
	entries, err := s.localFS.ReadDir(ctx, parentDir)
	if err != nil {
		return false, err
	}
	base := localDest.Base()
	for _, e := range entries {
		if e.Name == base {
			return true, nil
		}
	}
	return false, nil
}

// promptOverwriteConfirm 要求用户确认覆写；非交互且未配置 ConfirmOverwrite 钩子时严格失败关闭。
func (s *Shell) promptOverwriteConfirm(ctx context.Context, target string) error {
	safeTarget := lineedit.SanitizeDisplay(target)
	if s.confirmOverwrite != nil {
		ok, err := s.confirmOverwrite(ctx, safeTarget)
		if err != nil {
			return err
		}
		if !ok {
			return i18n.EF(ErrCommandCanceled, i18n.KeySFTPOverwriteAborted, i18n.BoundStr("path", safeTarget))
		}
		return nil
	}
	if !s.isInteractiveTTY() {
		return i18n.EF(engine.ErrAlreadyExists, i18n.KeySFTPOverwriteNonInteractive, i18n.BoundStr("path", safeTarget))
	}
	_, _ = io.WriteString(s.stderr, s.loc.T(i18n.KeySFTPConfirmOverwrite, i18n.BoundStr("path", safeTarget)))
	line, err := readConfirmLine(ctx, s.stdin)
	if err != nil {
		return err
	}
	ans := strings.ToLower(strings.TrimSpace(line))
	if ans == "y" || ans == "yes" {
		return nil
	}
	return i18n.EF(ErrCommandCanceled, i18n.KeySFTPOverwriteAborted, i18n.BoundStr("path", safeTarget))
}

func readConfirmLine(ctx context.Context, r io.Reader) (string, error) {
	// 直接逐字节调用 r.Read(one[:]) 读至 '\n'，绝不使用 bufio（避免 stdlib minReadBufferSize=16 预读窃取后续 stdin 字节），
	// 且超过 64 字节上限时持续排空直至 '\n' 或 EOF，防止残余输入污染下一条命令。
	buf := make([]byte, 0, 16)
	var one [1]byte
	for {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		n, err := r.Read(one[:])
		if n > 0 {
			if one[0] == '\n' {
				return string(buf), nil
			}
			buf = appendConfirmByte(buf, one[0])
		}
		if errors.Is(err, io.EOF) {
			return string(buf), nil
		}
		if err != nil {
			return "", err
		}
	}
}

func appendConfirmByte(buf []byte, ch byte) []byte {
	if ch != '\r' && len(buf) < 64 {
		return append(buf, ch)
	}
	return buf
}
