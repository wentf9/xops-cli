package sftpxfer

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/history"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/lineedit"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

func ResolveInitialRemoteDir(
	ctx context.Context,
	initial algebraic.Option[pathalg.RemotePath],
	realPathFn func(context.Context, pathalg.RemotePath) (pathalg.RemotePath, error),
	statFn func(context.Context, pathalg.RemotePath, bool) (engine.RemoteFileStat, error),
	errInvalidConfig error,
) (pathalg.RemotePath, error) {
	var zero pathalg.RemotePath
	startPath, hasInitial := initial.Get()
	if !hasInitial {
		var err error
		if startPath, err = pathalg.ParseRemotePath("."); err != nil {
			return zero, err
		}
	}
	realPath, err := realPathFn(ctx, startPath)
	if err != nil {
		return zero, err
	}
	if hasInitial {
		st, sErr := statFn(ctx, realPath, true)
		if sErr != nil {
			return zero, sErr
		}
		if !st.IsDir() {
			return zero, i18n.EF(errInvalidConfig, i18n.KeySFTPInitialRemoteNotDir,
				i18n.BoundStr("path", realPath.String()),
				i18n.Str("type", st.FileType().String()),
			)
		}
	}
	return realPath, nil
}

func FormatDisconnectError(sessErr, cmdErr, errDisconnected error) error {
	cause := sessErr
	if cause == nil {
		cause = cmdErr
	}
	if cause == nil {
		return errDisconnected
	}
	if errors.Is(cause, errDisconnected) {
		return cause
	}
	return domi18n.WrapSentinel(errDisconnected, cause)
}

func FormatDynamicPrompt(customPrompt string, remoteDir pathalg.RemotePath, fallback string) string {
	if customPrompt != "" {
		return lineedit.SanitizeDisplay(customPrompt)
	}
	if remoteDir.IsValid() {
		return "sftp:" + lineedit.SanitizeDisplay(remoteDir.String()) + "> "
	}
	return fallback
}

func LoadHistoryRing(
	ctx context.Context,
	loadFn func(context.Context) ([]string, error),
	maxLines int,
	stderr io.Writer,
	loc *i18n.Localizer,
	st termstyle.Styler,
) (*history.Ring, error) {
	lines, err := loadFn(ctx)
	if err != nil {
		if ctx.Err() != nil {
			if errors.Is(err, context.Canceled) {
				return nil, err
			}
			return nil, ctx.Err()
		}
		msg := loc.T(i18n.KeySFTPHistoryWarnLoad, i18n.BoundStr("err", loc.RenderError(err)))
		clean := security.StripTerminalEscapes(msg, security.TerminalStripOptions{PreserveNewlines: true})
		_, _ = fmt.Fprintf(stderr, "%s\n", st.Warn("sftp: "+clean))
		return nil, nil
	}
	return history.New(maxLines, lines), nil
}

func FlushPendingHistory(
	ctx context.Context,
	hist *history.Ring,
	appendFn func(context.Context, []string) ([]string, error),
	timeout time.Duration,
	stderr io.Writer,
	loc *i18n.Localizer,
	st termstyle.Styler,
) {
	if hist == nil {
		return
	}
	pending := hist.TakePending()
	if len(pending) == 0 {
		return
	}
	saveCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
	defer cancel()
	merged, err := appendFn(saveCtx, pending)
	if err != nil {
		hist.RequeuePending(pending)
		msg := loc.T(i18n.KeySFTPHistoryWarnSave, i18n.BoundStr("err", loc.RenderError(err)))
		clean := security.StripTerminalEscapes(msg, security.TerminalStripOptions{PreserveNewlines: true})
		_, _ = fmt.Fprintf(stderr, "%s\n", st.Warn("sftp: "+clean))
		return
	}
	hist.SyncFromDisk(merged)
}
