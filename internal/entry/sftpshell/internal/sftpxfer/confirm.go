package sftpxfer

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/lineedit"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

//xops:failclosed
type ConfirmAction uint8

const (
	ConfirmActionInvalid ConfirmAction = iota
	ConfirmProceed
	ConfirmSkip
	ConfirmAbort
)

type OverwriteBatchMode uint8

const (
	OverwriteBatchUnset OverwriteBatchMode = iota
	OverwriteBatchAll
	OverwriteBatchSkipAll
)

type OverwriteBatchState struct {
	Mode OverwriteBatchMode
}

type ConfirmEnv struct {
	IsInteractive    bool
	CustomOverwrite  func(ctx context.Context, target string) (bool, error)
	ReadConfirm      func(ctx context.Context, prompt string) (lineedit.ConfirmResult, error)
	ReadConfirmMulti func(ctx context.Context, prompt string) (lineedit.ConfirmResult, error)
	Stdout           io.Writer
	StdoutStyle      termstyle.Styler
	Loc              *i18n.Localizer
	ErrCanceled      error
}

func WriteSkipped(stdout io.Writer, loc *i18n.Localizer, st termstyle.Styler, target string, alreadyExists bool) {
	key := i18n.KeySFTPOutputSkipped
	if alreadyExists {
		key = i18n.KeySFTPOutputSkippedExists
	}
	line := loc.T(key, i18n.BoundStr("path", lineedit.SanitizeDisplay(target)))
	_, _ = fmt.Fprintf(stdout, "%s\n", st.Warn(line))
}

func readOverwriteConfirm(ctx context.Context, env ConfirmEnv, safeTarget string, multiItem bool) (lineedit.ConfirmResult, error) {
	promptKey := i18n.KeySFTPConfirmOverwrite
	readFn := env.ReadConfirm
	if multiItem {
		promptKey = i18n.KeySFTPConfirmOverwriteMulti
		if env.ReadConfirmMulti != nil {
			readFn = env.ReadConfirmMulti
		}
	}
	return readFn(ctx, env.Loc.T(promptKey, i18n.BoundStr("path", safeTarget)))
}

func PromptDelete(ctx context.Context, env ConfirmEnv, target string, isLocal, force bool) (ConfirmAction, error) {
	if force {
		return ConfirmProceed, nil
	}
	safeTarget := lineedit.SanitizeDisplay(target)
	if !env.IsInteractive {
		return ConfirmAbort, i18n.E(i18n.KeySFTPRemoveNonInteractive, i18n.BoundStr("path", safeTarget))
	}
	promptKey := i18n.KeySFTPConfirmRemove
	if isLocal {
		promptKey = i18n.KeySFTPConfirmRemoveLocal
	}
	res, err := env.ReadConfirm(ctx, env.Loc.T(promptKey, i18n.BoundStr("path", safeTarget)))
	if err != nil {
		if errors.Is(err, io.EOF) {
			return ConfirmAbort, env.ErrCanceled
		}
		return ConfirmAbort, err
	}
	if res.Disconnected {
		return ConfirmAbort, env.ErrCanceled
	}
	switch res.Outcome {
	case lineedit.ConfirmYes:
		return ConfirmProceed, nil
	case lineedit.ConfirmNo:
		WriteSkipped(env.Stdout, env.Loc, env.StdoutStyle, safeTarget, false)
		return ConfirmSkip, nil
	default:
		return ConfirmAbort, env.ErrCanceled
	}
}
