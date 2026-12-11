package sftpxfer

import (
	"context"
	"errors"
	"io"

	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/internal/xferpolicy"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/lineedit"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/sftpparse"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func ResolveTransferOverwriteOptions(
	eff sftpparse.EffectiveOpFlags,
	recursive, multiItem bool,
	env ConfirmEnv,
	state *OverwriteBatchState,
) (engine.OverwritePolicy, bool, engine.OverwritePromptFunc) {
	ov := xferpolicy.ResolveOverwrite(xferpolicy.OverwriteInput{
		Force:     eff.Force,
		NoClobber: eff.NoClobber,
		Recursive: recursive,
	})
	if ov.Policy == engine.OverwriteAsk {
		return ov.Policy, ov.NoClobber, BuildCoreOverwritePrompt(env, state, multiItem)
	}
	return ov.Policy, ov.NoClobber, nil
}

func BuildCoreOverwritePrompt(env ConfirmEnv, state *OverwriteBatchState, multiItem bool) engine.OverwritePromptFunc {
	return func(ctx context.Context, target string, multi bool) (engine.OverwriteDecision, error) {
		return promptCoreOverwrite(ctx, env, target, multi || multiItem, state)
	}
}

func promptCoreOverwrite(
	ctx context.Context,
	env ConfirmEnv,
	target string,
	multi bool,
	state *OverwriteBatchState,
) (engine.OverwriteDecision, error) {
	safeTarget := lineedit.SanitizeDisplay(target)
	if dec, handled := applyBatchStateForCore(env, safeTarget, state); handled {
		return dec, nil
	}
	if env.CustomOverwrite != nil {
		return promptCoreCustomOverwrite(ctx, env, safeTarget, multi)
	}
	if !env.IsInteractive {
		return engine.OverwriteDecisionInvalid, i18n.EF(engine.ErrAlreadyExists, i18n.KeySFTPOverwriteNonInteractive, i18n.BoundStr("path", safeTarget))
	}
	res, err := readOverwriteConfirm(ctx, env, safeTarget, multi)
	if err != nil {
		if errors.Is(err, io.EOF) {
			return engine.OverwriteDecisionAbort, i18n.EF(env.ErrCanceled, i18n.KeySFTPOverwriteAborted, i18n.BoundStr("path", safeTarget))
		}
		return engine.OverwriteDecisionInvalid, err
	}
	return mapCoreOverwriteResult(env, res, safeTarget, multi, state)
}

func applyBatchStateForCore(env ConfirmEnv, safeTarget string, state *OverwriteBatchState) (engine.OverwriteDecision, bool) {
	if state == nil {
		return engine.OverwriteDecisionInvalid, false
	}
	switch state.Mode {
	case OverwriteBatchAll:
		return engine.OverwriteDecisionOverwriteAll, true
	case OverwriteBatchSkipAll:
		WriteSkipped(env.Stdout, env.Loc, env.StdoutStyle, safeTarget, false)
		return engine.OverwriteDecisionSkipAll, true
	default:
		return engine.OverwriteDecisionInvalid, false
	}
}

func promptCoreCustomOverwrite(ctx context.Context, env ConfirmEnv, safeTarget string, multi bool) (engine.OverwriteDecision, error) {
	ok, err := env.CustomOverwrite(ctx, safeTarget)
	if err != nil {
		return engine.OverwriteDecisionInvalid, err
	}
	if ok {
		return engine.OverwriteDecisionOverwrite, nil
	}
	if multi {
		WriteSkipped(env.Stdout, env.Loc, env.StdoutStyle, safeTarget, false)
		return engine.OverwriteDecisionSkip, nil
	}
	return engine.OverwriteDecisionAbort, i18n.EF(env.ErrCanceled, i18n.KeySFTPOverwriteAborted, i18n.BoundStr("path", safeTarget))
}

func mapCoreOverwriteResult(
	env ConfirmEnv,
	res lineedit.ConfirmResult,
	safeTarget string,
	multi bool,
	state *OverwriteBatchState,
) (engine.OverwriteDecision, error) {
	if res.Disconnected {
		return engine.OverwriteDecisionInvalid, env.ErrCanceled
	}
	switch res.Outcome {
	case lineedit.ConfirmYes:
		return engine.OverwriteDecisionOverwrite, nil
	case lineedit.ConfirmAll:
		if state != nil {
			state.Mode = OverwriteBatchAll
		}
		return engine.OverwriteDecisionOverwriteAll, nil
	case lineedit.ConfirmSkipAll:
		if state != nil {
			state.Mode = OverwriteBatchSkipAll
		}
		WriteSkipped(env.Stdout, env.Loc, env.StdoutStyle, safeTarget, false)
		return engine.OverwriteDecisionSkipAll, nil
	case lineedit.ConfirmNo:
		if multi {
			WriteSkipped(env.Stdout, env.Loc, env.StdoutStyle, safeTarget, false)
			return engine.OverwriteDecisionSkip, nil
		}
		return engine.OverwriteDecisionAbort, i18n.EF(env.ErrCanceled, i18n.KeySFTPOverwriteAborted, i18n.BoundStr("path", safeTarget))
	case lineedit.ConfirmQuit:
		return engine.OverwriteDecisionAbort, i18n.EF(env.ErrCanceled, i18n.KeySFTPOverwriteAborted, i18n.BoundStr("path", safeTarget))
	default:
		return engine.OverwriteDecisionInvalid, env.ErrCanceled
	}
}
