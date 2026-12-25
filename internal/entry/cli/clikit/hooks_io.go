package clikit

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/i18n"
)

//xops:syncclosure
func (r *Runtime) WithEngine(ctx context.Context, opts EngineInitOptions, failCode int, jsonOut bool, fn func(EngineClients) int) (exitCode int) {
	if err := ctx.Err(); err != nil {
		return r.Fail(failCode, jsonOut, err)
	}
	if jsonOut {
		opts.JSONOut = true
	}
	handle, err := r.EngineFactory(ctx, opts)
	if err != nil {
		return r.Fail(EngineFactoryFailCode(err, failCode), jsonOut, err)
	}
	clients := handle.Clients()
	if !clients.HasAny() {
		if handle.Close != nil {
			_ = r.closeHandle(ctx, handle)
		}
		return r.Fail(ExitGeneral, jsonOut, i18n.EF(ErrInvalidConfig, i18n.KeyCLINilSessionRunner))
	}
	defer func() {
		if closeErr := r.closeHandle(ctx, handle); closeErr != nil {
			loc := r.Loc()
			r.writeErrWithJSON(jsonOut, loc.T(i18n.KeyCLIShutdownFailed, i18n.BoundStr("err", loc.RenderError(closeErr))))
			if exitCode == ExitOK {
				exitCode = ExitGeneral
			}
		}
	}()
	effHint := r.effectiveLegacyConfigHint(handle)
	if !jsonOut && !opts.Quiet && !r.SuppressLegacyHint && effHint != "" {
		r.WriteWarn(r.Loc().T(i18n.KeyCLILegacyConfigHint, i18n.BoundStr("path", security.SanitizePromptText(effHint))))
	}
	prevHint := r.LegacyConfigHintPath
	prevBind := r.bindPromptPause
	prevCols := r.streamTTYCols
	prevRemember := r.interactiveRememberActive
	r.LegacyConfigHintPath = effHint
	if handle.BindPromptPause != nil {
		r.bindPromptPause = handle.BindPromptPause
	}
	if handle.StreamTTYCols != nil {
		r.streamTTYCols = handle.StreamTTYCols
	}
	r.interactiveRememberActive = handle.InteractiveRememberActive
	defer func() {
		r.LegacyConfigHintPath = prevHint
		r.bindPromptPause = prevBind
		r.streamTTYCols = prevCols
		r.interactiveRememberActive = prevRemember
	}()
	return fn(clients)
}

func EngineFactoryFailCode(err error, failCode int) int {
	if errors.Is(err, ErrNotConfigured) {
		return ExitGeneral
	}
	return failCode
}

func (r *Runtime) effectiveLegacyConfigHint(handle EngineHandle) string {
	if h := strings.TrimSpace(handle.LegacyConfigHintPath); h != "" {
		return h
	}
	return strings.TrimSpace(r.LegacyConfigHintPath)
}

func (r *Runtime) closeHandle(ctx context.Context, handle EngineHandle) error {
	if handle.Close == nil {
		return nil
	}
	closeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), r.ShutdownTimeout)
	defer cancel()
	return handle.Close(closeCtx)
}

func (r *Runtime) WriteErr(msg string) {
	r.writeErrWithJSON(r.EffectiveJSON(false), msg)
}

func (r *Runtime) writeErrWithJSON(jsonOut bool, msg string) {
	if r == nil || r.Stderr == nil {
		return
	}
	if r.diagFlush != nil {
		r.diagFlush()
	}
	st := r.StderrStyle(jsonOut)
	_, _ = fmt.Fprintf(r.Stderr, "%s %s\n", st.ErrorStrong("xops:"), strings.TrimSpace(msg))
}

func (r *Runtime) WriteWarn(msg string) {
	if r == nil || r.Stderr == nil {
		return
	}
	if r.diagFlush != nil {
		r.diagFlush()
	}
	clean := security.StripTerminalEscapes(strings.TrimSpace(msg), security.TerminalStripOptions{PreserveNewlines: true})
	st := r.StderrStyle(r.EffectiveJSON(false))
	_, _ = fmt.Fprintf(r.Stderr, "%s\n", st.Warn("xops: "+clean))
}

func (r *Runtime) Fail(exitCode int, jsonOut bool, err error) int {
	return r.FailWithTrace(exitCode, jsonOut, OperationTrace{}, err)
}

func (r *Runtime) FailWithTrace(exitCode int, jsonOut bool, trace OperationTrace, err error) int {
	if r != nil && r.diagFlush != nil {
		r.diagFlush()
	}
	if exitCode == ExitOK {
		exitCode = ExitGeneral
	}
	loc := r.Loc()
	if jsonOut {
		if r != nil {
			WriteJSONErrorWithTraceLocalized(r.Stdout, loc, exitCode, trace, err)
		}
		return exitCode
	}
	if err != nil {
		r.writeFailErrorText(loc, err)
		r.writeFailHints(loc, err)
	}
	return exitCode
}

func (r *Runtime) writeFailErrorText(loc *i18n.Localizer, err error) {
	if isBareContextCanceled(err) {
		r.writeErrWithJSON(false, loc.T(domi18n.KeyCommonCanceled))
	} else {
		r.writeErrWithJSON(false, loc.RenderError(err))
	}
	if rc, ok := engine.ExtractReferenceConflict(err); ok && rc.IsValid() {
		r.writeRefConflictText(loc, rc)
	}
}

func IsVaultLockedError(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, engine.ErrVaultLocked) ||
		domi18n.HasErrorID(err, domi18n.KeyPortsVaultLocked) ||
		domi18n.HasErrorID(err, domi18n.KeyEngineVaultLocked)
}

func (r *Runtime) WriteErrorHints(err error) {
	if r == nil || r.Stderr == nil || err == nil {
		return
	}
	if r.diagFlush != nil {
		r.diagFlush()
	}
	r.writeFailHints(r.Loc(), err)
}

func (r *Runtime) writeFailHints(loc *i18n.Localizer, err error) {
	if r == nil || r.Stderr == nil || err == nil {
		return
	}
	if isUnknownFlagError(err) {
		r.writeUnknownFlagHelpHint(loc)
		return
	}
	if hint := SuggestUnknownSubcommandHint(loc, err); hint != "" {
		_, _ = fmt.Fprintln(r.Stderr, r.StderrStyle(false).Hint(hint))
		return
	}
	if IsVaultLockedError(err) {
		_, _ = fmt.Fprintln(r.Stderr, r.StderrStyle(false).Hint(loc.T(i18n.KeyCLIHintVaultLocked)))
	}
}

func isBareContextCanceled(err error) bool {
	if !errors.Is(err, context.Canceled) {
		return false
	}
	if _, hasNode := domi18n.InspectNode(err); hasNode {
		return false
	}
	return len(domi18n.UnwrapDirect(err)) == 0
}

func isUnknownFlagError(err error) bool {
	return domi18n.HasErrorID(err, i18n.KeyCLIUnknownLongFlag) ||
		domi18n.HasErrorID(err, i18n.KeyCLIUnknownShortFlag)
}

func (r *Runtime) writeUnknownFlagHelpHint(loc *i18n.Localizer) {
	if r == nil || r.Stderr == nil {
		return
	}
	st := r.StderrStyle(false)
	cmdPath := strings.TrimSpace(r.commandPath)
	if cmdPath == "" || cmdPath == "help" {
		_, _ = fmt.Fprintln(r.Stderr, st.Hint(loc.T(i18n.KeyCLIHintUnknownFlagRootHelp)))
		return
	}
	_, _ = fmt.Fprintln(r.Stderr, st.Hint(loc.T(i18n.KeyCLIHintUnknownFlagHelp, i18n.BoundStr("cmd", cmdPath))))
}

func (r *Runtime) writeRefConflictText(loc *i18n.Localizer, rc engine.ReferenceConflict) {
	for _, ref := range rc.AssetReferences() {
		fromLabel := ref.FromNode.String()
		if fromLabel == "" {
			fromLabel = ref.FromExternal
		}
		r.writeErrWithJSON(false, loc.T(
			i18n.KeyCLIRefAsset,
			i18n.Str("location", ref.Location.String()),
			i18n.BoundStr("node", fromLabel),
			i18n.BoundStr("target", ref.Target),
		))
	}
	for _, ref := range rc.SecretReferences() {
		r.writeErrWithJSON(false, loc.T(
			i18n.KeyCLIRefSecret,
			i18n.Str("location", ref.Location.String()),
			i18n.BoundStr("owner", ref.OwnerID),
			i18n.BoundStr("ref", ref.Ref.String()),
		))
	}
}

//xops:syncclosure
func (r *Runtime) WriteResult(jsonOut bool, payload any, renderText func(io.Writer)) int {
	if jsonOut {
		if err := WriteJSON(r.Stdout, payload); err != nil {
			loc := r.Loc()
			r.writeErrWithJSON(true, loc.T(i18n.KeyCLIMarshalJSONFailed, i18n.BoundStr("err", loc.RenderError(err))))
			return ExitGeneral
		}
		return ExitOK
	}
	if renderText != nil {
		renderText(r.Stdout)
	}
	return ExitOK
}

func (r *Runtime) ReadLocalInput(ctx context.Context, rawPath string, policy pathalg.SymlinkPolicy, maxBytes int64) ([]byte, string, error) {
	trimmed := strings.TrimSpace(rawPath)
	if trimmed == "" || trimmed == "-" {
		data, err := ReadBounded(r.Stdin, maxBytes)
		if err != nil {
			return nil, "", err
		}
		return data, "<stdin>", nil
	}
	if r.Hooks.ReadOperatorFile == nil {
		return nil, "", i18n.EF(ErrNotConfigured, i18n.KeyCLIHookNotConfigured, i18n.Str("hook", "ReadOperatorFile"))
	}
	srcPath, err := pathalg.ParseLocalSourcePath(trimmed)
	if err != nil {
		return nil, "", i18n.WrapS(ErrUsage, err, i18n.KeyCLIInvalidField, i18n.Msg("field", i18n.NewMessage(i18n.KeyCLIFieldLocalFilePath)), i18n.BoundStr("value", trimmed))
	}
	data, err := r.Hooks.ReadOperatorFile(ctx, srcPath, policy, maxBytes)
	if err != nil {
		return nil, "", err
	}
	return data, srcPath.String(), nil
}

func ReadBounded(r io.Reader, maxBytes int64) ([]byte, error) {
	if r == nil {
		return nil, nil
	}
	if maxBytes <= 0 {
		maxBytes = 16 << 20
	}
	lr := r
	if maxBytes < math.MaxInt64 {
		lr = io.LimitReader(r, maxBytes+1)
	}
	data, err := io.ReadAll(lr)
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, i18n.EF(engine.ErrLimitExceeded, i18n.KeyCLIInputTooLarge, i18n.Int64("max", maxBytes))
	}
	return data, nil
}
