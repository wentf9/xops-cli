package clikit

import (
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// WithEngine 在同步作用域内按需构造核心 EngineHandle、执行 fn 并在退出时以剥离取消的有限超时上下文严格逆序关闭。
// 若业务成功但关闭阶段失败，强制失败关闭将退出码提升为非零。
//
//xops:syncclosure
func (r *Runtime) WithEngine(ctx context.Context, opts EngineInitOptions, failCode int, jsonOut bool, fn func(SessionRunner) int) (exitCode int) {
	if err := ctx.Err(); err != nil {
		return r.Fail(failCode, jsonOut, err)
	}
	handle, err := r.EngineFactory(ctx, opts)
	if err != nil {
		return r.Fail(failCode, jsonOut, err)
	}
	if handle.Runner == nil {
		if handle.Close != nil {
			_ = r.closeHandle(ctx, handle)
		}
		return r.Fail(ExitGeneral, jsonOut, i18n.EF(ErrInvalidConfig, i18n.KeyCLINilSessionRunner))
	}
	defer func() {
		if closeErr := r.closeHandle(ctx, handle); closeErr != nil {
			loc := r.Loc()
			r.WriteErr(loc.T(i18n.KeyCLIShutdownFailed, i18n.BoundStr("err", loc.RenderError(closeErr))))
			if exitCode == ExitOK {
				exitCode = ExitGeneral
			}
		}
	}()
	effHint := r.effectiveLegacyConfigHint(handle)
	if !jsonOut && !opts.Quiet && !r.SuppressLegacyHint && effHint != "" {
		r.WriteErr(r.Loc().T(i18n.KeyCLILegacyConfigHint, i18n.BoundStr("path", security.SanitizePromptText(effHint))))
	}
	prevHint := r.LegacyConfigHintPath
	r.LegacyConfigHintPath = effHint
	defer func() { r.LegacyConfigHintPath = prevHint }()
	return fn(handle.Runner)
}

func (r *Runtime) effectiveLegacyConfigHint(handle EngineHandle) string {
	if h := strings.TrimSpace(handle.LegacyConfigHintPath); h != "" {
		return h
	}
	return strings.TrimSpace(r.LegacyConfigHintPath)
}

func (r *Runtime) closeHandle(ctx context.Context, handle EngineHandle) error {
	closeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), r.ShutdownTimeout)
	defer cancel()
	if handle.Close != nil {
		return handle.Close(closeCtx)
	}
	return handle.Runner.Close(closeCtx)
}

// WriteErr 向 Stderr 输出带统一 `xops: ` 前缀的单行诊断文本；若绑定了活跃 DiagnosticWriter 则先同步排空缓冲。
func (r *Runtime) WriteErr(msg string) {
	if r != nil && r.diagFlush != nil {
		r.diagFlush()
	}
	_, _ = fmt.Fprintf(r.Stderr, "xops: %s\n", strings.TrimSpace(msg))
}

// Fail 按当前输出模式与生效语言渲染错误诊断（JSON 模式写入规范 ErrorEnvelope，文本模式写 Stderr）并返回退出码。
func (r *Runtime) Fail(exitCode int, jsonOut bool, err error) int {
	if r != nil && r.diagFlush != nil {
		r.diagFlush()
	}
	if exitCode == ExitOK {
		exitCode = ExitGeneral
	}
	loc := r.Loc()
	if jsonOut {
		WriteJSONErrorLocalized(r.Stdout, loc, exitCode, err)
		return exitCode
	}
	if err != nil {
		r.WriteErr(loc.RenderError(err))
		if rc, ok := engine.ExtractReferenceConflict(err); ok && rc.IsValid() {
			r.writeRefConflictText(loc, rc)
		}
		if ch, ok := engine.ExtractApprovalChallenge(err); ok && ch.IsValid() {
			r.WriteErr(loc.T(
				i18n.KeyCLIApprovalRequired,
				i18n.BoundStr("digest", ch.EnvelopeDigest().String()),
				i18n.Bool("escalated", ch.Escalated()),
				ch.ReasonParam("reason"),
			))
		}
	}
	return exitCode
}

func (r *Runtime) writeRefConflictText(loc *i18n.Localizer, rc engine.ReferenceConflict) {
	for _, ref := range rc.AssetReferences() {
		fromLabel := ref.FromNode.String()
		if fromLabel == "" {
			fromLabel = ref.FromExternal
		}
		r.WriteErr(loc.T(
			i18n.KeyCLIRefAsset,
			i18n.Str("location", ref.Location.String()),
			i18n.BoundStr("node", fromLabel),
			i18n.BoundStr("target", ref.Target),
		))
	}
	for _, ref := range rc.SecretReferences() {
		r.WriteErr(loc.T(
			i18n.KeyCLIRefSecret,
			i18n.Str("location", ref.Location.String()),
			i18n.BoundStr("owner", ref.OwnerID),
			i18n.BoundStr("ref", ref.Ref.String()),
		))
	}
}

// WriteResult 根据 jsonOut 开关将结构化结果输出为规范 JSON/v2 或调用文本渲染回调。
//
//xops:syncclosure
func (r *Runtime) WriteResult(jsonOut bool, payload any, renderText func(io.Writer)) int {
	if jsonOut {
		if err := WriteJSON(r.Stdout, payload); err != nil {
			loc := r.Loc()
			r.WriteErr(loc.T(i18n.KeyCLIMarshalJSONFailed, i18n.BoundStr("err", loc.RenderError(err))))
			return ExitGeneral
		}
		return ExitOK
	}
	if renderText != nil {
		renderText(r.Stdout)
	}
	return ExitOK
}

// ReadLocalInput 从操作员文件（经注入的 ReadOperatorFile 钩子）或 Stdin（路径为 "-" 时）有界读取字节载荷。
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

// ReadBounded 从任意 io.Reader 读取至多 maxBytes 字节，超过上限严格失败关闭。
func ReadBounded(r io.Reader, maxBytes int64) ([]byte, error) {
	if r == nil {
		return nil, nil
	}
	if maxBytes <= 0 {
		maxBytes = 16 << 20
	}
	data, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, i18n.EF(engine.ErrLimitExceeded, i18n.KeyCLIInputTooLarge, i18n.Int64("max", maxBytes))
	}
	return data, nil
}
