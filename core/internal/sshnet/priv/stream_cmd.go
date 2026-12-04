package priv

import (
	"regexp"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	// sftpReadyPrefix 是非 PTY 提权 SFTP 模式在 stdout 上紧邻 exec sftp-server 前输出的单行定界前缀。
	sftpReadyPrefix = "XOPS_PRIV_SFTP_READY:"
	// sftpNotFoundPrefix 是 7 路径探测均未命中可执行 sftp-server 时在 stderr 输出的防伪造诊断前缀。
	sftpNotFoundPrefix = "XOPS_PRIV_SFTP_NOT_FOUND:"
	// sftpProbePathsOrdered 按 ADR-020 规定顺序依次探测 6 处跨发行版标准路径，末尾再回退 command -v。
	sftpProbePathsOrdered = "/usr/lib/openssh/sftp-server " +
		"/usr/libexec/openssh/sftp-server " +
		"/usr/libexec/sftp-server " +
		"/usr/local/libexec/sftp-server " +
		"/opt/homebrew/libexec/sftp-server " +
		"/usr/lib/ssh/sftp-server"
)

type streamTokens struct {
	prompt         string
	readyHex       string
	readyMarker    string
	notFoundMarker string
}

func generateStreamTokens(entropy ports.Entropy, mode ports.PrivilegeStreamMode) (streamTokens, error) {
	base, err := generateHandshakeTokens(entropy)
	if err != nil {
		return streamTokens{}, err
	}
	readyHex := strings.TrimSuffix(strings.TrimPrefix(base.ready, "[xops-priv-ready-"), "]")
	toks := streamTokens{
		prompt:   base.prompt,
		readyHex: readyHex,
	}
	switch mode {
	case ports.PrivilegeStreamModeInteractiveShell, ports.PrivilegeStreamModeCommand:
		toks.readyMarker = base.ready
	case ports.PrivilegeStreamModeSFTPServer:
		toks.readyMarker = sftpReadyPrefix + readyHex + "\n"
		toks.notFoundMarker = sftpNotFoundPrefix + readyHex
	default:
		return streamTokens{}, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "privilege_stream_mode"))
	}
	return toks, nil
}

func validateStreamRequestMode(req ports.PrivilegeStreamRequest, streams ports.ExecStreams) error {
	switch req.Mode() {
	case ports.PrivilegeStreamModeInteractiveShell:
		if streams.PTY.IsNone() {
			return domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyPrivStreamPTYRequired)
		}
		return nil
	case ports.PrivilegeStreamModeCommand:
		if streams.PTY.IsNone() {
			return domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyPrivStreamPTYRequired)
		}
		if req.Command().IsNone() {
			return domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "command"))
		}
		return nil
	case ports.PrivilegeStreamModeSFTPServer:
		if streams.PTY.IsSome() {
			return domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyPrivStreamPTYForbidden)
		}
		if req.Method() == ports.PrivilegeMethodSu || (req.Method() == ports.PrivilegeMethodDoas && !req.NonInteractive()) {
			return domi18n.EF(ports.ErrUnsupported, domi18n.KeyPrivSFTPRequiresSudoOrNoPass)
		}
		return nil
	default:
		return domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "privilege_stream_mode"))
	}
}

func compileStreamPromptPattern(req ports.PrivilegeStreamRequest) (*regexp.Regexp, error) {
	pat, hasPattern := req.PromptPattern().Get()
	if !hasPattern {
		return nil, nil
	}
	if req.Method() == ports.PrivilegeMethodSudo {
		return nil, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonNotSupported, domi18n.Str("feature", "sudo_prompt_pattern"))
	}
	if pat == "" {
		return nil, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "prompt_pattern"))
	}
	re, err := regexp.Compile(pat)
	if err != nil {
		return nil, domi18n.WrapS(ports.ErrInvalidArgument, err, domi18n.KeyCommonFieldInvalid,
			domi18n.Str("field", "prompt_pattern"), domi18n.BoundStr("value", pat))
	}
	return re, nil
}

// buildStreamEscalationPlan 按提权流模式与外层启动方言生成不可变 CommandPlan：
//   - InteractiveShell：统一包装 /bin/sh -c 先向 stderr 输出 128-bit readyToken 再 exec 登录 Shell（零提示符猜测）；
//   - Command：先向 stderr 输出 128-bit readyToken 再执行按 POSIX 重投影的单条命令，复用 Raw-TTY 提权流通道；
//   - SFTPServer：校验显式路径或按 7 处标准路径探测 sftp-server，紧邻 exec 前向 stdout 输出单行 READY 帧。
func buildStreamEscalationPlan(req ports.PrivilegeStreamRequest, tokens streamTokens) (execution.CommandPlan, error) {
	var zero execution.CommandPlan
	outerDialect := resolveStreamOuterDialect(req)
	if !isSupportedPrivDialect(outerDialect) {
		return zero, domi18n.EF(ports.ErrUnsupported, domi18n.KeyPrivDialectPOSIXOnly, domi18n.Str("dialect", outerDialect.String()))
	}
	elevBody, err := buildStreamInnerBody(req, tokens)
	if err != nil {
		return zero, err
	}
	wrapped, err := formatStreamPrivilegeWrapper(req, outerDialect, tokens.prompt, elevBody)
	if err != nil {
		return zero, err
	}
	plan, err := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind:    execution.PlanKindCommand,
		Profile: execution.DefaultServerLaunchProfile(),
		Command: wrapped,
	})
	if err != nil {
		return zero, domi18n.WrapS(ports.ErrInvalidArgument, err, domi18n.KeyPrivBuildCmdFailed)
	}
	return plan, nil
}

func resolveStreamOuterDialect(req ports.PrivilegeStreamRequest) execution.LaunchDialect {
	if d := req.OuterDialect(); d != execution.DialectUnknown {
		return d
	}
	if cmd, ok := req.Command().Get(); ok {
		return cmd.Profile().Dialect()
	}
	return execution.DialectUnknown
}

func buildStreamInnerBody(req ports.PrivilegeStreamRequest, tokens streamTokens) (string, error) {
	switch req.Mode() {
	case ports.PrivilegeStreamModeInteractiveShell:
		return buildInteractiveShellBody(tokens)
	case ports.PrivilegeStreamModeCommand:
		return buildCommandStreamBody(req, tokens)
	case ports.PrivilegeStreamModeSFTPServer:
		return buildSFTPServerBody(req, tokens)
	default:
		return "", domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "privilege_stream_mode"))
	}
}

func buildInteractiveShellBody(tokens streamTokens) (string, error) {
	qReady, err := execution.QuotePOSIX(tokens.readyMarker)
	if err != nil {
		return "", domi18n.WrapS(ports.ErrInvalidArgument, err, domi18n.KeyPrivQuoteArgFailed)
	}
	return `printf '%s' ` + qReady + ` >&2; exec "${SHELL:-/bin/sh}" -l`, nil
}

func buildCommandStreamBody(req ports.PrivilegeStreamRequest, tokens streamTokens) (string, error) {
	cmd, ok := req.Command().Get()
	if !ok || !cmd.IsValid() {
		return "", domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "command"))
	}
	if d := cmd.Profile().Dialect(); !isSupportedPrivDialect(d) {
		return "", domi18n.EF(ports.ErrUnsupported, domi18n.KeyPrivDialectPOSIXOnly, domi18n.Str("dialect", d.String()))
	}
	innerCmd, err := renderInnerPOSIXCommand(cmd)
	if err != nil {
		return "", domi18n.WrapS(ports.ErrInvalidArgument, err, domi18n.KeyPrivBuildCmdFailed)
	}
	qReady, err := execution.QuotePOSIX(tokens.readyMarker)
	if err != nil {
		return "", domi18n.WrapS(ports.ErrInvalidArgument, err, domi18n.KeyPrivQuoteArgFailed)
	}
	return `printf '%s' ` + qReady + ` >&2; ` + innerCmd, nil
}

func buildSFTPServerBody(req ports.PrivilegeStreamRequest, tokens streamTokens) (string, error) {
	qReadyHex, err := execution.QuotePOSIX(tokens.readyHex)
	if err != nil {
		return "", domi18n.WrapS(ports.ErrInvalidArgument, err, domi18n.KeyPrivQuoteArgFailed)
	}
	qNotFound, err := execution.QuotePOSIX(tokens.notFoundMarker)
	if err != nil {
		return "", domi18n.WrapS(ports.ErrInvalidArgument, err, domi18n.KeyPrivQuoteArgFailed)
	}
	readyAndExec := `printf 'XOPS_PRIV_SFTP_READY:%s\n' ` + qReadyHex + `; exec "$SFTP_BIN"`
	notFoundGuard := `if [ -z "$SFTP_BIN" ]; then printf '%s\n' ` + qNotFound + ` >&2; exit 127; fi; `

	if explicitPath, hasExplicit := req.SFTPServerPath().Get(); hasExplicit {
		qPath, pErr := execution.QuotePOSIX(explicitPath.String())
		if pErr != nil {
			return "", domi18n.WrapS(ports.ErrInvalidArgument, pErr, domi18n.KeyPrivQuoteArgFailed)
		}
		return `SFTP_BIN=` + qPath + `; if [ ! -x "$SFTP_BIN" ] || [ -d "$SFTP_BIN" ]; then printf '%s\n' ` +
			qNotFound + ` >&2; exit 127; fi; ` + readyAndExec, nil
	}
	probe := `SFTP_BIN=''; for p in ` + sftpProbePathsOrdered + `; do ` +
		`if [ -x "$p" ] && [ ! -d "$p" ]; then SFTP_BIN="$p"; break; fi; done; ` +
		`if [ -z "$SFTP_BIN" ]; then cand=$(command -v sftp-server 2>/dev/null || true); ` +
		`case "$cand" in /*) if [ -x "$cand" ] && [ ! -d "$cand" ]; then SFTP_BIN="$cand"; fi ;; esac; fi; `
	return probe + notFoundGuard + readyAndExec, nil
}

func formatStreamPrivilegeWrapper(req ports.PrivilegeStreamRequest, outerDialect execution.LaunchDialect, promptToken, elevBody string) (string, error) {
	outerQuote := outerQuoteFunc(outerDialect)
	switch req.Method() {
	case ports.PrivilegeMethodSudo:
		return formatStreamSudoWrapper(req, promptToken, elevBody, outerQuote)
	case ports.PrivilegeMethodSu:
		return formatStreamSuWrapper(req, elevBody, outerQuote)
	case ports.PrivilegeMethodDoas:
		return formatStreamDoasWrapper(req, elevBody, outerQuote)
	default:
		return "", domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyPrivMethodUnsupported, domi18n.Str("method", req.Method().String()))
	}
}

func formatStreamSudoWrapper(req ports.PrivilegeStreamRequest, promptToken, elevBody string, outerQuote func(string) (string, error)) (string, error) {
	var prefix string
	if req.NonInteractive() {
		prefix = "/usr/bin/env LC_ALL=C sudo -n"
	} else {
		qPrompt, err := outerQuote(promptToken)
		if err != nil {
			return "", domi18n.WrapS(ports.ErrInvalidArgument, err, domi18n.KeyPrivQuoteArgFailed)
		}
		prefix = "/usr/bin/env LC_ALL=C sudo -S -p " + qPrompt
	}
	return appendOptionalUserAndBody(prefix, req, elevBody, outerQuote)
}

func formatStreamSuWrapper(req ports.PrivilegeStreamRequest, elevBody string, outerQuote func(string) (string, error)) (string, error) {
	targetUser := "root"
	if u, hasUser := req.TargetUser().Get(); hasUser {
		targetUser = u.String()
	}
	qUser, err := outerQuote(targetUser)
	if err != nil {
		return "", domi18n.WrapS(ports.ErrInvalidArgument, err, domi18n.KeyPrivQuoteArgFailed)
	}
	qInner, err := outerQuote(buildSuInnerCommand(elevBody))
	if err != nil {
		return "", domi18n.WrapS(ports.ErrInvalidArgument, err, domi18n.KeyPrivQuoteArgFailed)
	}
	return "/usr/bin/env LC_ALL=C su " + qUser + " -c " + qInner, nil
}

func formatStreamDoasWrapper(req ports.PrivilegeStreamRequest, elevBody string, outerQuote func(string) (string, error)) (string, error) {
	prefix := "/usr/bin/env LC_ALL=C doas"
	if req.NonInteractive() {
		prefix += " -n"
	}
	return appendOptionalUserAndBody(prefix, req, elevBody, outerQuote)
}

func appendOptionalUserAndBody(
	prefix string,
	req ports.PrivilegeStreamRequest,
	elevBody string,
	outerQuote func(string) (string, error),
) (string, error) {
	if u, hasUser := req.TargetUser().Get(); hasUser {
		qUser, uErr := outerQuote(u.String())
		if uErr != nil {
			return "", domi18n.WrapS(ports.ErrInvalidArgument, uErr, domi18n.KeyPrivQuoteArgFailed)
		}
		prefix += " -u " + qUser
	}
	qElevBody, err := outerQuote(elevBody)
	if err != nil {
		return "", domi18n.WrapS(ports.ErrInvalidArgument, err, domi18n.KeyPrivQuoteArgFailed)
	}
	return prefix + " -- /bin/sh -c " + qElevBody, nil
}
