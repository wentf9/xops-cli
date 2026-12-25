package priv

import (
	"crypto/rand"
	"encoding/hex"
	"io"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	privPromptPrefix = "[xops-priv-prompt-"
	privReadyPrefix  = "[xops-priv-ready-"
	// suHexChunkRawBytes 限制 su -c 单块 256B（512 hex 字符），避开 4.4BSD csh 1024B 单词上限与 Linux MAX_ARG_STRLEN。
	suHexChunkRawBytes = 256
	suBootstrapScript  = `x=$(LC_ALL=C awk "BEGIN{h=ARGV[1];` +
		`for(a=3;a<ARGC;a++){s=ARGV[a];` +
		`for(i=1;i<=length(s);i+=2)printf ARGV[2],(index(h,substr(s,i,1))-1)*16+index(h,substr(s,i+1,1))-1}` +
		`printf ARGV[2],46;exit}" 0123456789abcdef %c "$@") && set -- && eval "unset x; ${x%.}"`
)

type handshakeTokens struct {
	prompt    string
	promptHex string
	ready     string
	readyHex  string
}

func generateHandshakeTokens(entropy ports.Entropy) (handshakeTokens, error) {
	r := rand.Reader
	if entropy != nil {
		r = entropy
	}
	var raw [nonceRawBytes * 2]byte
	if _, err := io.ReadFull(r, raw[:]); err != nil {
		return handshakeTokens{}, domi18n.WrapS(ports.ErrEntropyShortRead, err, domi18n.KeyPrivTokenGenFailed)
	}
	promptHex := hex.EncodeToString(raw[:nonceRawBytes])
	readyHex := hex.EncodeToString(raw[nonceRawBytes:])
	return handshakeTokens{
		prompt:    privPromptPrefix + promptHex + "]",
		promptHex: promptHex,
		ready:     privReadyPrefix + readyHex + "]",
		readyHex:  readyHex,
	}, nil
}

func formatSplitShellReady(readyHex, readyFull string) (string, error) {
	if readyHex == "" {
		readyHex = strings.TrimSuffix(strings.TrimPrefix(readyFull, privReadyPrefix), "]")
	}
	qHex, err := execution.QuotePOSIX(readyHex)
	if err != nil {
		return "", domi18n.WrapS(ports.ErrInvalidArgument, err, domi18n.KeyPrivQuoteArgFailed)
	}
	return `printf '` + privReadyPrefix + `%s]' ` + qHex + ` >&2`, nil
}

// formatSplitSudoPromptArg 将 sudo -p 参数拆为相邻单引号字面量，POSIX/Fish/Csh 均等值拼接且命令行不出现连续明文令牌。
func formatSplitSudoPromptArg(promptToken, promptHex string, outerQuote func(string) (string, error)) (string, error) {
	if promptHex == "" {
		promptHex = strings.TrimSuffix(strings.TrimPrefix(promptToken, privPromptPrefix), "]")
	}
	if promptHex != "" && promptToken == privPromptPrefix+promptHex+"]" {
		qPrefix, err := outerQuote(privPromptPrefix)
		if err != nil {
			return "", domi18n.WrapS(ports.ErrInvalidArgument, err, domi18n.KeyPrivQuoteArgFailed)
		}
		qSuffix, err := outerQuote(promptHex + "]")
		if err != nil {
			return "", domi18n.WrapS(ports.ErrInvalidArgument, err, domi18n.KeyPrivQuoteArgFailed)
		}
		return qPrefix + qSuffix, nil
	}
	qPrompt, err := outerQuote(promptToken)
	if err != nil {
		return "", domi18n.WrapS(ports.ErrInvalidArgument, err, domi18n.KeyPrivQuoteArgFailed)
	}
	return qPrompt, nil
}

// buildEscalationPlan 统一用 /usr/bin/env LC_ALL=C 防 csh 报错与 ! 展开，su -c 走 hex 不动点引导器，所有路径均先向 stderr 输出 readyToken 隔离认证与命令载荷。
func buildEscalationPlan(req ports.PrivilegeRequest, tokens handshakeTokens) (execution.CommandPlan, string, bool, error) {
	var zero execution.CommandPlan
	cmd := req.Command()
	outerDialect := cmd.Profile().Dialect()
	if !isSupportedPrivDialect(outerDialect) {
		return zero, "", false, domi18n.EF(ports.ErrUnsupported, domi18n.KeyPrivDialectPOSIXOnly, domi18n.Str("dialect", outerDialect.String()))
	}
	innerCmd, err := renderInnerPOSIXCommand(cmd)
	if err != nil {
		return zero, "", false, domi18n.WrapS(ports.ErrInvalidArgument, err, domi18n.KeyPrivBuildCmdFailed)
	}
	scriptBody, hasScript := cmd.StdinPayload()

	readyEmit, err := formatSplitShellReady(tokens.readyHex, tokens.ready)
	if err != nil {
		return zero, "", false, err
	}
	elevBody := readyEmit + "; " + innerCmd

	wrapped, err := formatPrivilegeWrapper(req, outerDialect, tokens.prompt, tokens.promptHex, elevBody)
	if err != nil {
		return zero, "", false, err
	}
	plan, err := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind:           execution.PlanKindCommand,
		Profile:        execution.DefaultServerLaunchProfile(),
		Command:        wrapped,
		MaxOutputBytes: algebraic.Some(cmd.MaxOutputBytes()),
	})
	if err != nil {
		return zero, "", false, domi18n.WrapS(ports.ErrInvalidArgument, err, domi18n.KeyPrivBuildCmdFailed)
	}
	return plan, scriptBody, hasScript, nil
}

func isSupportedPrivDialect(d execution.LaunchDialect) bool {
	return d == execution.DialectUnknown || d == execution.DialectPOSIX || d == execution.DialectFish || d == execution.DialectCsh
}

// renderInnerPOSIXCommand 将 Fish/Csh 外层计划重投影至 DialectPOSIX，避免内层 /bin/sh -c 遭遇非 POSIX 语法。
func renderInnerPOSIXCommand(cmd execution.CommandPlan) (string, error) {
	d := cmd.Profile().Dialect()
	if d != execution.DialectFish && d != execution.DialectCsh {
		return cmd.RenderCommand()
	}
	innerProf, err := execution.NewLaunchProfile(execution.LaunchProfileSpec{
		Dialect:     algebraic.Some(execution.DialectPOSIX),
		Interpreter: cmd.Profile().Interpreter(),
		Login:       cmd.Profile().LoginMode(),
	})
	if err != nil {
		return "", err
	}
	innerPlan, err := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind:           cmd.Kind(),
		Profile:        innerProf,
		Command:        cmd.Command(),
		Argv:           cmd.Argv(),
		WorkDir:        cmd.WorkDir(),
		Env:            cmd.Env(),
		Timeout:        cmd.Timeout(),
		MaxOutputBytes: algebraic.Some(cmd.MaxOutputBytes()),
		PTY:            cmd.PTY(),
	})
	if err != nil {
		return "", err
	}
	return innerPlan.RenderCommand()
}

func outerQuoteFunc(d execution.LaunchDialect) func(string) (string, error) {
	switch d {
	case execution.DialectFish:
		return execution.QuoteFish
	case execution.DialectCsh:
		return execution.QuoteCsh
	default:
		return execution.QuotePOSIX
	}
}

func formatPrivilegeWrapper(req ports.PrivilegeRequest, outerDialect execution.LaunchDialect, promptToken, promptHex, elevBody string) (string, error) {
	outerQuote := outerQuoteFunc(outerDialect)
	switch req.Method() {
	case ports.PrivilegeMethodSudo:
		return formatSudoWrapper(req, promptToken, promptHex, elevBody, outerQuote)
	case ports.PrivilegeMethodSu:
		return formatSuWrapper(req, elevBody, outerQuote)
	case ports.PrivilegeMethodDoas:
		return formatDoasWrapper(req, elevBody, outerQuote)
	default:
		return "", domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyPrivMethodUnsupported, domi18n.Str("method", req.Method().String()))
	}
}

func formatSudoWrapper(req ports.PrivilegeRequest, promptToken, promptHex, elevBody string, outerQuote func(string) (string, error)) (string, error) {
	var prefix string
	if req.NonInteractive() {
		prefix = "/usr/bin/env LC_ALL=C sudo -n"
	} else {
		qPrompt, err := formatSplitSudoPromptArg(promptToken, promptHex, outerQuote)
		if err != nil {
			return "", err
		}
		prefix = "/usr/bin/env LC_ALL=C sudo -S -p " + qPrompt
	}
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

func formatSuWrapper(req ports.PrivilegeRequest, elevBody string, outerQuote func(string) (string, error)) (string, error) {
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

func buildSuInnerCommand(elevBody string) string {
	const prefix = "exec /bin/sh -c '" + suBootstrapScript + "' _"
	chunks := (len(elevBody) + suHexChunkRawBytes - 1) / suHexChunkRawBytes
	var b strings.Builder
	b.Grow(len(prefix) + len(elevBody)*2 + chunks)
	b.WriteString(prefix)
	var hexBuf [suHexChunkRawBytes * 2]byte
	for off := 0; off < len(elevBody); off += suHexChunkRawBytes {
		end := min(off+suHexChunkRawBytes, len(elevBody))
		n := hex.Encode(hexBuf[:], []byte(elevBody[off:end]))
		b.WriteByte(' ')
		b.Write(hexBuf[:n])
	}
	return b.String()
}

func formatDoasWrapper(req ports.PrivilegeRequest, elevBody string, outerQuote func(string) (string, error)) (string, error) {
	prefix := "/usr/bin/env LC_ALL=C doas"
	if req.NonInteractive() {
		prefix += " -n"
	}
	if u, hasUser := req.TargetUser().Get(); hasUser {
		qUser, err := outerQuote(u.String())
		if err != nil {
			return "", domi18n.WrapS(ports.ErrInvalidArgument, err, domi18n.KeyPrivQuoteArgFailed)
		}
		prefix += " -u " + qUser
	}
	qElevBody, err := outerQuote(elevBody)
	if err != nil {
		return "", domi18n.WrapS(ports.ErrInvalidArgument, err, domi18n.KeyPrivQuoteArgFailed)
	}
	return prefix + " -- /bin/sh -c " + qElevBody, nil
}
