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
	// suHexChunkRawBytes 限制 su -c 单块 hex 参数对应的原始字节上限（256 字节 = 512 个 hex 字符），
	// 避开经典 4.4BSD csh 1024 字节单词长度上限与 Linux MAX_ARG_STRLEN 限制。
	suHexChunkRawBytes = 256
	// suBootstrapScript 为跨 POSIX/fish/csh/tcsh（含 set backslash_quote）词法不动点引导器：
	// 严格不含单引号、反斜杠、感叹号与换行符，内层重设 LC_ALL=C 免疫 pam_env 恢复 UTF-8，
	// 经纯 POSIX awk 解码 hex 分片并追加尾哨兵 '.' 无损保活尾换行与退出码，且零触碰 stdin。
	suBootstrapScript = `x=$(LC_ALL=C awk "BEGIN{h=ARGV[1];for(a=3;a<ARGC;a++){s=ARGV[a];for(i=1;i<=length(s);i+=2)printf ARGV[2],(index(h,substr(s,i,1))-1)*16+index(h,substr(s,i+1,1))-1}printf ARGV[2],46;exit}" 0123456789abcdef %c "$@") && set -- && eval "unset x; ${x%.}"`
)

type handshakeTokens struct {
	prompt string
	ready  string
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
	return handshakeTokens{
		prompt: "[xops-priv-prompt-" + hex.EncodeToString(raw[:nonceRawBytes]) + "]",
		ready:  "[xops-priv-ready-" + hex.EncodeToString(raw[nonceRawBytes:]) + "]",
	}, nil
}

// buildEscalationPlan 按 sudo / su / doas 协议规则包装不可变 CommandPlan：
//   - 支持 POSIX / Fish / C-shell（csh/tcsh）及未知服务端外层方言，严格拒绝 cmd / powershell / raw；
//   - 外层环境前缀统一使用 /usr/bin/env LC_ALL=C ... 并按外层 LaunchDialect 转义参数（POSIX/Fish/Csh），
//     杜绝 csh/tcsh 下 "LC_ALL=C: Command not found"、感叹号历史展开与多行单引号崩溃；
//   - sudo/doas 内层 /bin/sh -c 载荷恒按 POSIX 渲染；su -c 因必经未知目标用户登录壳解析，
//     统一采用纯十六进制 [0-9a-f] 分片（单块 <= 512 字符）+ 零注入 LC_ALL=C awk 不动点引导器；
//   - 所有路径均在执行目标命令前向 stderr 输出随机就绪帧 readyToken，实现认证阶段与命令载荷的严格隔离。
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

	qReady, err := execution.QuotePOSIX(tokens.ready)
	if err != nil {
		return zero, "", false, domi18n.WrapS(ports.ErrInvalidArgument, err, domi18n.KeyPrivQuoteArgFailed)
	}
	elevBody := "printf '%s' " + qReady + " >&2; " + innerCmd

	wrapped, err := formatPrivilegeWrapper(req, outerDialect, tokens.prompt, elevBody)
	if err != nil {
		return zero, "", false, err
	}
	// 本包直接借用 RemoteSession.StdoutPipe()/StderrPipe()，外层会话不计量借出管道字节；
	// 目标命令真实的 MaxOutputBytes 截断预算由 priv 的 streamScanner 在就绪后作为唯一权威精确执行。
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

// renderInnerPOSIXCommand 将待提权命令渲染为可在内层 /bin/sh -c 中执行的 POSIX 命令串：
// 当外层启动方言为 Fish 或 C-shell 时，重投影至 DialectPOSIX（完整保留 Interpreter/LoginMode/WorkDir/Env/Argv），
// 确保内层 /bin/sh -c 解析器绝不遭遇 Fish/Csh 外层转义语法或前言语句。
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

func formatPrivilegeWrapper(req ports.PrivilegeRequest, outerDialect execution.LaunchDialect, promptToken, elevBody string) (string, error) {
	outerQuote := outerQuoteFunc(outerDialect)
	switch req.Method() {
	case ports.PrivilegeMethodSudo:
		return formatSudoWrapper(req, promptToken, elevBody, outerQuote)
	case ports.PrivilegeMethodSu:
		return formatSuWrapper(req, elevBody, outerQuote)
	case ports.PrivilegeMethodDoas:
		return formatDoasWrapper(req, elevBody, outerQuote)
	default:
		return "", domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyPrivMethodUnsupported, domi18n.Str("method", req.Method().String()))
	}
}

func formatSudoWrapper(req ports.PrivilegeRequest, promptToken, elevBody string, outerQuote func(string) (string, error)) (string, error) {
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
	// su -c 载荷必经未知目标用户登录壳解析；内层统一编码为纯 [0-9a-f] 分片 + 零注入不动点引导器，
	// 再按已知外层启动方言 outerQuote 整体转义，彻底免疫 fish \' RCE 与 csh/tcsh 换行/! 语法破坏。
	qInner, err := outerQuote(buildSuInnerCommand(elevBody))
	if err != nil {
		return "", domi18n.WrapS(ports.ErrInvalidArgument, err, domi18n.KeyPrivQuoteArgFailed)
	}
	return "/usr/bin/env LC_ALL=C su " + qUser + " -c " + qInner, nil
}

// buildSuInnerCommand 将目标 POSIX 提权命令编码为跨未知目标登录壳（sh/dash/bash/zsh/fish/csh/tcsh）
// 100% 词法不变的 hex 分片引导命令，确保单块参数 <= 512 字符且引导器不含单引号、反斜杠、感叹号或换行。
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
