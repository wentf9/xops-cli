package sessplan

import (
	"crypto/sha256"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/ports"
)

const localShellCmdDigestTag = "xops.session.local_shell_command.v1"

// LocalShellCommandPlan 封装 sftpshell !/lexec 受控本机零 Shell 命令的词法解析、冻结绝对路径与门控摘要。
type LocalShellCommandPlan struct {
	RawCommand     string
	FrozenExecPath string
	Args           []string
	WorkDir        algebraic.Option[pathalg.LocalDir]
	CheckTexts     []string
	BindingDigest  security.Digest
}

// PrepareLocalShellCommand 对原始本机命令执行零 Shell 词法分词（拒绝未加引号 Shell 元字符与控制字符），
// 冻结 argv[0] 为绝对可执行路径（防 PATH TOCTOU）并构造门控预检 CommandTexts 与确定性命令摘要。
func PrepareLocalShellCommand(
	rawCmd string,
	workDir algebraic.Option[pathalg.LocalDir],
	proc ports.ProcessPort,
	explicitResolver func(string) (string, error),
) (LocalShellCommandPlan, error) {
	if wd, ok := workDir.Get(); ok && !wd.IsValid() {
		return LocalShellCommandPlan{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "WorkDir"))
	}
	trimmed := strings.TrimSpace(rawCmd)
	if trimmed == "" {
		return LocalShellCommandPlan{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "Command"))
	}
	argv, err := tokenizeLocalShellCommand(trimmed)
	if err != nil {
		return LocalShellCommandPlan{}, err
	}
	frozenExec, err := freezeAbsoluteExecutable(argv[0], proc, explicitResolver)
	if err != nil {
		return LocalShellCommandPlan{}, err
	}
	argv[0] = frozenExec
	wdStr := ""
	if wd, ok := workDir.Get(); ok {
		wdStr = wd.String()
	}
	sum := sha256.Sum256([]byte(localShellCmdDigestTag + "\x00" + frozenExec + "\x00" + wdStr + "\x00" + trimmed))
	return LocalShellCommandPlan{
		RawCommand:     trimmed,
		FrozenExecPath: frozenExec,
		Args:           argv[1:],
		WorkDir:        workDir,
		CheckTexts:     buildLocalCommandCheckTexts(trimmed, frozenExec, argv),
		BindingDigest:  security.DigestFromSHA256(sum),
	}, nil
}

type localShellLexer struct {
	tokens []string
	cur    strings.Builder
	inTok  bool
	quote  byte
}

func (l *localShellLexer) stepUnquoted(raw string, i int) (int, error) {
	c := raw[i]
	switch {
	case c == '\'' || c == '"':
		l.quote, l.inTok = c, true
	case c == '\\':
		return l.consumeBackslash(raw, i)
	case c == ' ' || c == '\t':
		l.flush()
	case isForbiddenShellMeta(c):
		return i, domi18n.EF(ErrInvalidRequest, domi18n.KeyOptionShellMetaForbidden, domi18n.Str("option", "LocalShellCommand"), domi18n.BoundStr("token", string(c)))
	default:
		l.cur.WriteByte(c)
		l.inTok = true
	}
	return i, nil
}

func (l *localShellLexer) consumeBackslash(raw string, i int) (int, error) {
	if i+1 >= len(raw) {
		return i, domi18n.EF(ErrInvalidRequest, domi18n.KeyOptionQuotedSyntax, domi18n.Str("option", "LocalShellCommand"))
	}
	next := raw[i+1]
	if next < 0x20 || next == 0x7f {
		return i, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonInvalidTextChars, domi18n.Str("field", "Command"))
	}
	l.cur.WriteByte(next)
	l.inTok = true
	return i + 1, nil
}

func (l *localShellLexer) flush() {
	if l.inTok {
		l.tokens = append(l.tokens, l.cur.String())
		l.cur.Reset()
		l.inTok = false
	}
}

func (l *localShellLexer) stepQuoted(raw string, i int) (int, error) {
	nextI, err := consumeQuotedChar(raw, i, l.quote, &l.cur)
	if err != nil {
		return i, err
	}
	if nextI < 0 {
		l.quote = 0
		return i, nil
	}
	return nextI, nil
}

// tokenizeLocalShellCommand 按严格单/双引号与反斜杠规则拆分命令参数，
// 任何未加引号的 Shell 控制元字符（;|&$`<>()）或控制字符（含换行/NUL）一律失败关闭。
func tokenizeLocalShellCommand(raw string) ([]string, error) {
	var lex localShellLexer
	for i := 0; i < len(raw); i++ {
		if raw[i] < 0x20 || raw[i] == 0x7f {
			return nil, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonInvalidTextChars, domi18n.Str("field", "Command"))
		}
		var err error
		if lex.quote != 0 {
			i, err = lex.stepQuoted(raw, i)
		} else {
			i, err = lex.stepUnquoted(raw, i)
		}
		if err != nil {
			return nil, err
		}
	}
	if lex.quote != 0 {
		return nil, domi18n.EF(ErrInvalidRequest, domi18n.KeyOptionQuotedSyntax, domi18n.Str("option", "LocalShellCommand"))
	}
	lex.flush()
	if len(lex.tokens) == 0 || lex.tokens[0] == "" {
		return nil, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "Command"))
	}
	return lex.tokens, nil
}

func consumeQuotedChar(raw string, i int, quote byte, cur *strings.Builder) (int, error) {
	c := raw[i]
	if c == quote {
		return -1, nil
	}
	if quote == '"' && c == '\\' {
		if i+1 >= len(raw) {
			return i, domi18n.EF(ErrInvalidRequest, domi18n.KeyOptionQuotedSyntax, domi18n.Str("option", "LocalShellCommand"))
		}
		next := raw[i+1]
		if next < 0x20 || next == 0x7f {
			return i, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonInvalidTextChars, domi18n.Str("field", "Command"))
		}
		if next == '"' || next == '\\' {
			cur.WriteByte(next)
			return i + 1, nil
		}
	}
	cur.WriteByte(c)
	return i, nil
}

func isForbiddenShellMeta(c byte) bool {
	switch c {
	case ';', '|', '&', '$', '`', '<', '>', '(', ')':
		return true
	default:
		return false
	}
}

// BuildLocalShellGateReq 构造 sftpshell !/lexec 受控本机零 Shell 命令的 CapExecute 门控请求（风险恒抬升至 RiskDangerous）。
func BuildLocalShellGateReq(
	lcPlan LocalShellCommandPlan,
	nodeID string,
	risk algebraic.Option[security.RiskLevel],
	approval algebraic.Option[gate.ApprovalSubmission],
	stream *events.OperationStream,
) (gate.GateRequest[security.CapExecute], error) {
	params := map[string]string{"local_command_exec": lcPlan.FrozenExecPath}
	var paths []string
	if wd, ok := lcPlan.WorkDir.Get(); ok && wd.IsValid() {
		params["work_dir"] = wd.String()
		paths = []string{wd.String()}
	}
	binding, err := security.NewOperationBinding(security.OperationBindingSpec{
		Capability:     security.CapabilityExecute,
		Tool:           "sftpshell",
		Action:         "local_shell_command",
		NodeID:         nodeID,
		CanonicalPaths: paths,
		CommandDigest:  algebraic.Some(lcPlan.BindingDigest),
		Parameters:     params,
	})
	if err != nil {
		return ZeroVal[gate.GateRequest[security.CapExecute]](), err
	}
	return gate.NewGateRequest[security.CapExecute](gate.GateRequestSpec[security.CapExecute]{
		Binding:         binding,
		Risk:            security.RiskDangerous.Join(risk.OrElse(security.RiskSafe)),
		ScopeSummary:    "local_shell_command " + lcPlan.FrozenExecPath,
		Paths:           paths,
		CommandTexts:    lcPlan.CheckTexts,
		Approval:        approval,
		OperationStream: stream,
	})
}
