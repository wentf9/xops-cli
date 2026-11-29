package optparse

import (
	"slices"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

// CommandSegmentKind 标识命令词元内部片段的引号上下文，供 E3/C2 阶段 2 精确控制 ~ 与 $VAR 展开边界。
type CommandSegmentKind uint8

const (
	// SegmentUnquoted 表示未加引号片段：允许 %、$VAR/${VAR} 及词元首部 ~ 展开。
	SegmentUnquoted CommandSegmentKind = iota
	// SegmentDoubleQuoted 表示双引号片段：允许 % 与 $VAR/${VAR} 展开，禁止 ~ 展开。
	SegmentDoubleQuoted
	// SegmentSingleQuoted 表示单引号字面片段：仅允许 % 展开，禁止 $VAR/${VAR} 与 ~ 展开。
	SegmentSingleQuoted
	// SegmentEscaped 表示反斜杠转义字面字符：保持字面，禁止 $VAR 与词元首部 ~ 展开（OpenSSH 字面 % 仅用 %% 转义）。
	SegmentEscaped
)

// CommandSegment 表示单个命令词元内一段连续同引号态的原始文本。
type CommandSegment struct {
	Kind CommandSegmentKind
	Text string
}

// CommandToken 表示 E3/C2 阶段 1 解析出的单个引号感知命令词元。
type CommandToken struct {
	Segments    []CommandSegment
	RawUnquoted bool // 词元是否完全未加引号且无转义（用于识别行首裸 exec）
}

// Clone 返回命令词元切片的防御性深拷贝。
func CloneCommandTokens(tokens []CommandToken) []CommandToken {
	if len(tokens) == 0 {
		return nil
	}
	out := make([]CommandToken, len(tokens))
	for i, tok := range tokens {
		out[i] = CommandToken{
			Segments:    slices.Clone(tok.Segments),
			RawUnquoted: tok.RawUnquoted,
		}
	}
	return out
}

// TokenizeCommand 执行整行命令的唯一引号/反斜杠词法分词（供 ParseWholeLineCommand 与阶段 1 SplitCommandTemplate 共享单一事实源）；
// rejectShellMeta 为 true 时额外在未加引号区域拦截真 Shell 元字符（||、|、&&、&、;、>、<、`、$(）。
func TokenizeCommand(raw, optionName string, rejectShellMeta bool, baseErr error) ([]CommandToken, error) {
	if HasForbiddenControlChar(raw) {
		return nil, domi18n.EF(baseErr, domi18n.KeyCommonInvalidTextChars, domi18n.Str("field", optionName))
	}
	if len(raw) > MaxCmdLen {
		return nil, domi18n.EF(baseErr, domi18n.KeyCommonSizeLimit, domi18n.Str("kind", optionName), domi18n.Int("size", len(raw)), domi18n.Int("limit", MaxCmdLen))
	}
	var tokens []CommandToken
	for i := 0; i < len(raw); {
		if raw[i] == ' ' || raw[i] == '\t' {
			i++
			continue
		}
		tok, next, err := readCmdToken(raw, i, optionName, rejectShellMeta, baseErr)
		if err != nil {
			return nil, err
		}
		tokens, i = append(tokens, tok), next
	}
	if len(tokens) == 0 {
		return nil, domi18n.EF(baseErr, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", optionName))
	}
	return tokens, nil
}

// SplitCommandTemplate 执行 E3/C2 阶段 1（原始模板引号感知词法分词、未加引号 Shell 元字符拦截与行首裸 exec 剥离）：
//   - 识别单引号、双引号（双引号内仅转义 \"、\\ 与 \$，不破坏 Windows 反斜杠路径）与未加引号反斜杠转义（保留 Windows UNC 前导 \\）；
//   - 仅对原始模板未加引号区域检测真 Shell 元字符（||、|、&&、&、;、>、<、`、$(），失败关闭并提示改用 sh -c '...'；
//   - 若首个词元为原始未加引号的精确关键字 "exec" 且后续仍有词元，则自动剥离该前导 "exec"。
func SplitCommandTemplate(raw, optionName string, baseErr error) ([]CommandToken, error) {
	tokens, err := TokenizeCommand(raw, optionName, true, baseErr)
	if err != nil {
		return nil, err
	}
	return finalizeCommandTokens(tokens, optionName, baseErr)
}

func finalizeCommandTokens(tokens []CommandToken, optionName string, baseErr error) ([]CommandToken, error) {
	if len(tokens) > 1 && isRawUnquotedExec(tokens[0]) {
		tokens = tokens[1:]
	}
	if isEmptyLiteralCmdToken(tokens[0]) {
		return nil, domi18n.EF(baseErr, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", optionName))
	}
	return tokens, nil
}

// ValidateCommandTokenPercents 校验单个阶段 1 命令词元内全部非转义片段的 % 占位符均位于 allowedPercent 白名单内。
func ValidateCommandTokenPercents(tok CommandToken, allowedPercent string) bool {
	for _, seg := range tok.Segments {
		if seg.Kind == SegmentEscaped {
			continue
		}
		if !HasValidTemplateTokens(seg.Text, allowedPercent, false) {
			return false
		}
	}
	return true
}

func isRawUnquotedExec(tok CommandToken) bool {
	return tok.RawUnquoted && len(tok.Segments) == 1 &&
		tok.Segments[0].Kind == SegmentUnquoted && tok.Segments[0].Text == "exec"
}

func isEmptyLiteralCmdToken(tok CommandToken) bool {
	for _, seg := range tok.Segments {
		if seg.Text != "" {
			return false
		}
	}
	return true
}

type cmdTokenBuilder struct {
	segs        []CommandSegment
	cur         strings.Builder
	rawUnquoted bool
}

func (b *cmdTokenBuilder) flush() {
	if b.cur.Len() > 0 {
		b.segs = append(b.segs, CommandSegment{Kind: SegmentUnquoted, Text: b.cur.String()})
		b.cur.Reset()
	}
}

func readCmdToken(raw string, start int, optionName string, rejectShellMeta bool, baseErr error) (CommandToken, int, error) {
	tb := cmdTokenBuilder{rawUnquoted: true}
	i := start
	for i < len(raw) && raw[i] != ' ' && raw[i] != '\t' {
		if rejectShellMeta {
			if meta, bad := matchUnquotedShellMeta(raw, i); bad {
				return CommandToken{}, 0, domi18n.EF(baseErr, domi18n.KeyOptionShellMetaForbidden, domi18n.Str("option", optionName), domi18n.BoundStr("token", meta))
			}
		}
		next, err := tb.step(raw, i, optionName, baseErr)
		if err != nil {
			return CommandToken{}, 0, err
		}
		i = next
	}
	tb.flush()
	return CommandToken{Segments: tb.segs, RawUnquoted: tb.rawUnquoted}, i, nil
}

func (b *cmdTokenBuilder) step(raw string, i int, optionName string, baseErr error) (int, error) {
	switch raw[i] {
	case '\'':
		b.flush()
		b.rawUnquoted = false
		seg, next, err := scanCmdSingleQuote(raw, i, optionName, baseErr)
		if err != nil {
			return 0, err
		}
		b.segs = append(b.segs, CommandSegment{Kind: SegmentSingleQuoted, Text: seg})
		return next, nil
	case '"':
		b.flush()
		b.rawUnquoted = false
		qSegs, next, err := scanCmdDoubleQuote(raw, i, optionName, baseErr)
		if err != nil {
			return 0, err
		}
		b.segs = append(b.segs, qSegs...)
		return next, nil
	case '\\':
		return b.consumeBackslash(raw, i, optionName, baseErr)
	default:
		b.cur.WriteByte(raw[i])
		return i + 1, nil
	}
}

func (b *cmdTokenBuilder) consumeBackslash(raw string, i int, optionName string, baseErr error) (int, error) {
	if i+1 >= len(raw) {
		return 0, domi18n.EF(baseErr, domi18n.KeyOptionQuotedSyntax, domi18n.Str("option", optionName))
	}
	atStart := len(b.segs) == 0 && b.cur.Len() == 0
	if atStart && isUnquotedWindowsUNCPrefix(raw, i) {
		b.cur.WriteString(`\\`)
		return i + 2, nil
	}
	if isUnquotedEscapable(raw[i+1], atStart) {
		b.flush()
		b.rawUnquoted = false
		b.segs = append(b.segs, CommandSegment{Kind: SegmentEscaped, Text: string(raw[i+1])})
		return i + 2, nil
	}
	b.cur.WriteByte('\\')
	b.cur.WriteByte(raw[i+1])
	return i + 2, nil
}

// isUnquotedWindowsUNCPrefix 识别位于词元首部的未加引号 Windows UNC/设备路径前缀（如 \\server\share\tool.exe、\\.\pipe\x），
// 保留其前导 \\ 不被误坍缩为单反斜杠；空格、引号、$VAR、Shell 元字符或孤立 \\ 仍按反斜杠转义处理。
func isUnquotedWindowsUNCPrefix(raw string, i int) bool {
	if i+3 >= len(raw) || raw[i] != '\\' || raw[i+1] != '\\' {
		return false
	}
	j := i + 2
	for j < len(raw) && !isUNCTerminator(raw[j]) {
		j++
	}
	return j > i+2 && j+1 < len(raw) && raw[j] == '\\' && !isUNCTerminator(raw[j+1])
}

func isUNCTerminator(c byte) bool {
	return strings.IndexByte(" \t\"'\\$|&;><`", c) >= 0
}

func matchUnquotedShellMeta(raw string, i int) (string, bool) {
	c := raw[i]
	switch c {
	case '|':
		if i+1 < len(raw) && raw[i+1] == '|' {
			return "||", true
		}
		return "|", true
	case '&':
		if i+1 < len(raw) && raw[i+1] == '&' {
			return "&&", true
		}
		return "&", true
	case ';', '>', '<', '`':
		return string(c), true
	case '$':
		if i+1 < len(raw) && raw[i+1] == '(' {
			return "$(", true
		}
	}
	return "", false
}

// isUnquotedEscapable 判定未加引号区域内反斜杠后字节是否执行转义：
// 绝不将 '%' 纳入转义集（OpenSSH 仅用 %% 转义字面 %，避免破坏 C:\Users\%r\... 并消除与原始占位符校验的分歧），
// 且 '~' 仅在词元首部转义，避免破坏 Windows 路径中段 \~\ 片段。
func isUnquotedEscapable(c byte, atTokenStart bool) bool {
	if c == '~' {
		return atTokenStart
	}
	return strings.IndexByte(" \t\"'\\$|&;><`", c) >= 0
}

func scanCmdSingleQuote(raw string, start int, optionName string, baseErr error) (string, int, error) {
	end := strings.IndexByte(raw[start+1:], '\'')
	if end < 0 {
		return "", 0, domi18n.EF(baseErr, domi18n.KeyOptionQuotedSyntax, domi18n.Str("option", optionName))
	}
	return raw[start+1 : start+1+end], start + 2 + end, nil
}

func scanCmdDoubleQuote(raw string, start int, optionName string, baseErr error) ([]CommandSegment, int, error) {
	var segs []CommandSegment
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			segs = append(segs, CommandSegment{Kind: SegmentDoubleQuoted, Text: cur.String()})
			cur.Reset()
		}
	}
	for i := start + 1; i < len(raw); {
		if raw[i] == '"' {
			flush()
			if len(segs) == 0 {
				segs = []CommandSegment{{Kind: SegmentDoubleQuoted, Text: ""}}
			}
			return segs, i + 1, nil
		}
		i = consumeDoubleQuoteChar(raw, i, flush, &segs, &cur)
	}
	return nil, 0, domi18n.EF(baseErr, domi18n.KeyOptionQuotedSyntax, domi18n.Str("option", optionName))
}

func consumeDoubleQuoteChar(raw string, i int, flush func(), segs *[]CommandSegment, cur *strings.Builder) int {
	if raw[i] == '\\' && i+1 < len(raw) {
		switch raw[i+1] {
		case '"', '\\':
			cur.WriteByte(raw[i+1])
			return i + 2
		case '$':
			flush()
			*segs = append(*segs, CommandSegment{Kind: SegmentEscaped, Text: "$"})
			return i + 2
		}
	}
	cur.WriteByte(raw[i])
	return i + 1
}

// ExpandCommandTokens 执行 E3/C2 阶段 2（单词元单遍无重叠展开）：
// 展开白名单内 OpenSSH % 令牌（不二次分词、不二次展开 $VAR）、词元首部未加引号 ~ 与非单引号段 $VAR/${VAR}；
// 按 ADR-019 C2 约束，可执行词元 tokens[0] 恒禁用 %T（即使 allowTunnel=true 仅对参数词元 tokens[1:] 放行）。
func ExpandCommandTokens(tokens []CommandToken, ctx TokenInput, allowedPercent string, allowTunnel bool, lookupEnv func(string) (string, bool), optionName string, baseErr, percentErr error) ([]string, error) {
	if len(tokens) == 0 {
		return nil, domi18n.EF(baseErr, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", optionName))
	}
	if err := ValidateTokenInput(ctx, percentErr); err != nil {
		return nil, domi18n.WrapSentinel(baseErr, err)
	}
	arg0Allowed := allowedPercent
	if allowTunnel {
		arg0Allowed = AllowedPathPercentTokens
	}
	argv := make([]string, len(tokens))
	for i, tok := range tokens {
		tokAllowed, tokTunnel := allowedPercent, allowTunnel
		if i == 0 {
			tokAllowed, tokTunnel = arg0Allowed, false
		}
		expanded, err := ExpandSingleCommandToken(tok, ctx, tokAllowed, tokTunnel, lookupEnv, optionName, baseErr, percentErr)
		if err != nil {
			return nil, err
		}
		argv[i] = expanded
	}
	if argv[0] == "" {
		return nil, domi18n.EF(baseErr, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", optionName))
	}
	return argv, nil
}

// ExpandSingleCommandToken 对单个阶段 1 命令词元执行单遍无重叠展开（亦供外层门控预解析 arg0 绝对可执行路径复用）。
func ExpandSingleCommandToken(tok CommandToken, ctx TokenInput, allowedPercent string, allowTunnel bool, lookupEnv func(string) (string, bool), optionName string, baseErr, percentErr error) (string, error) {
	if len(tok.Segments) == 0 {
		return "", nil
	}
	if len(tok.Segments) == 1 && tok.Segments[0].Kind == SegmentUnquoted && tok.Segments[0].Text == "~" {
		return requireHomeDir(ctx.HomeDir, baseErr, percentErr)
	}
	var b strings.Builder
	for idx, seg := range tok.Segments {
		text, err := expandLeadingTilde(&b, idx, seg, ctx.HomeDir, baseErr, percentErr)
		if err != nil {
			return "", err
		}
		if err := expandCmdSegment(&b, seg.Kind, text, ctx, allowedPercent, allowTunnel, lookupEnv, optionName, baseErr, percentErr); err != nil {
			return "", err
		}
	}
	return b.String(), nil
}

func requireHomeDir(homeDir string, baseErr, percentErr error) (string, error) {
	if homeDir == "" {
		return "", domi18n.WrapSentinel(baseErr, domi18n.EF(percentErr, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "home_dir")))
	}
	return homeDir, nil
}

func expandLeadingTilde(b *strings.Builder, idx int, seg CommandSegment, homeDir string, baseErr, percentErr error) (string, error) {
	text := seg.Text
	if idx != 0 || seg.Kind != SegmentUnquoted || (!strings.HasPrefix(text, "~/") && !strings.HasPrefix(text, `~\`)) {
		return text, nil
	}
	home, err := requireHomeDir(homeDir, baseErr, percentErr)
	if err != nil {
		return "", err
	}
	b.WriteString(home)
	if last := home[len(home)-1]; last != '/' && last != '\\' {
		b.WriteByte(text[1])
	}
	return text[2:], nil
}

func expandCmdSegment(b *strings.Builder, kind CommandSegmentKind, text string, ctx TokenInput, allowedPercent string, allowTunnel bool, lookupEnv func(string) (string, bool), optionName string, baseErr, percentErr error) error {
	if kind == SegmentEscaped {
		b.WriteString(text)
		return nil
	}
	expandEnv := kind == SegmentUnquoted || kind == SegmentDoubleQuoted
	for i := 0; i < len(text); {
		if text[i] == '%' {
			val, err := expandCmdPercent(text, i, ctx, allowedPercent, allowTunnel, optionName, baseErr, percentErr)
			if err != nil {
				return err
			}
			b.WriteString(val)
			i += 2
			continue
		}
		if expandEnv && text[i] == '$' {
			val, next, err := expandCmdEnvVar(text, i, lookupEnv, optionName, baseErr)
			if err != nil {
				return err
			}
			b.WriteString(val)
			i = next
			continue
		}
		b.WriteByte(text[i])
		i++
	}
	return nil
}

func expandCmdPercent(text string, i int, ctx TokenInput, allowedPercent string, allowTunnel bool, optionName string, baseErr, percentErr error) (string, error) {
	if i+1 >= len(text) || strings.IndexByte(allowedPercent, text[i+1]) < 0 {
		return "", domi18n.WrapS(baseErr, percentErr, domi18n.KeyOptionTemplateInvalid, domi18n.Str("option", optionName))
	}
	val, err := ResolvePercentToken(text[i+1], ctx, false, allowTunnel, percentErr)
	if err != nil {
		return "", domi18n.WrapSentinel(baseErr, err)
	}
	if HasForbiddenControlChar(val) {
		return "", domi18n.WrapSentinel(baseErr, domi18n.EF(percentErr, domi18n.KeyCommonInvalidTextChars, domi18n.Str("field", "token_context")))
	}
	return val, nil
}

func expandCmdEnvVar(text string, i int, lookupEnv func(string) (string, bool), optionName string, baseErr error) (string, int, error) {
	if i+1 >= len(text) {
		return "$", i + 1, nil
	}
	if text[i+1] == '{' {
		relEnd := strings.IndexByte(text[i+2:], '}')
		if relEnd <= 0 {
			return "", 0, domi18n.EF(baseErr, domi18n.KeyOptionTemplateInvalid, domi18n.Str("option", optionName))
		}
		name := text[i+2 : i+2+relEnd]
		if !IsValidEnvName(name) {
			return "", 0, domi18n.EF(baseErr, domi18n.KeyOptionTemplateInvalid, domi18n.Str("option", optionName))
		}
		val, err := lookupSanitizedEnv(name, lookupEnv, optionName, baseErr)
		return val, i + 3 + relEnd, err
	}
	if !isEnvNameStart(text[i+1]) {
		return "$", i + 1, nil
	}
	end := i + 2
	for end < len(text) && (IsASCIIAlphaNum(text[end]) || text[end] == '_') {
		end++
	}
	name := text[i+1 : end]
	val, err := lookupSanitizedEnv(name, lookupEnv, optionName, baseErr)
	return val, end, err
}

func isEnvNameStart(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
}

func lookupSanitizedEnv(name string, lookupEnv func(string) (string, bool), optionName string, baseErr error) (string, error) {
	if lookupEnv == nil {
		return "", nil
	}
	val, ok := lookupEnv(name)
	if !ok {
		return "", nil
	}
	if HasForbiddenControlChar(val) {
		return "", domi18n.EF(baseErr, domi18n.KeyCommonInvalidTextChars, domi18n.Str("field", optionName))
	}
	return val, nil
}
