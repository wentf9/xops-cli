package option

import (
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

type commandSegmentKind uint8

const (
	segmentUnquoted commandSegmentKind = iota
	segmentDoubleQuoted
	segmentSingleQuoted
	segmentEscaped
)

type commandSegment struct {
	kind commandSegmentKind
	text string
}

type commandToken struct {
	segments    []commandSegment
	rawUnquoted bool
}

func tokenizeCommand(raw, optionName string, rejectShellMeta bool, baseErr error) ([]commandToken, error) {
	if hasForbiddenControlChar(raw) {
		return nil, domi18n.EF(baseErr, domi18n.KeyCommonInvalidTextChars, domi18n.Str("field", optionName))
	}
	if len(raw) > maxCmdLen {
		return nil, domi18n.EF(baseErr, domi18n.KeyCommonSizeLimit, domi18n.Str("kind", optionName), domi18n.Int("size", len(raw)), domi18n.Int("limit", maxCmdLen))
	}
	var tokens []commandToken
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

func splitCommandTemplate(raw, optionName string, baseErr error) ([]commandToken, error) {
	tokens, err := tokenizeCommand(raw, optionName, true, baseErr)
	if err != nil {
		return nil, err
	}
	tokens, err = finalizeCommandTokens(tokens, optionName, baseErr)
	if err != nil {
		return nil, err
	}
	if err := validateCommandTokensEnvSyntax(tokens, optionName, baseErr); err != nil {
		return nil, err
	}
	return tokens, nil
}

func validateCommandTokensEnvSyntax(tokens []commandToken, optionName string, baseErr error) error {
	for _, tok := range tokens {
		for _, seg := range tok.segments {
			if seg.kind != segmentUnquoted && seg.kind != segmentDoubleQuoted {
				continue
			}
			if !hasValidBraceEnvSyntax(seg.text) {
				return domi18n.EF(baseErr, domi18n.KeyOptionTemplateInvalid, domi18n.Str("option", optionName))
			}
		}
	}
	return nil
}

func hasValidBraceEnvSyntax(text string) bool {
	for i := 0; i < len(text); {
		if text[i] == '%' && i+1 < len(text) {
			i += 2
			continue
		}
		if text[i] == '$' && i+1 < len(text) && text[i+1] == '{' {
			relEnd := strings.IndexByte(text[i+2:], '}')
			if relEnd <= 0 || !isValidEnvName(text[i+2:i+2+relEnd]) {
				return false
			}
			i += 3 + relEnd
			continue
		}
		i++
	}
	return true
}

func finalizeCommandTokens(tokens []commandToken, optionName string, baseErr error) ([]commandToken, error) {
	if len(tokens) > 1 && isRawUnquotedExec(tokens[0]) {
		tokens = tokens[1:]
	}
	if isEmptyLiteralCmdToken(tokens[0]) {
		return nil, domi18n.EF(baseErr, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", optionName))
	}
	return tokens, nil
}

func validateCommandTokenPercents(tok commandToken, allowedPercent string) bool {
	for _, seg := range tok.segments {
		if seg.kind == segmentEscaped {
			continue
		}
		if !hasValidTemplateTokens(seg.text, allowedPercent, false) {
			return false
		}
	}
	return true
}

func isRawUnquotedExec(tok commandToken) bool {
	return tok.rawUnquoted && len(tok.segments) == 1 &&
		tok.segments[0].kind == segmentUnquoted && tok.segments[0].text == "exec"
}

func isEmptyLiteralCmdToken(tok commandToken) bool {
	for _, seg := range tok.segments {
		if seg.text != "" {
			return false
		}
	}
	return true
}

type cmdTokenBuilder struct {
	segs        []commandSegment
	cur         strings.Builder
	rawUnquoted bool
}

func (b *cmdTokenBuilder) flush() {
	if b.cur.Len() > 0 {
		b.segs = append(b.segs, commandSegment{kind: segmentUnquoted, text: b.cur.String()})
		b.cur.Reset()
	}
}

func readCmdToken(raw string, start int, optionName string, rejectShellMeta bool, baseErr error) (commandToken, int, error) {
	tb := cmdTokenBuilder{rawUnquoted: true}
	i := start
	for i < len(raw) && raw[i] != ' ' && raw[i] != '\t' {
		if rejectShellMeta {
			if meta, bad := matchUnquotedShellMeta(raw, i); bad {
				return commandToken{}, 0, domi18n.EF(baseErr, domi18n.KeyOptionShellMetaForbidden, domi18n.Str("option", optionName), domi18n.BoundStr("token", meta))
			}
		}
		next, err := tb.step(raw, i, optionName, baseErr)
		if err != nil {
			return commandToken{}, 0, err
		}
		i = next
	}
	tb.flush()
	return commandToken{segments: tb.segs, rawUnquoted: tb.rawUnquoted}, i, nil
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
		b.segs = append(b.segs, commandSegment{kind: segmentSingleQuoted, text: seg})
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
		b.segs = append(b.segs, commandSegment{kind: segmentEscaped, text: string(raw[i+1])})
		return i + 2, nil
	}
	b.cur.WriteByte('\\')
	b.cur.WriteByte(raw[i+1])
	return i + 2, nil
}

// Preserves leading '\\' on unquoted Windows UNC/device paths (e.g. \\server\share, \\.\pipe\x) instead of collapsing it as an escape.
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

// Never backslash-escape '%' (OpenSSH uses '%%'; preserves C:\Users\%r) and escape '~' only at token start to avoid breaking Windows \~\ paths.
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

func scanCmdDoubleQuote(raw string, start int, optionName string, baseErr error) ([]commandSegment, int, error) {
	var segs []commandSegment
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			segs = append(segs, commandSegment{kind: segmentDoubleQuoted, text: cur.String()})
			cur.Reset()
		}
	}
	for i := start + 1; i < len(raw); {
		if raw[i] == '"' {
			flush()
			if len(segs) == 0 {
				segs = []commandSegment{{kind: segmentDoubleQuoted, text: ""}}
			}
			return segs, i + 1, nil
		}
		i = consumeDoubleQuoteChar(raw, i, flush, &segs, &cur)
	}
	return nil, 0, domi18n.EF(baseErr, domi18n.KeyOptionQuotedSyntax, domi18n.Str("option", optionName))
}

func consumeDoubleQuoteChar(raw string, i int, flush func(), segs *[]commandSegment, cur *strings.Builder) int {
	if raw[i] == '\\' && i+1 < len(raw) {
		switch raw[i+1] {
		case '"', '\\':
			cur.WriteByte(raw[i+1])
			return i + 2
		case '$':
			flush()
			*segs = append(*segs, commandSegment{kind: segmentEscaped, text: "$"})
			return i + 2
		}
	}
	cur.WriteByte(raw[i])
	return i + 1
}

func expandCommandTokens(
	tokens []commandToken,
	ctx TokenContext,
	allowedPercent string,
	allowTunnel bool,
	lookupEnv func(string) (string, bool),
	optionName string,
	baseErr, percentErr error,
) ([]string, error) {
	if len(tokens) == 0 {
		return nil, domi18n.EF(baseErr, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", optionName))
	}
	if err := validateTokenContext(ctx, percentErr); err != nil {
		return nil, domi18n.WrapSentinel(baseErr, err)
	}
	arg0Allowed := allowedPercent
	if allowTunnel {
		arg0Allowed = allowedPathPercentTokens
	}
	argv := make([]string, len(tokens))
	for i, tok := range tokens {
		tokAllowed, tokTunnel := allowedPercent, allowTunnel
		if i == 0 {
			tokAllowed, tokTunnel = arg0Allowed, false
		}
		expanded, err := expandSingleCommandToken(tok, ctx, tokAllowed, tokTunnel, lookupEnv, optionName, baseErr, percentErr)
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

func expandSingleCommandToken(
	tok commandToken,
	ctx TokenContext,
	allowedPercent string,
	allowTunnel bool,
	lookupEnv func(string) (string, bool),
	optionName string,
	baseErr, percentErr error,
) (string, error) {
	if len(tok.segments) == 0 {
		return "", nil
	}
	if len(tok.segments) == 1 && tok.segments[0].kind == segmentUnquoted && tok.segments[0].text == "~" {
		return requireHomeDir(ctx.HomeDir, baseErr, percentErr)
	}
	var b strings.Builder
	for idx, seg := range tok.segments {
		text, err := expandLeadingTilde(&b, idx, seg, ctx.HomeDir, baseErr, percentErr)
		if err != nil {
			return "", err
		}
		if err := expandCmdSegment(&b, seg.kind, text, ctx, allowedPercent, allowTunnel, lookupEnv, optionName, baseErr, percentErr); err != nil {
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

func expandLeadingTilde(b *strings.Builder, idx int, seg commandSegment, homeDir string, baseErr, percentErr error) (string, error) {
	text := seg.text
	if idx != 0 || seg.kind != segmentUnquoted || (!strings.HasPrefix(text, "~/") && !strings.HasPrefix(text, `~\`)) {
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

func expandCmdSegment(
	b *strings.Builder,
	kind commandSegmentKind,
	text string,
	ctx TokenContext,
	allowedPercent string,
	allowTunnel bool,
	lookupEnv func(string) (string, bool),
	optionName string,
	baseErr, percentErr error,
) error {
	if kind == segmentEscaped {
		b.WriteString(text)
		return nil
	}
	expandEnv := kind == segmentUnquoted || kind == segmentDoubleQuoted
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

func expandCmdPercent(text string, i int, ctx TokenContext, allowedPercent string, allowTunnel bool, optionName string, baseErr, percentErr error) (string, error) {
	if i+1 >= len(text) || strings.IndexByte(allowedPercent, text[i+1]) < 0 {
		return "", domi18n.WrapS(baseErr, percentErr, domi18n.KeyOptionTemplateInvalid, domi18n.Str("option", optionName))
	}
	val, err := resolvePercentToken(text[i+1], ctx, false, allowTunnel, percentErr)
	if err != nil {
		return "", domi18n.WrapSentinel(baseErr, err)
	}
	if hasForbiddenControlChar(val) {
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
		if !isValidEnvName(name) {
			return "", 0, domi18n.EF(baseErr, domi18n.KeyOptionTemplateInvalid, domi18n.Str("option", optionName))
		}
		val, err := lookupSanitizedEnv(name, lookupEnv, optionName, baseErr)
		return val, i + 3 + relEnd, err
	}
	if !isEnvNameStart(text[i+1]) {
		return "$", i + 1, nil
	}
	end := i + 2
	for end < len(text) && (isASCIIAlphaNum(text[end]) || text[end] == '_') {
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
	if hasForbiddenControlChar(val) {
		return "", domi18n.EF(baseErr, domi18n.KeyCommonInvalidTextChars, domi18n.Str("field", optionName))
	}
	return val, nil
}
