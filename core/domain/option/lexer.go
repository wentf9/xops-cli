package option

import (
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

func splitDirectiveKV(t string, baseErr error) (key, val string, err error) {
	i := strings.IndexFunc(t, func(r rune) bool { return r > 127 || (!isASCIIAlphaNum(byte(r)) && r != '_') })
	if i <= 0 {
		return "", "", domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "directive"), domi18n.BoundStr("value", t))
	}
	key, rest := t[:i], t[i:]
	switch rest[0] {
	case '=':
		val = strings.TrimSpace(rest[1:])
	case ' ', '\t':
		val = strings.TrimSpace(strings.TrimPrefix(strings.TrimLeft(rest, " \t"), "="))
	default:
		return "", "", domi18n.EF(baseErr, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "separator"))
	}
	if val == "" {
		return "", "", domi18n.EF(baseErr, domi18n.KeyCommonFieldEmpty, domi18n.BoundStr("field", key))
	}
	return key, val, nil
}

func parseDirectiveValues(raw string, spec OptionSpec, baseErr error) ([]string, string, error) {
	if spec.WholeLineCommand {
		cmd, err := parseWholeLineCommand(raw, spec.OpenSSHName, baseErr)
		return []string{cmd}, cmd, err
	}
	switch spec.Key {
	case KeySendEnv, KeySetEnv, KeyUserKnownHostsFile, KeyGlobalKnownHostsFile:
		tokens, err := splitQuotedTokens(raw, spec.OpenSSHName, baseErr)
		if err != nil || len(tokens) == 0 {
			return nil, "", domi18n.EF(baseErr, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", string(spec.Key)))
		}
		return tokens, strings.Join(tokens, " "), nil
	case KeyLocalForward, KeyRemoteForward, KeyDynamicForward:
		if _, err := splitQuotedTokens(raw, spec.OpenSSHName, baseErr); err != nil {
			return nil, "", err
		}
		return []string{raw}, raw, nil
	default:
		v, err := unquoteSingleValue(raw, spec.OpenSSHName, baseErr)
		return []string{v}, v, err
	}
}

func parseWholeLineCommand(raw, name string, baseErr error) (string, error) {
	tokens, err := tokenizeCommand(raw, name, false, baseErr)
	if err != nil {
		return "", err
	}
	if isEmptyLiteralCmdToken(tokens[0]) {
		return "", domi18n.EF(baseErr, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", name))
	}
	return raw, nil
}

func unquoteSingleValue(raw, name string, baseErr error) (string, error) {
	if raw[0] != '"' && raw[0] != '\'' {
		if strings.ContainsAny(raw, " \t\"'") {
			return "", domi18n.EF(baseErr, domi18n.KeyOptionQuotedSyntax, domi18n.Str("option", name))
		}
		return raw, nil
	}
	if seg, next, err := scanQuotedSpan(raw, 0, name, baseErr); err == nil && next == len(raw) && seg != "" {
		return seg, nil
	}
	return "", domi18n.EF(baseErr, domi18n.KeyOptionQuotedSyntax, domi18n.Str("option", name))
}

func splitQuotedTokens(raw, name string, baseErr error) ([]string, error) {
	var tokens []string
	for i := 0; i < len(raw); {
		if raw[i] == ' ' || raw[i] == '\t' {
			i++
			continue
		}
		tok, next, err := readNextQuotedToken(raw, i, name, baseErr)
		if err != nil {
			return nil, err
		}
		tokens, i = append(tokens, tok), next
	}
	return tokens, nil
}

func readNextQuotedToken(raw string, i int, name string, baseErr error) (string, int, error) {
	var b strings.Builder
	for i < len(raw) && raw[i] != ' ' && raw[i] != '\t' {
		if raw[i] == '"' || raw[i] == '\'' {
			seg, next, err := scanQuotedSpan(raw, i, name, baseErr)
			if err != nil {
				return "", 0, err
			}
			b.WriteString(seg)
			i = next
			continue
		}
		b.WriteByte(raw[i])
		i++
	}
	return b.String(), i, nil
}

func scanQuotedSpan(raw string, start int, name string, baseErr error) (string, int, error) {
	q := raw[start]
	var b strings.Builder
	for i := start + 1; i < len(raw); i++ {
		if q == '"' && raw[i] == '\\' && i+1 < len(raw) && (raw[i+1] == '"' || raw[i+1] == '\\') {
			i++
			b.WriteByte(raw[i])
			continue
		}
		if raw[i] == q {
			return b.String(), i + 1, nil
		}
		b.WriteByte(raw[i])
	}
	return "", 0, domi18n.EF(baseErr, domi18n.KeyOptionQuotedSyntax, domi18n.Str("option", name))
}
