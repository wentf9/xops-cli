package optparse

import (
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

// SplitDirectiveKV 按 OpenSSH ssh_config(5) 语法切分指令的键与值（支持空白或 '=' 分隔）。
func SplitDirectiveKV(t string, baseErr error) (key, val string, err error) {
	i := strings.IndexFunc(t, func(r rune) bool { return r > 127 || (!IsASCIIAlphaNum(byte(r)) && r != '_') })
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

// ParseDirectiveValues 依据选项元数据对指令值执行整行命令、转发原始串、多令牌或单值去引号解析。
func ParseDirectiveValues(raw string, spec SpecEntry, baseErr error) ([]string, string, error) {
	if spec.WholeLineCommand {
		cmd, err := ParseWholeLineCommand(raw, spec.OpenSSHName, baseErr)
		return []string{cmd}, cmd, err
	}
	switch spec.Key {
	case "send_env", "set_env", "user_known_hosts_file", "global_known_hosts_file":
		tokens, err := SplitQuotedTokens(raw, spec.OpenSSHName, baseErr)
		if err != nil || len(tokens) == 0 {
			return nil, "", domi18n.EF(baseErr, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", spec.Key))
		}
		return tokens, strings.Join(tokens, " "), nil
	case "local_forward", "remote_forward", "dynamic_forward":
		if _, err := SplitQuotedTokens(raw, spec.OpenSSHName, baseErr); err != nil {
			return nil, "", err
		}
		return []string{raw}, raw, nil
	default:
		v, err := UnquoteSingleValue(raw, spec.OpenSSHName, baseErr)
		return []string{v}, v, err
	}
}

// ParseWholeLineCommand 校验并提取整行命令指令值（如 ProxyCommand / LocalCommand），确保引号严格配对。
func ParseWholeLineCommand(raw, name string, baseErr error) (string, error) {
	if raw[0] != '"' && raw[0] != '\'' {
		_, err := SplitQuotedTokens(raw, name, baseErr)
		return raw, err
	}
	seg, next, err := scanQuotedSpan(raw, 0, name, baseErr)
	if err != nil || strings.TrimSpace(seg) == "" {
		return "", domi18n.EF(baseErr, domi18n.KeyOptionQuotedSyntax, domi18n.Str("option", name))
	}
	if next == len(raw) {
		return seg, nil
	}
	if raw[next] != ' ' && raw[next] != '\t' {
		return "", domi18n.EF(baseErr, domi18n.KeyOptionQuotedSyntax, domi18n.Str("option", name))
	}
	_, err = SplitQuotedTokens(raw[next:], name, baseErr)
	return raw, err
}

// UnquoteSingleValue 校验并去除单值选项的外层配对引号（禁止未加引号的空白或散落引号）。
func UnquoteSingleValue(raw, name string, baseErr error) (string, error) {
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

// SplitQuotedTokens 按空白切分多值选项令牌并支持单/双引号段落及双引号转义。
func SplitQuotedTokens(raw, name string, baseErr error) ([]string, error) {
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
