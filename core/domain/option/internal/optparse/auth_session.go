package optparse

import (
	"slices"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

const (
	// MaxSessionEnvVars 限制单条 SetEnv 指令携带的最大唯一环境变量数量。
	MaxSessionEnvVars = 128
	// MaxSessionEnvEntryBytes 限制单个 SetEnv KEY=VALUE 项的最大字节长度（32 KiB）。
	MaxSessionEnvEntryBytes = 32 * 1024
)

// EnvAssignmentData 表示经校验的单个 SetEnv KEY=VALUE 键值对（复用为 JSON/v2 wire 结构）。
type EnvAssignmentData struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// ParseIdentityAgentRaw 解析 IdentityAgent（none / SSH_AUTH_SOCK / $ENV / 路径或模板），返回 (kind, canonical, err)。
func ParseIdentityAgentRaw(raw string, baseErr, percentErr error) (uint8, string, error) {
	t := strings.TrimSpace(raw)
	if HasForbiddenControlChar(raw) || t == "" || len(raw) > MaxTokenLen {
		return IdentityAgentUnset, "", domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "identity_agent"), domi18n.BoundStr("value", raw))
	}
	if IsNoneKeyword(t) {
		return IdentityAgentDisabled, "none", nil
	}
	if t == "SSH_AUTH_SOCK" {
		return IdentityAgentSSHAuthSock, "SSH_AUTH_SOCK", nil
	}
	if strings.HasPrefix(t, "$") && !strings.HasPrefix(t, "${") {
		if !IsValidEnvName(t[1:]) {
			return IdentityAgentUnset, "", domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "identity_agent"), domi18n.BoundStr("value", raw))
		}
		return IdentityAgentEnvVar, t, nil
	}
	if err := ValidateTemplateTokens(t, AllowedPathPercentTokens, true, percentErr); err != nil {
		return IdentityAgentUnset, "", domi18n.WrapS(baseErr, err, domi18n.KeyOptionTemplateInvalid, domi18n.Str("option", "IdentityAgent"))
	}
	return IdentityAgentPath, t, nil
}

// ParseForwardAgentRaw 解析 OpenSSH ForwardAgent（no/false / yes/true / $ENV / 自定义路径模板），返回 (kind, canonical, err)。
// 拒绝控制字符、空串、保留字 "none"、非法环境变量名及非法模板占位符。
func ParseForwardAgentRaw(raw string, baseErr, percentErr error) (uint8, string, error) {
	t := strings.TrimSpace(raw)
	if HasForbiddenControlChar(raw) || t == "" || len(raw) > MaxTokenLen || IsNoneKeyword(t) {
		return ForwardAgentUnset, "", domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "forward_agent"), domi18n.BoundStr("value", raw))
	}
	switch strings.ToLower(t) {
	case "no", "false":
		return ForwardAgentDisabled, "no", nil
	case "yes", "true":
		return ForwardAgentDefault, "yes", nil
	}
	if strings.HasPrefix(t, "$") && !strings.HasPrefix(t, "${") {
		if !IsValidEnvName(t[1:]) {
			return ForwardAgentUnset, "", domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "forward_agent"), domi18n.BoundStr("value", raw))
		}
		return ForwardAgentCustomPath, t, nil
	}
	if err := ValidateTemplateTokens(t, AllowedPathPercentTokens, true, percentErr); err != nil {
		return ForwardAgentUnset, "", domi18n.WrapS(baseErr, err, domi18n.KeyOptionTemplateInvalid, domi18n.Str("option", "ForwardAgent"))
	}
	return ForwardAgentCustomPath, t, nil
}

// ParsePreferredAuthsRaw 解析逗号分隔的 PreferredAuthentications 有序认证方法列表（小写归一化并保序去重）。
func ParsePreferredAuthsRaw(raw string, baseErr error) ([]string, error) {
	t := strings.TrimSpace(raw)
	if HasForbiddenControlChar(raw) || t == "" {
		return nil, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "preferred_authentications"), domi18n.BoundStr("value", raw))
	}
	var items []string
	for part := range strings.SplitSeq(t, ",") {
		items = append(items, strings.TrimSpace(part))
	}
	return ValidatePreferredAuthSlice(items, baseErr)
}

// ValidatePreferredAuthSlice 校验并保序去重 PreferredAuthentications 认证方法切片。
func ValidatePreferredAuthSlice(in []string, baseErr error) ([]string, error) {
	if len(in) == 0 {
		return nil, domi18n.EF(baseErr, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "preferred_authentications"))
	}
	out := make([]string, 0, len(in))
	for _, raw := range in {
		if HasForbiddenControlChar(raw) {
			return nil, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "preferred_authentications"), domi18n.BoundStr("value", raw))
		}
		tok := strings.ToLower(strings.TrimSpace(raw))
		if !isRecognizedAuthMethod(tok) {
			return nil, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "preferred_authentications"), domi18n.BoundStr("value", raw))
		}
		if !slices.Contains(out, tok) {
			out = append(out, tok)
		}
	}
	return out, nil
}

func isRecognizedAuthMethod(m string) bool {
	switch m {
	case "publickey", "keyboard-interactive", "password", "gssapi-with-mic", "gssapi-keyex", "hostbased":
		return true
	default:
		return false
	}
}

// ParseEscapeCharRaw 解析 OpenSSH EscapeChar（none、单可打印 ASCII 字符或 ^@..^_ / ^a..^z 控制序列）。
func ParseEscapeCharRaw(raw string, baseErr error) (uint8, byte, string, error) {
	t := strings.TrimSpace(raw)
	if HasForbiddenControlChar(raw) || t == "" {
		return EscapeCharUnset, 0, "", domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "escape_char"), domi18n.BoundStr("value", raw))
	}
	if IsNoneKeyword(t) {
		return EscapeCharDisabled, 0, "none", nil
	}
	if len(t) == 1 && t[0] >= 0x21 && t[0] <= 0x7e {
		return EscapeCharByte, t[0], t, nil
	}
	if len(t) == 2 && t[0] == '^' {
		c := t[1]
		if c >= 'a' && c <= 'z' {
			c = c - 'a' + 'A'
		}
		if c >= '@' && c <= '_' {
			return EscapeCharByte, c & 0x1f, "^" + string(c), nil
		}
	}
	return EscapeCharUnset, 0, "", domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "escape_char"), domi18n.BoundStr("value", raw))
}

// ParseRemoteCommandRaw 校验并解析 RemoteCommand（"none" 禁用或合法 INV-D4 整行命令模板）。
func ParseRemoteCommandRaw(raw string, baseErr, percentErr error) (uint8, string, error) {
	t := strings.TrimSpace(raw)
	if HasForbiddenControlChar(raw) || t == "" || len(t) > MaxCmdLen {
		return RemoteCmdUnset, "", domi18n.EF(baseErr, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "remote_command"))
	}
	if IsNoneKeyword(t) {
		return RemoteCmdDisabled, "none", nil
	}
	if err := ValidateTemplateTokens(t, AllowedPathPercentTokens, false, percentErr); err != nil {
		return RemoteCmdUnset, "", domi18n.WrapS(baseErr, err, domi18n.KeyOptionTemplateInvalid, domi18n.Str("option", "RemoteCommand"))
	}
	return RemoteCmdSet, t, nil
}

// ValidateEnvAssignment 校验单个 SetEnv KEY=VALUE 项的名称、值字符集与字节上限。
func ValidateEnvAssignment(name, value string, baseErr error) error {
	if !IsValidEnvName(name) {
		return domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "set_env"), domi18n.BoundStr("value", name))
	}
	if HasForbiddenControlChar(value) {
		return domi18n.EF(baseErr, domi18n.KeyCommonInvalidTextChars, domi18n.Str("field", "set_env"))
	}
	if len(name)+1+len(value) > MaxSessionEnvEntryBytes {
		return domi18n.EF(baseErr, domi18n.KeyCommonSizeLimit, domi18n.Str("kind", "set_env"), domi18n.Int("size", len(name)+1+len(value)), domi18n.Int("limit", MaxSessionEnvEntryBytes))
	}
	return nil
}

// ParseEnvSetTokensRaw 解析单条 SetEnv 指令的一个或多个 KEY=VALUE 令牌（同名变量保留首次出现）。
func ParseEnvSetTokensRaw(tokens []string, baseErr error) ([]EnvAssignmentData, error) {
	if len(tokens) == 0 {
		return nil, domi18n.EF(baseErr, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "set_env"))
	}
	pairs := make([]EnvAssignmentData, 0, len(tokens))
	for _, tok := range tokens {
		name, val, hasEq := strings.Cut(tok, "=")
		if !hasEq {
			return nil, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "set_env"), domi18n.BoundStr("value", tok))
		}
		pairs = append(pairs, EnvAssignmentData{Name: name, Value: val})
	}
	return ValidateEnvSetPairs(pairs, baseErr)
}

// ParseEnvSetRaw 切分并解析单条 SetEnv 原始指令串（支持单双引号与同名首现胜出）。
func ParseEnvSetRaw(raw string, baseErr error) ([]EnvAssignmentData, error) {
	t := strings.TrimSpace(raw)
	if HasForbiddenControlChar(raw) || t == "" {
		return nil, domi18n.EF(baseErr, domi18n.KeyCommonInvalidTextChars, domi18n.Str("field", "set_env"))
	}
	toks, err := SplitQuotedTokens(t, "SetEnv", baseErr)
	if err != nil {
		return nil, err
	}
	return ParseEnvSetTokensRaw(toks, baseErr)
}

// EnvAssignmentMap 将 SetEnv 键值对切片投影为独立 map（空时返回 nil）。
func EnvAssignmentMap(pairs []EnvAssignmentData) map[string]string {
	if len(pairs) == 0 {
		return nil
	}
	out := make(map[string]string, len(pairs))
	for _, p := range pairs {
		out[p.Name] = p.Value
	}
	return out
}

// AllEnvAssignmentsValid 检查键值对列表全部有效且无重复键名。
func AllEnvAssignmentsValid(pairs []EnvAssignmentData) bool {
	seen := make(map[string]bool, len(pairs))
	for _, p := range pairs {
		if !IsValidEnvName(p.Name) || HasForbiddenControlChar(p.Value) ||
			len(p.Name)+1+len(p.Value) > MaxSessionEnvEntryBytes || seen[p.Name] {
			return false
		}
		seen[p.Name] = true
	}
	return len(pairs) <= MaxSessionEnvVars
}

// ValidateEnvSetPairs 校验并按首次出现顺序去重 SetEnv 键值对列表。
func ValidateEnvSetPairs(pairs []EnvAssignmentData, baseErr error) ([]EnvAssignmentData, error) {
	if len(pairs) == 0 {
		return nil, nil
	}
	out := make([]EnvAssignmentData, 0, len(pairs))
	seen := make(map[string]bool, len(pairs))
	for _, p := range pairs {
		if err := ValidateEnvAssignment(p.Name, p.Value, baseErr); err != nil {
			return nil, err
		}
		if seen[p.Name] {
			continue
		}
		seen[p.Name] = true
		if len(out) >= MaxSessionEnvVars {
			return nil, domi18n.EF(baseErr, domi18n.KeyCommonCountLimit, domi18n.Str("kind", "set_env"), domi18n.Int("count", len(out)+1), domi18n.Int("limit", MaxSessionEnvVars))
		}
		out = append(out, p)
	}
	return out, nil
}
