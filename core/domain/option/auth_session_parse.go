package option

import (
	"slices"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

const (
	maxSessionEnvVars       = 128
	maxSessionEnvEntryBytes = 32 * 1024
)

type envAssignmentData struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

func parseIdentityAgentRaw(raw string, baseErr, percentErr error) (IdentityAgentKind, string, error) {
	t := strings.TrimSpace(raw)
	if hasForbiddenControlChar(raw) || t == "" || len(raw) > maxTokenLen {
		return IdentityAgentUnset, "", domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "identity_agent"), domi18n.BoundStr("value", raw))
	}
	if isNoneKeyword(t) {
		return IdentityAgentDisabled, "none", nil
	}
	if t == "SSH_AUTH_SOCK" {
		return IdentityAgentSSHAuthSock, "SSH_AUTH_SOCK", nil
	}
	if strings.HasPrefix(t, "$") && !strings.HasPrefix(t, "${") {
		if !isValidEnvName(t[1:]) {
			return IdentityAgentUnset, "", domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "identity_agent"), domi18n.BoundStr("value", raw))
		}
		return IdentityAgentEnvVar, t, nil
	}
	if err := validateTemplateTokens(t, allowedPathPercentTokens, true, percentErr); err != nil {
		return IdentityAgentUnset, "", domi18n.WrapS(baseErr, err, domi18n.KeyOptionTemplateInvalid, domi18n.Str("option", "IdentityAgent"))
	}
	return IdentityAgentPath, t, nil
}

func parseForwardAgentRaw(raw string, baseErr, percentErr error) (ForwardAgentKind, string, error) {
	t := strings.TrimSpace(raw)
	if hasForbiddenControlChar(raw) || t == "" || len(raw) > maxTokenLen || isNoneKeyword(t) {
		return ForwardAgentUnset, "", domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "forward_agent"), domi18n.BoundStr("value", raw))
	}
	switch strings.ToLower(t) {
	case "no", "false":
		return ForwardAgentDisabled, "no", nil
	case "yes", "true":
		return ForwardAgentDefault, "yes", nil
	}
	if strings.HasPrefix(t, "$") && !strings.HasPrefix(t, "${") {
		if !isValidEnvName(t[1:]) {
			return ForwardAgentUnset, "", domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "forward_agent"), domi18n.BoundStr("value", raw))
		}
		return ForwardAgentCustomPath, t, nil
	}
	if err := validateTemplateTokens(t, allowedPathPercentTokens, true, percentErr); err != nil {
		return ForwardAgentUnset, "", domi18n.WrapS(baseErr, err, domi18n.KeyOptionTemplateInvalid, domi18n.Str("option", "ForwardAgent"))
	}
	return ForwardAgentCustomPath, t, nil
}

func parsePreferredAuthsRaw(raw string, baseErr error) ([]string, error) {
	t := strings.TrimSpace(raw)
	if hasForbiddenControlChar(raw) || t == "" {
		return nil, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "preferred_authentications"), domi18n.BoundStr("value", raw))
	}
	var items []string
	for part := range strings.SplitSeq(t, ",") {
		items = append(items, strings.TrimSpace(part))
	}
	return validatePreferredAuthSlice(items, baseErr)
}

func validatePreferredAuthSlice(in []string, baseErr error) ([]string, error) {
	if len(in) == 0 {
		return nil, domi18n.EF(baseErr, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "preferred_authentications"))
	}
	out := make([]string, 0, len(in))
	for _, raw := range in {
		if hasForbiddenControlChar(raw) {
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

func parseEscapeCharRaw(raw string, baseErr error) (EscapeCharKind, byte, string, error) {
	t := strings.TrimSpace(raw)
	if hasForbiddenControlChar(raw) || t == "" {
		return EscapeCharUnset, 0, "", domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "escape_char"), domi18n.BoundStr("value", raw))
	}
	if isNoneKeyword(t) {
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

func parseRemoteCommandRaw(raw string, baseErr, percentErr error) (RemoteCommandKind, string, error) {
	t := strings.TrimSpace(raw)
	if hasForbiddenControlChar(raw) || t == "" || len(t) > maxCmdLen {
		return RemoteCommandUnset, "", domi18n.EF(baseErr, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "remote_command"))
	}
	if isNoneKeyword(t) {
		return RemoteCommandDisabled, "none", nil
	}
	if err := validateTemplateTokens(t, allowedPathPercentTokens, false, percentErr); err != nil {
		return RemoteCommandUnset, "", domi18n.WrapS(baseErr, err, domi18n.KeyOptionTemplateInvalid, domi18n.Str("option", "RemoteCommand"))
	}
	return RemoteCommandSet, t, nil
}

func validateEnvAssignment(name, value string, baseErr error) error {
	if !isValidEnvName(name) {
		return domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "set_env"), domi18n.BoundStr("value", name))
	}
	if hasForbiddenControlChar(value) {
		return domi18n.EF(baseErr, domi18n.KeyCommonInvalidTextChars, domi18n.Str("field", "set_env"))
	}
	if len(name)+1+len(value) > maxSessionEnvEntryBytes {
		return domi18n.EF(baseErr, domi18n.KeyCommonSizeLimit, domi18n.Str("kind", "set_env"), domi18n.Int("size", len(name)+1+len(value)), domi18n.Int("limit", maxSessionEnvEntryBytes))
	}
	return nil
}

func parseEnvSetTokensRaw(tokens []string, baseErr error) ([]envAssignmentData, error) {
	if len(tokens) == 0 {
		return nil, domi18n.EF(baseErr, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "set_env"))
	}
	pairs := make([]envAssignmentData, 0, len(tokens))
	for _, tok := range tokens {
		name, val, hasEq := strings.Cut(tok, "=")
		if !hasEq {
			return nil, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "set_env"), domi18n.BoundStr("value", tok))
		}
		pairs = append(pairs, envAssignmentData{Name: name, Value: val})
	}
	return validateEnvSetPairs(pairs, baseErr)
}

func parseEnvSetRaw(raw string, baseErr error) ([]envAssignmentData, error) {
	t := strings.TrimSpace(raw)
	if hasForbiddenControlChar(raw) || t == "" {
		return nil, domi18n.EF(baseErr, domi18n.KeyCommonInvalidTextChars, domi18n.Str("field", "set_env"))
	}
	toks, err := splitQuotedTokens(t, "SetEnv", baseErr)
	if err != nil {
		return nil, err
	}
	return parseEnvSetTokensRaw(toks, baseErr)
}

func envAssignmentMap(pairs []envAssignmentData) map[string]string {
	if len(pairs) == 0 {
		return nil
	}
	out := make(map[string]string, len(pairs))
	for _, p := range pairs {
		out[p.Name] = p.Value
	}
	return out
}

func allEnvAssignmentsValid(pairs []envAssignmentData) bool {
	seen := make(map[string]bool, len(pairs))
	for _, p := range pairs {
		if !isValidEnvName(p.Name) || hasForbiddenControlChar(p.Value) ||
			len(p.Name)+1+len(p.Value) > maxSessionEnvEntryBytes || seen[p.Name] {
			return false
		}
		seen[p.Name] = true
	}
	return len(pairs) <= maxSessionEnvVars
}

func validateEnvSetPairs(pairs []envAssignmentData, baseErr error) ([]envAssignmentData, error) {
	if len(pairs) == 0 {
		return nil, nil
	}
	out := make([]envAssignmentData, 0, len(pairs))
	seen := make(map[string]bool, len(pairs))
	for _, p := range pairs {
		if err := validateEnvAssignment(p.Name, p.Value, baseErr); err != nil {
			return nil, err
		}
		if seen[p.Name] {
			continue
		}
		seen[p.Name] = true
		if len(out) >= maxSessionEnvVars {
			return nil, domi18n.EF(baseErr, domi18n.KeyCommonCountLimit, domi18n.Str("kind", "set_env"), domi18n.Int("count", len(out)+1), domi18n.Int("limit", maxSessionEnvVars))
		}
		out = append(out, p)
	}
	return out, nil
}
