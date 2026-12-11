package protocol

import (
	"bytes"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"fmt"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/security"
)

const rawApprovalElicitSchema = `{
  "type": "object",
  "properties": {
    "confirm": {
      "type": "boolean",
      "title": "Approve operation",
      "description": "Check to authorize this exact operation scope.",
      "default": false
    },
    "comment": {
      "type": "string",
      "title": "Audit comment (optional)",
      "description": "Optional operator note recorded in audit.jsonl (max 256 chars).",
      "maxLength": 256
    }
  },
  "required": ["confirm"]
}`

type approvalElicitContentWire struct {
	Confirm algebraic.Option[bool] `json:"confirm"`
	Comment string                 `json:"comment,omitzero"`
}

func canonicalApprovalElicitSchema() (jsontext.Value, error) {
	val := jsontext.Value(rawApprovalElicitSchema)
	if err := val.Canonicalize(); err != nil {
		return nil, fmt.Errorf("failed to marshal MCP elicitation_schema: %w", err)
	}
	return val, nil
}

func parseClientElicitationCap(raw jsontext.Value) (formCap, urlCap bool, err error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return false, false, nil
	}
	if trimmed[0] != '{' {
		return false, false, fmt.Errorf("%w: capabilities is invalid", ErrInvalidParams)
	}
	var top map[string]jsontext.Value
	if err := jsonv2.Unmarshal(trimmed, &top); err != nil {
		return false, false, fmt.Errorf("%w: %w", ErrInvalidParams, err)
	}
	rawElicit, hasElicit := top["elicitation"]
	if !hasElicit {
		return false, false, nil
	}
	return parseElicitationObject(rawElicit)
}

func parseElicitationObject(raw jsontext.Value) (bool, bool, error) {
	et := bytes.TrimSpace(raw)
	if len(et) == 0 || bytes.Equal(et, []byte("null")) {
		return false, false, nil
	}
	if et[0] != '{' {
		return false, false, fmt.Errorf("%w: capabilities.elicitation is invalid", ErrInvalidParams)
	}
	var obj map[string]jsontext.Value
	if err := jsonv2.Unmarshal(et, &obj); err != nil {
		return false, false, fmt.Errorf("%w: %w", ErrInvalidParams, err)
	}
	if len(obj) == 0 {
		// MCP 2025-06-18/2025-11-25 兼容规则：空对象 {} 等价声明支持 Form 模式。
		return true, false, nil
	}
	hasForm, err := parseOptionalObjectSubkey(obj, "form", "capabilities.elicitation.form")
	if err != nil {
		return false, false, err
	}
	hasURL, err := parseOptionalObjectSubkey(obj, "url", "capabilities.elicitation.url")
	if err != nil {
		return false, false, err
	}
	return hasForm, hasURL, nil
}

func parseOptionalObjectSubkey(obj map[string]jsontext.Value, key, fieldPath string) (bool, error) {
	val, exists := obj[key]
	if !exists {
		return false, nil
	}
	vt := bytes.TrimSpace(val)
	if len(vt) == 0 || bytes.Equal(vt, []byte("null")) {
		return false, nil
	}
	if vt[0] != '{' {
		return false, fmt.Errorf("%w: %s is invalid", ErrInvalidParams, fieldPath)
	}
	var sub map[string]jsontext.Value
	if err := jsonv2.Unmarshal(vt, &sub); err != nil {
		return false, fmt.Errorf("%w: %w", ErrInvalidParams, err)
	}
	return true, nil
}

func sanitizeAndBoundElicitMessage(raw string, maxBytes int) (string, error) {
	if !hasVisibleText(raw) {
		return "", fmt.Errorf("%w: message must not be empty", ErrElicitationInvalid)
	}
	lines := strings.Split(raw, "\n")
	for i, line := range lines {
		lines[i] = security.SanitizePromptText(line)
	}
	clean := strings.TrimSpace(strings.Join(lines, "\n"))
	if clean == "" {
		return "", fmt.Errorf("%w: message must not be empty", ErrElicitationInvalid)
	}
	if len(clean) > maxBytes {
		return "", fmt.Errorf("%w: message size %d exceeds limit %d", ErrElicitationInvalid, len(clean), maxBytes)
	}
	return clean, nil
}

func hasVisibleText(raw string) bool {
	for i := 0; i < len(raw); {
		r, size := utf8.DecodeRuneInString(raw[i:])
		if r == utf8.RuneError && size == 1 {
			i++
			continue
		}
		if !unicode.IsSpace(r) && !unicode.IsControl(r) && !unicode.Is(unicode.Cf, r) && r != '\u2028' && r != '\u2029' {
			return true
		}
		i += size
	}
	return false
}

func decodeAcceptElicitContent(raw jsontext.Value, maxComment int) (bool, string, error) {
	ct := bytes.TrimSpace(raw)
	if len(ct) == 0 || ct[0] != '{' {
		return false, "", fmt.Errorf("%w: content is invalid", ErrElicitationInvalid)
	}
	var content approvalElicitContentWire
	if err := jsonv2.Unmarshal(ct, &content, jsonv2.RejectUnknownMembers(true)); err != nil {
		return false, "", fmt.Errorf("%w: %w", ErrElicitationInvalid, err)
	}
	confirm, hasConfirm := content.Confirm.Get()
	if !hasConfirm {
		return false, "", fmt.Errorf("%w: missing required field confirm", ErrElicitationInvalid)
	}
	if len(content.Comment) > maxComment {
		return false, "", fmt.Errorf("%w: comment size %d exceeds limit %d", ErrElicitationInvalid, len(content.Comment), maxComment)
	}
	cleanComment := strings.TrimSpace(security.SanitizePromptText(content.Comment))
	if len(cleanComment) > maxComment {
		return false, "", fmt.Errorf("%w: comment size %d exceeds limit %d", ErrElicitationInvalid, len(cleanComment), maxComment)
	}
	return confirm, cleanComment, nil
}

func formatSanitizedRPCError(code int, msg string, maxBytes int) string {
	prefix := "code=" + strconv.Itoa(code)
	cleanMsg := strings.TrimSpace(security.SanitizePromptText(msg))
	if cleanMsg == "" {
		return prefix
	}
	return security.TruncateUTF8Bytes(strings.ToValidUTF8(prefix+": "+cleanMsg, "\uFFFD"), maxBytes)
}
