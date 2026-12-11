package textalg

import (
	"slices"
	"strings"
	"unicode/utf8"
)

const (
	MaxMessageIDBytes = 128
	MaxParamKeyBytes  = 64
	MaxTemplateBytes  = 8192
)

type TemplateErr uint8

const (
	TemplateErrNone      TemplateErr = 0
	TemplateErrInvalid   TemplateErr = 1
	TemplateErrUnclosed  TemplateErr = 2
	TemplateErrUnescaped TemplateErr = 3
	TemplateErrBadKey    TemplateErr = 4
)

func IsValidMessageID(s string) bool {
	if len(s) == 0 || len(s) > MaxMessageIDBytes || s[0] < 'a' || s[0] > 'z' || s[len(s)-1] == '.' {
		return false
	}
	prevDot := false
	for i := range len(s) {
		c := s[i]
		if c == '.' {
			if prevDot {
				return false
			}
			prevDot = true
			continue
		}
		prevDot = false
		isAllowed := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_'
		if !isAllowed {
			return false
		}
	}
	return true
}

func IsValidParamKey(k string) bool {
	if len(k) == 0 || len(k) > MaxParamKeyBytes {
		return false
	}
	for i := range len(k) {
		c := k[i]
		isBase := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
		isSep := i > 0 && (c == '.' || c == '-')
		if !isBase && !isSep {
			return false
		}
	}
	return true
}

func BoundDisplayText(raw string, maxBytes int) string {
	if maxBytes <= 0 || raw == "" {
		return ""
	}
	if !utf8.ValidString(raw) {
		raw = strings.ToValidUTF8(raw, "\uFFFD")
	}
	if len(raw) <= maxBytes {
		return raw
	}
	end := 0
	for end < len(raw) {
		_, size := utf8.DecodeRuneInString(raw[end:])
		if end+size > maxBytes {
			break
		}
		end += size
	}
	return raw[:end]
}

func SanitizeTemplate(tmpl string) string {
	if len(tmpl) > MaxTemplateBytes || !utf8.ValidString(tmpl) {
		return BoundDisplayText(tmpl, MaxTemplateBytes)
	}
	return tmpl
}

func BoundNonBlankText(raw string, maxBytes int) (string, bool) {
	if strings.TrimSpace(raw) == "" {
		return "", false
	}
	bounded := BoundDisplayText(raw, maxBytes)
	if strings.TrimSpace(bounded) == "" {
		return "", false
	}
	return bounded, true
}

func FormatTemplate(tmpl string, resolve func(string) (string, bool)) string {
	if !strings.ContainsAny(tmpl, "{}") {
		return tmpl
	}
	var b strings.Builder
	b.Grow(len(tmpl))
	for i := 0; i < len(tmpl); {
		switch tmpl[i] {
		case '{':
			if i+1 < len(tmpl) && tmpl[i+1] == '{' {
				b.WriteByte('{')
				i += 2
				continue
			}
			rep, next, ok := consumeFormatPlaceholder(tmpl, i, resolve)
			if ok {
				b.WriteString(rep)
				i = next
				continue
			}
			b.WriteByte('{')
			i++
		case '}':
			if i+1 < len(tmpl) && tmpl[i+1] == '}' {
				b.WriteByte('}')
				i += 2
				continue
			}
			b.WriteByte('}')
			i++
		default:
			b.WriteByte(tmpl[i])
			i++
		}
	}
	return b.String()
}

func HasMissingPlaceholder(tmpl string, hasKey func(string) bool) bool {
	if !strings.ContainsRune(tmpl, '{') {
		return false
	}
	for i := 0; i < len(tmpl); {
		if tmpl[i] != '{' {
			i++
			continue
		}
		if i+1 < len(tmpl) && tmpl[i+1] == '{' {
			i += 2
			continue
		}
		if key, next, ok := matchFormatPlaceholder(tmpl, i); ok {
			if hasKey == nil || !hasKey(key) {
				return true
			}
			i = next
			continue
		}
		i++
	}
	return false
}

func CollectFormatPlaceholderKeys(tmpl string) []string {
	if !strings.ContainsRune(tmpl, '{') {
		return nil
	}
	var keys []string
	var seen map[string]struct{}
	for i := 0; i < len(tmpl); {
		if tmpl[i] != '{' {
			i++
			continue
		}
		if i+1 < len(tmpl) && tmpl[i+1] == '{' {
			i += 2
			continue
		}
		key, next, ok := matchFormatPlaceholder(tmpl, i)
		if !ok {
			i++
			continue
		}
		if seen == nil {
			seen = make(map[string]struct{})
		}
		if _, dup := seen[key]; !dup {
			seen[key] = struct{}{}
			keys = append(keys, key)
		}
		i = next
	}
	return keys
}

func ParsePlaceholderKeys(tmpl string) ([]string, TemplateErr, string) {
	if len(tmpl) > MaxTemplateBytes || !utf8.ValidString(tmpl) {
		return nil, TemplateErrInvalid, ""
	}
	var keys []string
	for i := 0; i < len(tmpl); {
		key, next, hasKey, errKind, badKey := stepParsePlaceholder(tmpl, i)
		if errKind != TemplateErrNone {
			return nil, errKind, badKey
		}
		if hasKey {
			keys = append(keys, key)
		}
		i = next
	}
	slices.Sort(keys)
	return slices.Compact(keys), TemplateErrNone, ""
}

func consumeFormatPlaceholder(tmpl string, start int, resolve func(string) (string, bool)) (string, int, bool) {
	key, next, ok := matchFormatPlaceholder(tmpl, start)
	if !ok {
		return "", 0, false
	}
	if resolve != nil {
		if val, found := resolve(key); found {
			return val, next, true
		}
	}
	return tmpl[start:next], next, true
}

func matchFormatPlaceholder(tmpl string, start int) (string, int, bool) {
	end := findPlaceholderEnd(tmpl, start+1)
	if end < 0 {
		return "", 0, false
	}
	key := tmpl[start+1 : end]
	if !IsValidParamKey(key) {
		return "", 0, false
	}
	return key, end + 1, true
}

func findPlaceholderEnd(tmpl string, from int) int {
	for j := from; j < len(tmpl); j++ {
		if tmpl[j] == '{' {
			return -1
		}
		if tmpl[j] == '}' {
			return j
		}
	}
	return -1
}

func stepParsePlaceholder(tmpl string, i int) (string, int, bool, TemplateErr, string) {
	switch tmpl[i] {
	case '{':
		if i+1 < len(tmpl) && tmpl[i+1] == '{' {
			return "", i + 2, false, TemplateErrNone, ""
		}
		key, next, errKind, badKey := parseStrictPlaceholderKey(tmpl, i)
		return key, next, errKind == TemplateErrNone, errKind, badKey
	case '}':
		if i+1 < len(tmpl) && tmpl[i+1] == '}' {
			return "", i + 2, false, TemplateErrNone, ""
		}
		return "", 0, false, TemplateErrUnescaped, ""
	default:
		return "", i + 1, false, TemplateErrNone, ""
	}
}

func parseStrictPlaceholderKey(tmpl string, start int) (string, int, TemplateErr, string) {
	end := findPlaceholderEnd(tmpl, start+1)
	if end < 0 {
		return "", 0, TemplateErrUnclosed, ""
	}
	key := tmpl[start+1 : end]
	if !IsValidParamKey(key) {
		return "", 0, TemplateErrBadKey, key
	}
	return key, end + 1, TemplateErrNone, ""
}
