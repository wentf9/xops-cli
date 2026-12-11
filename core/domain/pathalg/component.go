package pathalg

import (
	"strings"
	"unicode"
	"unicode/utf8"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

// ValidateLocalComponent enforces cross-platform LocalPathFlavorWindows rules: rejects NTFS ADS ':', trailing dot/space (silently stripped on Windows),
// and DOS reserved stems (CON/PRN/AUX/NUL/CONIN$/CONOUT$/COM1-9/LPT1-9 and superscript COM¹-³/LPT¹-³).
func ValidateLocalComponent(name string) error {
	return ValidateLocalComponentFor(name, LocalPathFlavorWindows)
}

func ValidateLocalComponentFor(name string, flavor LocalPathFlavor) error {
	if !flavor.IsValid() {
		return domi18n.EF(ErrInvalidComponent, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "local_path_flavor"))
	}
	if name == "" {
		return domi18n.EF(ErrInvalidComponent, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "component"))
	}
	if len(name) > MaxComponentBytes {
		return domi18n.EF(ErrInvalidComponent, domi18n.KeyCommonSizeLimit, domi18n.Str("kind", "component"), domi18n.Int("size", len(name)), domi18n.Int("limit", MaxComponentBytes))
	}
	if name == "." || name == ".." {
		return domi18n.EF(ErrInvalidComponent, domi18n.KeyPathalgTraversalForbidden, domi18n.BoundStr("segment", name))
	}
	if !utf8.ValidString(name) {
		return domi18n.EF(ErrInvalidComponent, domi18n.KeyCommonInvalidUTF8)
	}
	if err := validateLocalComponentRunesFor(name, flavor); err != nil {
		return err
	}
	if flavor == LocalPathFlavorWindows {
		if strings.HasSuffix(name, ".") || strings.HasSuffix(name, " ") {
			return domi18n.EF(ErrInvalidComponent, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "component"), domi18n.BoundStr("value", name))
		}
		if isWindowsReservedDeviceStem(name) {
			return domi18n.EF(ErrInvalidComponent, domi18n.KeyPathalgReservedName, domi18n.BoundStr("value", name))
		}
	}
	return nil
}

func validateLocalComponentRunesFor(name string, flavor LocalPathFlavor) error {
	for _, r := range name {
		if isForbiddenPathRune(r) {
			return domi18n.EF(ErrInvalidComponent, domi18n.KeyCommonInvalidTextChars, domi18n.Str("field", "component"))
		}
		if r == '/' || r == '\\' || (flavor == LocalPathFlavorWindows && isForbiddenWindowsComponentRune(r)) {
			return domi18n.EF(ErrInvalidComponent, domi18n.KeyPathalgForbiddenChar, domi18n.BoundStr("value", name), domi18n.Str("char", string(r)))
		}
	}
	return nil
}

func isForbiddenWindowsComponentRune(r rune) bool {
	switch r {
	case ':', '*', '?', '"', '<', '>', '|':
		return true
	default:
		return false
	}
}

func isForbiddenPathRune(r rune) bool {
	if r == 0 || r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
		return true
	}
	if r == '\u2028' || r == '\u2029' {
		return true
	}
	return unicode.IsControl(r) || unicode.Is(unicode.Cf, r)
}

func hasForbiddenPathText(s string) bool {
	if !utf8.ValidString(s) {
		return true
	}
	for _, r := range s {
		if isForbiddenPathRune(r) {
			return true
		}
	}
	return false
}

func isWindowsReservedDeviceStem(name string) bool {
	stem := name
	if dot := strings.IndexByte(stem, '.'); dot >= 0 {
		stem = stem[:dot]
	}
	stem = strings.TrimRight(stem, " ")
	if len(stem) < 3 {
		return false
	}
	if len(stem) == 3 {
		return equalASCIIFold3(stem, "CON") ||
			equalASCIIFold3(stem, "PRN") ||
			equalASCIIFold3(stem, "AUX") ||
			equalASCIIFold3(stem, "NUL")
	}
	if strings.EqualFold(stem, "CONIN$") || strings.EqualFold(stem, "CONOUT$") {
		return true
	}
	prefix := stem[:3]
	if !equalASCIIFold3(prefix, "COM") && !equalASCIIFold3(prefix, "LPT") {
		return false
	}
	r, size := utf8.DecodeRuneInString(stem[3:])
	if size != len(stem[3:]) {
		return false
	}
	return (r >= '1' && r <= '9') || r == '\u00b9' || r == '\u00b2' || r == '\u00b3'
}

// Pure ASCII fold avoids non-ASCII Unicode folding false matches (e.g. Kelvin sign U+212A matching 'K').
func equalASCIIFold3(s, upper string) bool {
	if len(s) != 3 || len(upper) != 3 {
		return false
	}
	for i := range 3 {
		c := s[i]
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		if c != upper[i] {
			return false
		}
	}
	return true
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func toUpperASCII(b byte) byte {
	if b >= 'a' && b <= 'z' {
		return b - ('a' - 'A')
	}
	return b
}
