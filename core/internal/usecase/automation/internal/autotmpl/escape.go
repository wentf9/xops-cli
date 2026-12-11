package autotmpl

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

func evalStringArgs(args []any) string {
	if len(args) == 1 {
		if str, ok := args[0].(string); ok {
			return str
		}
	}
	printed := make([]any, len(args))
	for i, arg := range args {
		printed[i] = printableValue(arg)
	}
	return fmt.Sprint(printed...)
}

func htmlEscapeString(s string) string {
	if !strings.ContainsAny(s, "'\"&<>\x00") {
		return s
	}
	var b strings.Builder
	last := 0
	for i := range len(s) {
		esc := htmlEscapeByte(s[i])
		if esc == "" {
			continue
		}
		b.WriteString(s[last:i])
		b.WriteString(esc)
		last = i + 1
	}
	b.WriteString(s[last:])
	return b.String()
}

func htmlEscapeByte(c byte) string {
	switch c {
	case '\x00':
		return "\uFFFD"
	case '"':
		return "&#34;"
	case '\'':
		return "&#39;"
	case '&':
		return "&amp;"
	case '<':
		return "&lt;"
	case '>':
		return "&gt;"
	default:
		return ""
	}
}

func jsIsSpecial(r rune) bool {
	switch r {
	case '\\', '\'', '"', '<', '>', '&', '=':
		return true
	}
	return r < ' ' || utf8.RuneSelf <= r
}

func jsEscapeString(s string) string {
	if strings.IndexFunc(s, jsIsSpecial) < 0 {
		return s
	}
	var b strings.Builder
	last := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !jsIsSpecial(rune(c)) {
			continue
		}
		b.WriteString(s[last:i])
		if c < utf8.RuneSelf {
			writeJSASCII(&b, c)
		} else {
			r, size := utf8.DecodeRuneInString(s[i:])
			if unicode.IsPrint(r) {
				b.WriteString(s[i : i+size])
			} else {
				fmt.Fprintf(&b, "\\u%04X", r)
			}
			i += size - 1
		}
		last = i + 1
	}
	b.WriteString(s[last:])
	return b.String()
}

func writeJSASCII(b *strings.Builder, c byte) {
	const hexDigits = "0123456789ABCDEF"
	switch c {
	case '\\':
		b.WriteString(`\\`)
	case '\'':
		b.WriteString(`\'`)
	case '"':
		b.WriteString(`\"`)
	case '<':
		b.WriteString(`\u003C`)
	case '>':
		b.WriteString(`\u003E`)
	case '&':
		b.WriteString(`\u0026`)
	case '=':
		b.WriteString(`\u003D`)
	default:
		b.WriteString(`\u00`)
		b.WriteByte(hexDigits[c>>4])
		b.WriteByte(hexDigits[c&0x0f])
	}
}
