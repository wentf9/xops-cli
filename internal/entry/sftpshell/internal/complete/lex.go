package complete

import (
	"slices"
	"strings"
	"unicode"
)

type pathDomain uint8

const (
	domainNone pathDomain = iota
	domainRemote
	domainLocal
)

type cursorContext struct {
	tokenIndex    int
	tokenStart    int
	rawToken      string
	quoteChar     rune
	cmdName       string
	posArgsBefore int
	afterBang     bool
	inComment     bool
}

func scanCursorContext(runes []rune, cursor int) cursorContext {
	trimmedStart := 0
	for trimmedStart < cursor && unicode.IsSpace(runes[trimmedStart]) {
		trimmedStart++
	}
	if trimmedStart < cursor && runes[trimmedStart] == '!' {
		return scanTokens(runes[trimmedStart+1:], cursor-(trimmedStart+1), trimmedStart+1, true)
	}
	return scanTokens(runes, cursor, 0, false)
}

type tokenScanner struct {
	full           []rune
	limit          int
	tokens         []string
	cur            []rune
	tokStart       int
	inTok          bool
	tokSawQuote    bool
	inComment      bool
	quote          rune
	doubleStart    int
	doubleEscQuote bool
}

func scanTokens(full []rune, limit, baseOffset int, afterBang bool) cursorContext {
	sc := tokenScanner{full: full, limit: limit, tokStart: limit}
	for i := 0; i < sc.limit; i++ {
		next, stop := sc.step(i)
		if stop {
			break
		}
		i = next
	}
	return buildCursorContext(sc.tokens, sc.cur, sc.tokStart, baseOffset, sc.inTok, sc.inComment, sc.quote, afterBang)
}

func (sc *tokenScanner) step(i int) (int, bool) {
	r := sc.full[i]
	if sc.quote != 0 {
		return sc.stepQuoted(i, r), false
	}
	return sc.stepUnquoted(i, r)
}

func (sc *tokenScanner) stepQuoted(i int, r rune) int {
	sc.inTok = true
	if r == sc.quote {
		sc.quote = 0
		return i
	}
	if sc.quote == '"' && r == '\\' {
		return sc.stepDoubleQuoteBackslash(i)
	}
	sc.cur = append(sc.cur, r)
	return i
}

func (sc *tokenScanner) stepDoubleQuoteBackslash(i int) int {
	if i+1 >= sc.limit {
		sc.cur = append(sc.cur, '\\')
		return i
	}
	next := sc.full[i+1]
	if next == '\\' {
		sc.cur = append(sc.cur, '\\')
		return i + 1
	}
	if next == '"' {
		atBoundary := i+2 >= len(sc.full) || unicode.IsSpace(sc.full[i+2])
		if !sc.doubleEscQuote && atBoundary &&
			IsWindowsDoubleQuotedPathPrefix(sc.full[sc.doubleStart:i+1]) {
			sc.cur = append(sc.cur, '\\')
			sc.quote = 0
			return i + 1
		}
		sc.cur = append(sc.cur, '"')
		sc.doubleEscQuote = true
		return i + 1
	}
	sc.cur = append(sc.cur, '\\')
	return i
}

func (sc *tokenScanner) stepUnquoted(i int, r rune) (int, bool) {
	switch {
	case r == '#' && !sc.inTok:
		sc.inComment = true
		return i, true
	case unicode.IsSpace(r):
		if sc.inTok {
			sc.tokens = append(sc.tokens, string(sc.cur))
			sc.cur = sc.cur[:0]
			sc.inTok = false
			sc.tokSawQuote = false
		}
		sc.tokStart = sc.limit
		return i, false
	case r == '\'' || r == '"':
		if !sc.inTok {
			sc.tokSawQuote = true
		}
		sc.beginToken(i)
		sc.quote = r
		if r == '"' {
			sc.doubleStart = i + 1
			sc.doubleEscQuote = false
		}
		return i, false
	case r == '\\':
		return sc.stepUnquotedBackslash(i), false
	default:
		sc.beginToken(i)
		sc.cur = append(sc.cur, r)
		return i, false
	}
}

func (sc *tokenScanner) stepUnquotedBackslash(i int) int {
	sc.beginToken(i)
	if i+1 < sc.limit {
		next := sc.full[i+1]
		if !sc.tokSawQuote && IsGlobMetaRune(next) && IsUnquotedWindowsDrivePrefix(sc.full[:sc.limit], sc.tokStart) {
			sc.cur = append(sc.cur, '\\')
			return i
		}
		if IsUnquotedEscapable(next) {
			sc.cur = append(sc.cur, next)
			return i + 1
		}
	}
	sc.cur = append(sc.cur, '\\')
	return i
}

func IsGlobMetaRune(r rune) bool {
	return r == '*' || r == '?' || r == '['
}

func IsUnquotedEscapable(r rune) bool {
	return unicode.IsSpace(r) || r == '\'' || r == '"' || r == '\\' || r == '#' || IsGlobMetaRune(r)
}

func IsUnquotedWindowsDrivePrefix(runes []rune, tokStart int) bool {
	if tokStart < 0 || tokStart+2 >= len(runes) {
		return false
	}
	if !isASCIILetter(runes[tokStart]) || runes[tokStart+1] != ':' || runes[tokStart+2] != '\\' {
		return false
	}
	if tokStart+3 >= len(runes) {
		return true
	}
	r3 := runes[tokStart+3]
	return !unicode.IsSpace(r3) && r3 != '\'' && r3 != '"' && r3 != '#' && r3 != '\\'
}

func IsWindowsDoubleQuotedPathPrefix(seg []rune) bool {
	if len(seg) < 3 || seg[len(seg)-1] != '\\' || seg[len(seg)-2] == '\\' {
		return false
	}
	if isASCIILetter(seg[0]) && seg[1] == ':' && seg[2] == '\\' {
		return len(seg) == 3 || seg[3] != '\\'
	}
	return isWindowsUNCDoubleQuotedPrefix(seg)
}

func isWindowsUNCDoubleQuotedPrefix(seg []rune) bool {
	leadBS := 0
	for leadBS < len(seg) && seg[leadBS] == '\\' {
		leadBS++
	}
	if leadBS != 2 && leadBS != 4 {
		return false
	}
	rest := seg[leadBS:]
	slashIdx := slices.Index(rest, '\\')
	if slashIdx <= 0 {
		return false
	}
	for _, r := range rest[:slashIdx] {
		if unicode.IsSpace(r) || r == '/' || r == '"' {
			return false
		}
	}
	return true
}

func isASCIILetter(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')
}

func (sc *tokenScanner) beginToken(i int) {
	if !sc.inTok {
		sc.tokStart = i
		sc.inTok = true
	}
}

func buildCursorContext(tokens []string, cur []rune, tokStart, baseOffset int, inTok, inComment bool, quote rune, afterBang bool) cursorContext {
	ctx := cursorContext{
		tokenIndex: len(tokens),
		tokenStart: baseOffset + tokStart,
		quoteChar:  quote,
		afterBang:  afterBang,
		inComment:  inComment,
	}
	if inTok {
		ctx.rawToken = string(cur)
	}
	if len(tokens) > 0 {
		ctx.cmdName = strings.ToLower(tokens[0])
		for _, tok := range tokens[1:] {
			if !strings.HasPrefix(tok, "-") {
				ctx.posArgsBefore++
			}
		}
	}
	return ctx
}

func classifyArgDomain(cmd string, posArgsBefore int, afterBang bool) pathDomain {
	if afterBang {
		return domainLocal
	}
	switch cmd {
	case "lcd", "lls", "lll", "lmkdir", "lrm", "lcp", "lmv", "lexec":
		return domainLocal
	case "put":
		if posArgsBefore == 0 {
			return domainLocal
		}
		return domainRemote
	case "get":
		if posArgsBefore == 0 {
			return domainRemote
		}
		return domainLocal
	case "cd", "ls", "ll", "cat", "write", "mv", "rename", "cp", "mkdir", "rm", "rmdir", "stat", "lstat", "realpath", "readlink", "glob":
		return domainRemote
	case "chmod", "chtimes":
		if posArgsBefore >= 1 {
			return domainRemote
		}
		return domainNone
	case "lshell":
		return domainNone
	default:
		return domainNone
	}
}

func FormatToken(raw string, quoteChar rune, closeQuote bool) string {
	switch quoteChar {
	case '\'':
		return formatSingleQuoted(raw, closeQuote)
	case '"':
		return formatDoubleQuoted(raw, closeQuote)
	default:
		if unquotedTriggersWindowsDriveGlob(raw) {
			return formatSingleQuoted(raw, closeQuote)
		}
		return EscapeUnquoted(raw)
	}
}

func unquotedTriggersWindowsDriveGlob(raw string) bool {
	rs := []rune(raw)
	return len(rs) >= 3 && isASCIILetter(rs[0]) && rs[1] == ':' && IsGlobMetaRune(rs[2])
}

func formatSingleQuoted(raw string, closeQuote bool) string {
	escaped := strings.ReplaceAll(raw, "'", `'\''`)
	if closeQuote {
		return "'" + escaped + "'"
	}
	return "'" + escaped
}

func formatDoubleQuoted(raw string, closeQuote bool) string {
	escaped := strings.ReplaceAll(raw, `\`, `\\`)
	escaped = strings.ReplaceAll(escaped, `"`, `\"`)
	if closeQuote && doubleQuoteTriggersWindowsClose(escaped) {
		return formatSingleQuoted(raw, true)
	}
	if closeQuote {
		return `"` + escaped + `"`
	}
	return `"` + escaped
}

func doubleQuoteTriggersWindowsClose(escaped string) bool {
	rs := []rune(escaped)
	for i := 0; i < len(rs); i++ {
		if rs[i] != '\\' || i+1 >= len(rs) {
			continue
		}
		if rs[i+1] == '\\' {
			i++
			continue
		}
		if rs[i+1] == '"' {
			return i+2 < len(rs) && unicode.IsSpace(rs[i+2]) &&
				IsWindowsDoubleQuotedPathPrefix(rs[:i+1])
		}
	}
	return false
}

func EscapeUnquoted(raw string) string {
	var b strings.Builder
	for _, r := range raw {
		if IsUnquotedEscapable(r) {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}
