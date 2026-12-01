package complete

import (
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
}

// scanCursorContext 轻量扫描光标前的词法状态，定位当前 token 起始 rune 下标、引号上下文与位置参数序号。
func scanCursorContext(prefix []rune) cursorContext {
	trimmedStart := 0
	for trimmedStart < len(prefix) && unicode.IsSpace(prefix[trimmedStart]) {
		trimmedStart++
	}
	if trimmedStart < len(prefix) && prefix[trimmedStart] == '!' {
		return scanTokens(prefix[trimmedStart+1:], trimmedStart+1, true)
	}
	return scanTokens(prefix, 0, false)
}

type tokenScanner struct {
	tokens   []string
	cur      []rune
	tokStart int
	inTok    bool
	quote    rune
	escaped  bool
}

func scanTokens(slice []rune, baseOffset int, afterBang bool) cursorContext {
	sc := tokenScanner{tokStart: len(slice)}
	for i, r := range slice {
		sc.step(i, r)
	}
	return buildCursorContext(sc.tokens, sc.cur, sc.tokStart, baseOffset, sc.inTok, sc.quote, afterBang)
}

func (sc *tokenScanner) step(i int, r rune) {
	if sc.escaped {
		sc.cur = append(sc.cur, r)
		sc.escaped, sc.inTok = false, true
		return
	}
	if sc.quote != 0 {
		sc.stepQuoted(r)
		return
	}
	sc.stepUnquoted(i, r)
}

func (sc *tokenScanner) stepQuoted(r rune) {
	if r == sc.quote {
		sc.quote = 0
	} else if sc.quote == '"' && r == '\\' {
		sc.escaped = true
	} else {
		sc.cur = append(sc.cur, r)
	}
	sc.inTok = true
}

func (sc *tokenScanner) stepUnquoted(i int, r rune) {
	switch {
	case unicode.IsSpace(r):
		if sc.inTok {
			sc.tokens = append(sc.tokens, string(sc.cur))
			sc.cur = sc.cur[:0]
			sc.inTok = false
		}
	case r == '\'' || r == '"':
		sc.beginToken(i)
		sc.quote = r
	case r == '\\':
		sc.beginToken(i)
		sc.escaped = true
	default:
		sc.beginToken(i)
		sc.cur = append(sc.cur, r)
	}
}

func (sc *tokenScanner) beginToken(i int) {
	if !sc.inTok {
		sc.tokStart = i
		sc.inTok = true
	}
}

func buildCursorContext(tokens []string, cur []rune, tokStart, baseOffset int, inTok bool, quote rune, afterBang bool) cursorContext {
	ctx := cursorContext{
		tokenIndex: len(tokens),
		tokenStart: baseOffset + tokStart,
		quoteChar:  quote,
		afterBang:  afterBang,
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

// classifyArgDomain 按命令名与当前位置参数序号判断应补全远端路径还是本机路径。
func classifyArgDomain(cmd string, posArgsBefore int, afterBang bool) pathDomain {
	if afterBang {
		return domainLocal
	}
	switch cmd {
	case "lcd", "lls", "lmkdir", "lrm", "lcp", "lmv", "lexec":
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
	default:
		return domainNone
	}
}

// formatToken 根据当前引号上下文安全转义空白、引号与反斜杠，确保插入行缓冲后能被 ParseLine 精确还原。
func formatToken(raw string, quoteChar rune, closeQuote bool) string {
	switch quoteChar {
	case '\'':
		escaped := strings.ReplaceAll(raw, "'", `'\''`)
		if closeQuote {
			return "'" + escaped + "'"
		}
		return "'" + escaped
	case '"':
		escaped := strings.ReplaceAll(raw, `\`, `\\`)
		escaped = strings.ReplaceAll(escaped, `"`, `\"`)
		if closeQuote {
			return `"` + escaped + `"`
		}
		return `"` + escaped
	default:
		return EscapeUnquoted(raw)
	}
}

// EscapeUnquoted 对未加引号参数中的空白、引号、反斜杠与行内注释符 '#' 进行反斜杠转义。
func EscapeUnquoted(raw string) string {
	var b strings.Builder
	for _, r := range raw {
		if unicode.IsSpace(r) || r == '\\' || r == '\'' || r == '"' || r == '#' {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}
