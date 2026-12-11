// Package sftpparse 提供交互式 SFTP Shell 共享的词法切分、结构化通配词元、标志与路径解析。
package sftpparse

import (
	"io/fs"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/complete"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type ParsedToken struct {
	text string
	wild []bool
}

func NewLiteralToken(text string) ParsedToken {
	return ParsedToken{text: text}
}

func NewToken(text string, wild []bool) ParsedToken {
	if !slices.Contains(wild, true) {
		return ParsedToken{text: text}
	}
	return ParsedToken{text: text, wild: slices.Clone(wild)}
}

func (t ParsedToken) Literal() string { return t.text }

func (t ParsedToken) RawPattern() string { return t.text }

func (t ParsedToken) HasWild() bool { return len(t.wild) > 0 && slices.Contains(t.wild, true) }

func (t ParsedToken) IsWildAt(runeIdx int) bool {
	return runeIdx >= 0 && runeIdx < len(t.wild) && t.wild[runeIdx]
}

func (t ParsedToken) WildMask() []bool {
	if len(t.wild) == 0 {
		return nil
	}
	return slices.Clone(t.wild)
}

func TokenLiterals(tokens []ParsedToken) []string {
	if len(tokens) == 0 {
		return nil
	}
	out := make([]string, len(tokens))
	for i, tok := range tokens {
		out[i] = tok.Literal()
	}
	return out
}

func ParseLine(line string, errSyntax error) ([]string, error) {
	tokens, err := ParseLineTokens(line, errSyntax)
	if err != nil {
		return nil, err
	}
	return TokenLiterals(tokens), nil
}

func ParseLineTokens(line string, errSyntax error) ([]ParsedToken, error) {
	p := lineTokenizer{
		errSyntax: errSyntax,
		runes:     []rune(line),
	}
	for i := 0; i < len(p.runes); i++ {
		next, stop := p.step(i)
		if stop {
			break
		}
		i = next
	}
	return p.finish()
}

type lineTokenizer struct {
	errSyntax      error
	runes          []rune
	tokens         []ParsedToken
	cur            []rune
	curWild        []bool
	hasWild        bool
	inToken        bool
	tokStart       int
	tokSawQuote    bool
	inSingle       bool
	inDouble       bool
	doubleStart    int
	doubleEscQuote bool
}

func (p *lineTokenizer) appendLit(r rune) {
	p.cur = append(p.cur, r)
	p.curWild = append(p.curWild, false)
}

func (p *lineTokenizer) appendWild(r rune) {
	p.cur = append(p.cur, r)
	p.curWild = append(p.curWild, true)
	p.hasWild = true
}

func (p *lineTokenizer) beginToken(i int, quoted bool) {
	if !p.inToken {
		p.inToken = true
		p.tokStart = i
		p.tokSawQuote = quoted
	}
}

func (p *lineTokenizer) step(i int) (int, bool) {
	r := p.runes[i]
	if p.inSingle {
		p.stepSingleQuote(r)
		return i, false
	}
	if p.inDouble {
		return p.stepDoubleQuote(i, r), false
	}
	return p.stepUnquoted(i, r)
}

func (p *lineTokenizer) stepSingleQuote(r rune) {
	if r == '\'' {
		p.inSingle = false
	} else {
		p.appendLit(r)
	}
	p.inToken = true
}

func (p *lineTokenizer) stepDoubleQuote(i int, r rune) int {
	p.inToken = true
	if r == '"' {
		p.inDouble = false
		return i
	}
	if r != '\\' {
		p.appendLit(r)
		return i
	}
	return p.stepDoubleQuoteBackslash(i)
}

func (p *lineTokenizer) stepDoubleQuoteBackslash(i int) int {
	if i+1 >= len(p.runes) {
		p.appendLit('\\')
		return i
	}
	next := p.runes[i+1]
	if next == '\\' {
		p.appendLit('\\')
		return i + 1
	}
	if next == '"' {
		if !p.doubleEscQuote && (i+2 >= len(p.runes) || unicode.IsSpace(p.runes[i+2])) &&
			complete.IsWindowsDoubleQuotedPathPrefix(p.runes[p.doubleStart:i+1]) {
			// 明确 Windows 盘符/UNC 路径尾部单个 \" 后紧跟行尾或空白：解析为字面反斜杠并闭合双引号。
			p.appendLit('\\')
			p.inDouble = false
			return i + 1
		}
		p.appendLit('"')
		p.doubleEscQuote = true
		return i + 1
	}
	p.appendLit('\\')
	return i
}

func (p *lineTokenizer) stepUnquoted(i int, r rune) (int, bool) {
	switch {
	case r == '#' && !p.inToken:
		return i, true
	case unicode.IsSpace(r):
		p.flushToken()
		return i, false
	case r == '\'':
		p.beginToken(i, true)
		p.inSingle = true
		return i, false
	case r == '"':
		p.beginToken(i, true)
		p.inDouble = true
		p.doubleStart = i + 1
		p.doubleEscQuote = false
		return i, false
	case r == '\\':
		return p.stepUnquotedBackslash(i), false
	default:
		p.beginToken(i, false)
		if complete.IsGlobMetaRune(r) {
			p.appendWild(r)
		} else {
			p.appendLit(r)
		}
		return i, false
	}
}

func (p *lineTokenizer) stepUnquotedBackslash(i int) int {
	p.beginToken(i, false)
	if i+1 >= len(p.runes) {
		p.appendLit('\\')
		return i
	}
	next := p.runes[i+1]
	if !p.tokSawQuote && complete.IsGlobMetaRune(next) && complete.IsUnquotedWindowsDrivePrefix(p.runes, p.tokStart) {
		// 兼容 Windows 盘符路径 C:\foo\*.txt：单 '\' 保留为路径分隔符而非转义符，使紧随元字符保持通配。
		p.appendLit('\\')
		return i
	}
	if complete.IsUnquotedEscapable(next) {
		p.appendLit(next)
		return i + 1
	}
	p.appendLit('\\')
	return i
}

func (p *lineTokenizer) flushToken() {
	if !p.inToken {
		return
	}
	var mask []bool
	if p.hasWild {
		mask = slices.Clone(p.curWild)
	}
	p.tokens = append(p.tokens, ParsedToken{text: string(p.cur), wild: mask})
	p.cur = p.cur[:0]
	p.curWild = p.curWild[:0]
	p.hasWild = false
	p.inToken = false
	p.tokSawQuote = false
}

func (p *lineTokenizer) finish() ([]ParsedToken, error) {
	if p.inSingle || p.inDouble {
		return nil, i18n.EF(p.errSyntax, i18n.KeySFTPUnclosedQuote)
	}
	p.flushToken()
	return p.tokens, nil
}

func ParseOctalPerm(raw string, errSyntax error) (fs.FileMode, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, i18n.EF(errSyntax, i18n.KeySFTPEmptyPerm)
	}
	v, err := strconv.ParseUint(s, 8, 32)
	if err != nil || v == 0 || v > 0o777 {
		return 0, i18n.EF(errSyntax, i18n.KeySFTPInvalidPerm, i18n.BoundStr("value", raw))
	}
	return fs.FileMode(v), nil
}

func ParseTimestamp(raw string, errSyntax error) (time.Time, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, i18n.EF(errSyntax, i18n.KeySFTPEmptyTimestamp)
	}
	if sec, err := strconv.ParseInt(s, 10, 64); err == nil {
		return validateTimeRange(time.Unix(sec, 0).UTC(), raw, errSyntax)
	}
	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05",
		"2006-01-02 15:04:05",
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, s); err == nil {
			return validateTimeRange(t.UTC(), raw, errSyntax)
		}
	}
	return time.Time{}, i18n.EF(errSyntax, i18n.KeySFTPInvalidTimestamp, i18n.BoundStr("value", raw))
}

func validateTimeRange(t time.Time, raw string, errSyntax error) (time.Time, error) {
	y := t.UTC().Year()
	if y < 1 || y > 9999 {
		return time.Time{}, i18n.EF(errSyntax, i18n.KeySFTPTimestampOutOfRange, i18n.BoundStr("value", raw))
	}
	return t.UTC(), nil
}
