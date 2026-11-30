// Package sftpparse 提供交互式 SFTP Shell 共享的纯内存词法切分、八进制权限与时间戳解析辅助。
package sftpparse

import (
	"io/fs"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/wentf9/xops-cli/internal/i18n"
)

// ParseLine 将单行交互 SFTP 命令按类 POSIX 引号与反斜杠转义规则切分为参数切片：
// 支持单引号 '...'、双引号 "..."、反斜杠转义及行内 # 注释；未闭合引号或悬空转义严格失败关闭返回 errSyntax。
func ParseLine(line string, errSyntax error) ([]string, error) {
	p := lineTokenizer{errSyntax: errSyntax}
	for _, r := range line {
		if p.step(r) {
			break
		}
	}
	return p.finish()
}

type lineTokenizer struct {
	errSyntax error
	tokens    []string
	cur       []rune
	inToken   bool
	inSingle  bool
	inDouble  bool
	escaped   bool
}

func (p *lineTokenizer) step(r rune) bool {
	switch {
	case p.escaped:
		p.cur = append(p.cur, r)
		p.escaped, p.inToken = false, true
		return false
	case p.inSingle:
		p.stepSingleQuote(r)
		return false
	case p.inDouble:
		p.stepDoubleQuote(r)
		return false
	default:
		return p.stepUnquoted(r)
	}
}

func (p *lineTokenizer) stepSingleQuote(r rune) {
	if r == '\'' {
		p.inSingle = false
	} else {
		p.cur = append(p.cur, r)
	}
	p.inToken = true
}

func (p *lineTokenizer) stepDoubleQuote(r rune) {
	switch r {
	case '"':
		p.inDouble = false
	case '\\':
		p.escaped = true
	default:
		p.cur = append(p.cur, r)
	}
	p.inToken = true
}

func (p *lineTokenizer) stepUnquoted(r rune) bool {
	switch {
	case r == '#' && !p.inToken:
		return true
	case unicode.IsSpace(r):
		if p.inToken {
			p.tokens = append(p.tokens, string(p.cur))
			p.cur = p.cur[:0]
			p.inToken = false
		}
	case r == '\'':
		p.inSingle, p.inToken = true, true
	case r == '"':
		p.inDouble, p.inToken = true, true
	case r == '\\':
		p.escaped, p.inToken = true, true
	default:
		p.cur = append(p.cur, r)
		p.inToken = true
	}
	return false
}

func (p *lineTokenizer) finish() ([]string, error) {
	if p.escaped || p.inSingle || p.inDouble {
		return nil, i18n.EF(p.errSyntax, i18n.KeySFTPUnclosedQuote)
	}
	if p.inToken {
		p.tokens = append(p.tokens, string(p.cur))
	}
	return p.tokens, nil
}

// ParseOctalPerm 严格解析 POSIX 权限八进制数字（0o001..0o777，拒绝零值与越界特殊位）。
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

// ParseTimestamp 解析 RFC3339、本地 ISO 日期时间或 Unix 秒级时间戳并归一化至 UTC。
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
