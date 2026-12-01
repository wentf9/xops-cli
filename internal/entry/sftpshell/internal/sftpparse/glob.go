package sftpparse

import (
	"path"
	"strings"

	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/lineedit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// MaxGlobMatches 限制单次 glob 展开允许命中的最大条目数，防止远端或本机目录放大。
const MaxGlobMatches = 1000

// HasGlobMeta 报告路径字符串是否包含标准 glob 通配元字符（*、? 或 [）。
func HasGlobMeta(raw string) bool {
	return strings.ContainsAny(raw, "*?[")
}

// SplitGlobPattern 将包含通配符的输入拆分为父目录部分与末段文件名模式，并预校验 path.Match 语法。
func SplitGlobPattern(raw string, allowBackslash bool, errSyntax error) (dirPart, basePattern string, err error) {
	norm := strings.TrimSpace(raw)
	if allowBackslash {
		norm = strings.ReplaceAll(norm, `\`, "/")
	}
	if norm == "" {
		return "", "", i18n.EF(errSyntax, i18n.KeySFTPGlobInvalidPattern, i18n.BoundStr("pattern", raw))
	}
	idx := strings.LastIndexByte(norm, '/')
	if idx < 0 {
		dirPart, basePattern = "", norm
	} else if idx == 0 {
		dirPart, basePattern = "/", norm[1:]
	} else {
		dirPart, basePattern = norm[:idx], norm[idx+1:]
	}
	if basePattern == "" || HasGlobMeta(dirPart) {
		return "", "", i18n.EF(errSyntax, i18n.KeySFTPGlobInvalidPattern, i18n.BoundStr("pattern", raw))
	}
	if _, mErr := path.Match(basePattern, ""); mErr != nil {
		return "", "", i18n.WrapS(errSyntax, mErr, i18n.KeySFTPGlobInvalidPattern, i18n.BoundStr("pattern", raw))
	}
	return dirPart, basePattern, nil
}

// MatchGlobName 按 POSIX glob 语义匹配单个条目名：除非模式显式以 '.' 开头，否则跳过隐藏点文件。
func MatchGlobName(pattern, name string) (bool, error) {
	if strings.HasPrefix(name, ".") && !strings.HasPrefix(pattern, ".") {
		return false, nil
	}
	return path.Match(pattern, name)
}

// FormatMultiColumn 按给定终端列宽与显示列宽算法将已清洗条目排版为紧凑多列文本；列宽不足或为空时自动退化为单列。
func FormatMultiColumn(items []string, termCols int) string {
	if len(items) == 0 {
		return ""
	}
	if termCols <= 0 {
		termCols = 80
	}
	maxW := 1
	for _, it := range items {
		if w := lineedit.StringWidth(it); w > maxW {
			maxW = w
		}
	}
	cellW := maxW + 2
	perRow := max(termCols/cellW, 1)
	if perRow <= 1 {
		return strings.Join(items, "\n") + "\n"
	}
	var b strings.Builder
	for i, it := range items {
		b.WriteString(it)
		if (i+1)%perRow == 0 || i == len(items)-1 {
			b.WriteByte('\n')
		} else {
			pad := max(cellW-lineedit.StringWidth(it), 1)
			b.WriteString(strings.Repeat(" ", pad))
		}
	}
	return b.String()
}
