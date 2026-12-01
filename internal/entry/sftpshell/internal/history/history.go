package history

import (
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// DefaultMaxLines 指定命令历史环形缓冲的默认最大条数（与 ADR-020 500 行持久化上限对齐）。
const DefaultMaxLines = 500

// Ring 维护按时间升序排列、去重且有界的交互命令行历史，支持前缀检索与 Ctrl+R 反向子串增量检索。
type Ring struct {
	maxLines int
	lines    []string
}

// New 构造最大容量为 maxLines（<=0 默认 500）的历史环形缓冲，并按序载入已清洗的初始历史记录。
func New(maxLines int, initial []string) *Ring {
	if maxLines <= 0 {
		maxLines = DefaultMaxLines
	}
	r := &Ring{
		maxLines: maxLines,
		lines:    make([]string, 0, min(len(initial), maxLines)),
	}
	for _, raw := range initial {
		r.Add(raw)
	}
	return r
}

// Add 将单条命令行写入历史缓冲尾部：
//   - 自动忽略空行、纯空白行以及以空格或制表符开头的敏感行（类 Bash HISTCONTROL=ignorespace）；
//   - 剥离内嵌 CR/LF 保证单行持久化与回放安全；
//   - 若历史中已存在完全相同的记录，先移除旧位再追加至尾部，保持去重且最新优先；
//   - 超出 maxLines 时自动淘汰最旧记录。
func (r *Ring) Add(raw string) {
	if r == nil {
		return
	}
	if len(raw) == 0 || raw[0] == ' ' || raw[0] == '\t' {
		return
	}
	clean := sanitizeLine(raw)
	if strings.TrimSpace(clean) == "" {
		return
	}
	if idx := slices.Index(r.lines, clean); idx >= 0 {
		r.lines = slices.Delete(r.lines, idx, idx+1)
	}
	r.lines = append(r.lines, clean)
	if len(r.lines) > r.maxLines {
		excess := len(r.lines) - r.maxLines
		r.lines = slices.Clone(r.lines[excess:])
	}
}

// Len 返回当前历史缓冲中的记录总数。
func (r *Ring) Len() int {
	if r == nil {
		return 0
	}
	return len(r.lines)
}

// MaxLines 返回当前历史缓冲允许保存的最大记录条数。
func (r *Ring) MaxLines() int {
	if r == nil {
		return 0
	}
	return r.maxLines
}

// At 按时间升序下标（0 为最旧，Len()-1 为最新）读取单条历史记录。
func (r *Ring) At(idx int) (string, bool) {
	if r == nil || idx < 0 || idx >= len(r.lines) {
		return "", false
	}
	return r.lines[idx], true
}

// Lines 返回历史记录的防御性独立切片副本（从最旧到最新）。
func (r *Ring) Lines() []string {
	if r == nil || len(r.lines) == 0 {
		return nil
	}
	return slices.Clone(r.lines)
}

// SearchReverse 从 startIdx（含，越界自动截断至 Len()-1）起反向检索包含子串 query 的最近一条历史记录。
// 空 query 将匹配 startIdx 处本身（便于 Ctrl+R 初始展示最近一条命令）。
func (r *Ring) SearchReverse(query string, startIdx int) (int, string, bool) {
	return r.searchBackward(startIdx, func(entry string) bool {
		return query == "" || strings.Contains(entry, query)
	})
}

// SearchPrefixReverse 从 startIdx（含，越界自动截断至 Len()-1）起反向检索以 prefix 开头的最近一条历史记录。
func (r *Ring) SearchPrefixReverse(prefix string, startIdx int) (int, string, bool) {
	return r.searchBackward(startIdx, func(entry string) bool {
		return strings.HasPrefix(entry, prefix)
	})
}

func (r *Ring) searchBackward(startIdx int, match func(string) bool) (int, string, bool) {
	if r == nil || len(r.lines) == 0 {
		return -1, "", false
	}
	if startIdx >= len(r.lines) {
		startIdx = len(r.lines) - 1
	}
	for i := startIdx; i >= 0; i-- {
		if match(r.lines[i]) {
			return i, r.lines[i], true
		}
	}
	return -1, "", false
}

// sanitizeLine 剥离内嵌 CR/LF、ANSI/C1 终端转义、控制符、Unicode Cf/Bidi 及非法 UTF-8 字节并裁剪尾部空白，
// 防止从历史文件载入或回放时向终端注入逃逸序列。
func sanitizeLine(raw string) string {
	replaced := strings.ReplaceAll(strings.ReplaceAll(raw, "\r", ""), "\n", " ")
	var b strings.Builder
	b.Grow(len(replaced))
	for i := 0; i < len(replaced); {
		r, sz := utf8.DecodeRuneInString(replaced[i:])
		if r == utf8.RuneError && sz == 1 {
			i++
			continue
		}
		if r == 0x1b {
			i += skipHistory7BitEsc(replaced[i:])
			continue
		}
		if r >= 0x80 && r <= 0x9f {
			i += skipHistory8BitC1(replaced[i:], r, sz)
			continue
		}
		if isUnsafeHistoryRune(r) {
			i += sz
			continue
		}
		b.WriteRune(r)
		i += sz
	}
	return strings.TrimRight(b.String(), " \t")
}

func isUnsafeHistoryRune(r rune) bool {
	if r <= 0x1f || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
		return true
	}
	if r == '\u2028' || r == '\u2029' {
		return true
	}
	return unicode.Is(unicode.Cf, r)
}

func skipHistory7BitEsc(s string) int {
	if len(s) < 2 {
		return len(s)
	}
	switch s[1] {
	case '[':
		return skipHistoryCSI(s, 2)
	case ']':
		return skipHistoryST(s, 2, true)
	case 'P', 'X', '^', '_':
		return skipHistoryST(s, 2, false)
	default:
		i := 1
		for i < len(s) && s[i] >= 0x20 && s[i] <= 0x2f {
			i++
		}
		if i < len(s) {
			return i + 1
		}
		return len(s)
	}
}

func skipHistory8BitC1(s string, r rune, sz int) int {
	switch r {
	case 0x9b:
		return skipHistoryCSI(s, sz)
	case 0x9d:
		return skipHistoryST(s, sz, true)
	case 0x90, 0x98, 0x9e, 0x9f:
		return skipHistoryST(s, sz, false)
	default:
		return sz
	}
}

func skipHistoryCSI(s string, start int) int {
	for i := start; i < len(s); i++ {
		if s[i] >= 0x40 && s[i] <= 0x7e {
			return i + 1
		}
		if s[i] < 0x20 || s[i] > 0x3f {
			return i
		}
	}
	return len(s)
}

func skipHistoryST(s string, start int, allowBEL bool) int {
	for i := start; i < len(s); {
		if allowBEL && s[i] == 0x07 {
			return i + 1
		}
		if s[i] == 0x1b && i+1 < len(s) && s[i+1] == '\\' {
			return i + 2
		}
		r, sz := utf8.DecodeRuneInString(s[i:])
		if r == 0x9c {
			return i + sz
		}
		i += sz
	}
	return len(s)
}
