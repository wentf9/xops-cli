package toolutil

import (
	"bytes"
	"encoding/json/jsontext"
	"errors"
	"io"
	"io/fs"
	"strconv"
	"strings"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	uctrans "github.com/wentf9/xops-cli/core/internal/usecase/transfer"
	"github.com/wentf9/xops-cli/core/ports"
)

// StatTree 目录树默认与硬上限常量（ADR-020）。
const (
	MaxFileStatTreeDepth      = 2
	DefaultFileStatMaxEntries = 100
	MaxFileStatEntries        = 500
)

// DefaultStatTreeIgnorePatterns 返回 MCP file stat 目录树遍历的默认忽略模式副本（零可变全局切片）。
func DefaultStatTreeIgnorePatterns() []string {
	return []string{".git", "node_modules", "__pycache__", ".venv", "dist", "target"}
}

// ValidateFileReadLines 校验 file.read 的可选 start_line (>=1) 与 end_line (>=start_line) 参数。
func ValidateFileReadLines(startOpt, endOpt algebraic.Option[int]) (startLine, endLine int, hasRange bool, err error) {
	sVal, hasS := startOpt.Get()
	eVal, hasE := endOpt.Get()
	if hasS && sVal < 1 {
		return 0, 0, false, domi18n.EF(protocol.ErrInvalidParams, domi18n.KeyCommonFieldPositive, domi18n.Str("field", "start_line"))
	}
	if hasE && eVal < 1 {
		return 0, 0, false, domi18n.EF(protocol.ErrInvalidParams, domi18n.KeyCommonFieldPositive, domi18n.Str("field", "end_line"))
	}
	if !hasS && !hasE {
		return 0, 0, false, nil
	}
	startLine = 1
	if hasS {
		startLine = sVal
	}
	endLine = eVal
	if hasE && endLine < startLine {
		return 0, 0, false, domi18n.EF(
			protocol.ErrInvalidParams, domi18n.KeyMCPFileLineRangeInvalid,
			domi18n.Int("start_line", startLine),
			domi18n.Int("end_line", endLine),
		)
	}
	return startLine, endLine, true, nil
}

// FileLineSliceResult 封装 UTF-8 文本行号切片与可选行号前缀渲染结果。
type FileLineSliceResult struct {
	Content           string
	TotalLines        int
	ReturnedStartLine int
	ReturnedEndLine   int
	Truncated         bool
}

// SliceUTF8Lines 按 1-based 闭区间 [startLine, endLine] 切分 UTF-8 文本，并按需附加行号前缀。
func SliceUTF8Lines(content string, startLine, endLine int, hasRange, lineNumbers bool) FileLineSliceResult {
	lines := splitLogicalLines(content)
	total := len(lines)
	if !hasRange && !lineNumbers {
		retStart := 0
		if total > 0 {
			retStart = 1
		}
		return FileLineSliceResult{
			Content:           content,
			TotalLines:        total,
			ReturnedStartLine: retStart,
			ReturnedEndLine:   total,
			Truncated:         false,
		}
	}
	if total == 0 {
		return FileLineSliceResult{Content: "", TotalLines: 0}
	}
	effStart := 1
	if startLine > 0 {
		effStart = startLine
	}
	effEnd := total
	if endLine > 0 && endLine < effEnd {
		effEnd = endLine
	}
	if effStart > total {
		return FileLineSliceResult{
			Content:           "",
			TotalLines:        total,
			ReturnedStartLine: 0,
			ReturnedEndLine:   0,
			Truncated:         true,
		}
	}
	slice := lines[effStart-1 : effEnd]
	rendered := renderLines(slice, effStart, lineNumbers)
	return FileLineSliceResult{
		Content:           rendered,
		TotalLines:        total,
		ReturnedStartLine: effStart,
		ReturnedEndLine:   effEnd,
		Truncated:         effStart > 1 || effEnd < total,
	}
}

func splitLogicalLines(s string) []string {
	if s == "" {
		return nil
	}
	trimmed := strings.TrimSuffix(s, "\n")
	if trimmed == "" {
		return []string{""}
	}
	lines := strings.Split(trimmed, "\n")
	for i := range lines {
		lines[i] = strings.TrimSuffix(lines[i], "\r")
	}
	return lines
}

func renderLines(lines []string, startLine int, lineNumbers bool) string {
	var b strings.Builder
	for i, line := range lines {
		if i > 0 {
			b.WriteByte('\n')
		}
		if lineNumbers {
			b.WriteString(strconv.Itoa(startLine + i))
			b.WriteString(": ")
		}
		b.WriteString(line)
	}
	return b.String()
}

// ValidateStatTreeArgs 校验 file.stat 的 tree_depth (0..2)、max_entries (1..500) 与 ignore_patterns。
func ValidateStatTreeArgs(
	depthOpt, maxEntriesOpt algebraic.Option[int],
	ignoreOpt algebraic.Option[[]string],
) (depth, maxEntries int, ignorePatterns []string, err error) {
	depth = depthOpt.OrElse(0)
	if depth < 0 || depth > MaxFileStatTreeDepth {
		return 0, 0, nil, domi18n.EF(
			protocol.ErrInvalidParams, domi18n.KeyCommonFieldRange,
			domi18n.Str("field", "tree_depth"),
			domi18n.Int("value", depth),
			domi18n.Int("min", 0),
			domi18n.Int("max", MaxFileStatTreeDepth),
		)
	}
	maxEntries = DefaultFileStatMaxEntries
	if v, ok := maxEntriesOpt.Get(); ok {
		if v < 1 || v > MaxFileStatEntries {
			return 0, 0, nil, domi18n.EF(
				protocol.ErrInvalidParams, domi18n.KeyCommonFieldRange,
				domi18n.Str("field", "max_entries"),
				domi18n.Int("value", v),
				domi18n.Int("min", 1),
				domi18n.Int("max", MaxFileStatEntries),
			)
		}
		maxEntries = v
	}
	if pats, ok := ignoreOpt.Get(); ok {
		ignorePatterns = pats
	} else {
		ignorePatterns = DefaultStatTreeIgnorePatterns()
	}
	return depth, maxEntries, ignorePatterns, nil
}

// EncodeStatTreeResult 将单租约 StatTree 结果编码为向后兼容（保留顶层 stat 字段）的规范 MCP CallToolResult。
func EncodeStatTreeResult(res uctrans.StatTreeResult, depth int) (protocol.CallToolResult, error) {
	type entryDTO struct {
		Path     pathalg.RemotePath   `json:"path"`
		RelPath  string               `json:"rel_path"`
		Name     string               `json:"name"`
		FileType ports.RemoteFileType `json:"file_type"`
		Size     int64                `json:"size"`
		Mode     fs.FileMode          `json:"mode"`
		ModTime  time.Time            `json:"mod_time,omitzero"`
		Depth    int                  `json:"depth"`
	}
	entries := make([]entryDTO, 0, len(res.Entries))
	for _, e := range res.Entries {
		entries = append(entries, entryDTO{
			Path: e.Path, RelPath: e.RelPath, Name: e.Name, FileType: e.FileType,
			Size: e.Size, Mode: e.Mode, ModTime: e.ModTime, Depth: e.Depth,
		})
	}
	return protocol.NewToolSuccessResult(struct {
		Stat      ports.RemoteFileStat `json:"stat"`
		Entries   []entryDTO           `json:"entries"`
		Truncated bool                 `json:"truncated"`
		TreeDepth int                  `json:"tree_depth"`
	}{
		Stat: res.Root, Entries: entries, Truncated: res.Truncated, TreeDepth: depth,
	})
}

// LintJSONBytes 使用纯内存 encoding/json/jsontext.NewDecoder 校验完整 JSON 语法（含尾部非法令牌检测）；
// 语法合法返回空串，语法异常返回经脱敏的非阻断告警文本。
func LintJSONBytes(data []byte) string {
	dec := jsontext.NewDecoder(bytes.NewReader(data))
	if _, err := dec.ReadValue(); err != nil {
		return security.SanitizePromptText(err.Error())
	}
	tok, err := dec.ReadToken()
	if errors.Is(err, io.EOF) {
		return ""
	}
	if err != nil {
		return security.SanitizePromptText(err.Error())
	}
	return security.SanitizePromptText("unexpected trailing JSON token: " + tok.Kind().String())
}
