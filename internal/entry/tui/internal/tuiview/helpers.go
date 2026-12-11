package tuiview

import (
	"cmp"
	"slices"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type MetricsSortKey uint8

const (
	MetricsSortCPU MetricsSortKey = iota
	MetricsSortMem
	MetricsSortPID
)

func (k MetricsSortKey) Next() MetricsSortKey {
	switch k {
	case MetricsSortCPU:
		return MetricsSortMem
	case MetricsSortMem:
		return MetricsSortPID
	default:
		return MetricsSortCPU
	}
}

func (k MetricsSortKey) EngineSortBy() engine.ProcessSortBy {
	if k == MetricsSortMem {
		return engine.ProcessSortMem
	}
	return engine.ProcessSortCPU
}

func (k MetricsSortKey) LabelKey() domi18n.MessageID {
	switch k {
	case MetricsSortMem:
		return i18n.KeyTUISortMem
	case MetricsSortPID:
		return i18n.KeyTUISortPID
	default:
		return i18n.KeyTUISortCPU
	}
}

func SortOrderKey(asc bool) domi18n.MessageID {
	if asc {
		return i18n.KeyTUISortOrderAsc
	}
	return i18n.KeyTUISortOrderDesc
}

func ToggleStateKey(on bool) domi18n.MessageID {
	if on {
		return i18n.KeyTUIToggleOn
	}
	return i18n.KeyTUIToggleOff
}

func SortProcesses(procs []engine.ProcessMetric, sortKey MetricsSortKey, asc bool) []engine.ProcessMetric {
	if len(procs) <= 1 {
		return slices.Clone(procs)
	}
	out := slices.Clone(procs)
	slices.SortFunc(out, func(a, b engine.ProcessMetric) int {
		var d int
		switch sortKey {
		case MetricsSortMem:
			d = cmp.Compare(a.MemPercent, b.MemPercent)
		case MetricsSortPID:
			d = cmp.Compare(a.PID, b.PID)
		default:
			d = cmp.Compare(a.CPUPercent, b.CPUPercent)
		}
		if !asc {
			d = -d
		}
		if d != 0 {
			return d
		}
		return cmp.Compare(a.PID, b.PID)
	})
	return out
}

func StreamActiveKey(active bool) domi18n.MessageID {
	if active {
		return i18n.KeyTUIStreamStreaming
	}
	return i18n.KeyTUIStreamIdle
}

func ProcessSortKey(sortBy engine.ProcessSortBy) domi18n.MessageID {
	if sortBy == engine.ProcessSortMem {
		return i18n.KeyTUISortMem
	}
	return i18n.KeyTUISortCPU
}

func LocaleNameKey(loc domi18n.Locale) domi18n.MessageID {
	if loc == domi18n.LocaleZh {
		return i18n.KeyTUILangNameZh
	}
	return i18n.KeyTUILangNameEn
}

func OperationStatusKey(op engine.OperationView) domi18n.MessageID {
	switch {
	case op.Unknown:
		return i18n.KeyTUIOpStatusUnknown
	case op.Completed && op.Succeeded:
		return i18n.KeyTUIOpStatusOK
	case op.Completed:
		return i18n.KeyTUIOpStatusFailed
	default:
		return i18n.KeyTUIOpStatusRunning
	}
}

func SafeFloatParam(key string, v float64, prec int) domi18n.Param {
	if p := i18n.Float(key, v, prec); p.IsValid() {
		return p
	}
	return i18n.Str(key, "-")
}

func TailSlice[T any](items []T, n int) []T {
	if len(items) <= n {
		return items
	}
	return items[len(items)-n:]
}

const shortIDMaxBytes = 12

func ShortID(id string) string {
	if len(id) <= shortIDMaxBytes {
		return id
	}
	return id[:shortIDMaxBytes]
}

func PickStr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func ShortRevision(rev string) string {
	trimmed := strings.TrimSpace(rev)
	if trimmed == "" || len(trimmed) <= 16 {
		return trimmed
	}
	if idx := strings.LastIndexByte(trimmed, '-'); idx > 0 && idx+1 < len(trimmed) {
		suffix := trimmed[idx+1:]
		if len(suffix) >= 12 && isHexToken(suffix) {
			return trimmed[:idx+1] + suffix[:7]
		}
	}
	if isHexToken(trimmed) {
		return trimmed[:7]
	}
	return trimmed
}

func isHexToken(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		c := s[i]
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
		if !isHex {
			return false
		}
	}
	return true
}

func TruncateColsEllipsis(s string, maxCols int) string {
	if maxCols <= 0 || termkit.StringWidth(s) <= maxCols {
		return s
	}
	if maxCols <= 1 {
		return termkit.TruncateCols(s, maxCols)
	}
	return strings.TrimRight(termkit.TruncateCols(s, maxCols-1), " ") + "…"
}

func ShortenSyncSource(raw string, maxCols int) string {
	if maxCols <= 0 || termkit.StringWidth(raw) <= maxCols {
		return raw
	}
	if shortened, ok := shortenSchemePath(raw, maxCols); ok {
		return shortened
	}
	return TruncateColsEllipsis(raw, maxCols)
}

func shortenSchemePath(raw string, maxCols int) (string, bool) {
	scheme, rest, hasScheme := strings.Cut(raw, ":")
	if !hasScheme || !strings.ContainsAny(rest, "/\\") {
		return "", false
	}
	sep := "/"
	if !strings.Contains(rest, "/") {
		sep = "\\"
	}
	parts := strings.Split(rest, sep)
	if len(parts) >= 2 {
		tail2 := scheme + ":..." + sep + parts[len(parts)-2] + sep + parts[len(parts)-1]
		if termkit.StringWidth(tail2) <= maxCols {
			return tail2, true
		}
	}
	tail1 := scheme + ":..." + sep + parts[len(parts)-1]
	if termkit.StringWidth(tail1) <= maxCols {
		return tail1, true
	}
	return "", false
}

func WrapTextCols(s string, maxCols int) []string {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return []string{""}
	}
	if maxCols <= 4 || termkit.StringWidth(trimmed) <= maxCols {
		return []string{trimmed}
	}
	runes := []rune(trimmed)
	var lines []string
	for start := 0; start < len(runes); {
		for start < len(runes) && runes[start] == ' ' {
			start++
		}
		if start >= len(runes) {
			break
		}
		end := nextWrappedChunkEnd(runes, start, maxCols)
		if line := strings.TrimSpace(string(runes[start:end])); line != "" {
			lines = append(lines, line)
		}
		start = end
	}
	if len(lines) == 0 {
		return []string{trimmed}
	}
	return lines
}

func nextWrappedChunkEnd(runes []rune, start, maxCols int) int {
	cols, end, lastBreak := 0, start, -1
	for end < len(runes) {
		next := termkit.NextCluster(runes, end)
		w := termkit.ClusterWidth(runes[end:next])
		if cols+w > maxCols && end > start {
			break
		}
		cols += w
		if runes[end] == ' ' {
			lastBreak = end
		}
		end = next
	}
	if end < len(runes) && lastBreak > start && isASCIIWordRune(runes[end]) && isASCIIWordRune(runes[end-1]) {
		return lastBreak
	}
	return end
}

func isASCIIWordRune(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '/'
}
