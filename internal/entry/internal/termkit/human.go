package termkit

import (
	"fmt"
	"math"
	"strings"
	"time"
)

func FormatDuration(d time.Duration) string {
	if d == 0 {
		return "0ms"
	}
	neg := d < 0
	var mag uint64
	if neg {
		if d == math.MinInt64 {
			mag = uint64(math.MaxInt64) + 1
		} else {
			mag = uint64(-d)
		}
	} else {
		mag = uint64(d)
	}
	formatted := formatPositiveDurationNS(mag)
	if neg {
		return "-" + formatted
	}
	return formatted
}

func formatPositiveDurationNS(ns uint64) string {
	const (
		us = uint64(time.Microsecond)
		ms = uint64(time.Millisecond)
		s  = uint64(time.Second)
	)
	if ns < 950*us {
		val := float64(ns) / float64(ms)
		if val < 0.05 {
			return "<0.1ms"
		}
		return fmt.Sprintf("%.1fms", val)
	}
	if ns < 999*ms+500*us {
		return fmt.Sprintf("%dms", (ns+ms/2)/ms)
	}
	if ns < 59*s+950*ms {
		return fmt.Sprintf("%.1fs", float64(ns)/float64(s))
	}
	totalSec := (ns + s/2) / s
	h := totalSec / 3600
	m := (totalSec % 3600) / 60
	rem := totalSec % 60
	if h > 0 {
		if rem > 0 {
			return fmt.Sprintf("%dh%dm%ds", h, m, rem)
		}
		if m > 0 {
			return fmt.Sprintf("%dh%dm", h, m)
		}
		return fmt.Sprintf("%dh", h)
	}
	if rem > 0 {
		return fmt.Sprintf("%dm%ds", m, rem)
	}
	return fmt.Sprintf("%dm", m)
}

func ShortRevision(rev string) string {
	s := strings.TrimSpace(rev)
	if s == "" {
		return ""
	}
	if idx := strings.LastIndexByte(s, '-'); idx > 0 && idx < len(s)-1 {
		prefix, suffix := s[:idx], s[idx+1:]
		if len(suffix) >= 12 && isASCIIHex(suffix) {
			return prefix + " (" + suffix[:7] + ")"
		}
	}
	if len(s) >= 16 && isASCIIHex(s) {
		return s[:7]
	}
	return s
}

func isASCIIHex(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		c := s[i]
		isDigit := c >= '0' && c <= '9'
		isLower := c >= 'a' && c <= 'f'
		isUpper := c >= 'A' && c <= 'F'
		if !isDigit && !isLower && !isUpper {
			return false
		}
	}
	return true
}

func TruncateMiddle(s string, maxCols int) string {
	if maxCols <= 0 || s == "" {
		return ""
	}
	if StringWidth(s) <= maxCols {
		return s
	}
	if maxCols <= 3 {
		return TruncateCols(s, maxCols)
	}
	runes := []rune(s)
	clusters, widths := splitClustersWithWidths(runes)
	avail := maxCols - 3
	tailBudget := (avail + 1) / 2
	headBudget := avail - tailBudget

	tailStart, tailUsed := takeTailClusters(widths, tailBudget)
	headEnd, headUsed := takeHeadClusters(widths[:tailStart], headBudget)

	leftover := avail - headUsed - tailUsed
	for tailStart > headEnd && widths[tailStart-1] <= leftover {
		tailStart--
		leftover -= widths[tailStart]
	}
	for headEnd < tailStart && widths[headEnd] <= leftover {
		leftover -= widths[headEnd]
		headEnd++
	}

	var b strings.Builder
	for i := range headEnd {
		b.WriteString(clusters[i])
	}
	b.WriteString("...")
	for i := tailStart; i < len(clusters); i++ {
		b.WriteString(clusters[i])
	}
	return b.String()
}

func splitClustersWithWidths(runes []rune) ([]string, []int) {
	clusters := make([]string, 0, len(runes))
	widths := make([]int, 0, len(runes))
	for pos := 0; pos < len(runes); {
		next := NextCluster(runes, pos)
		seg := runes[pos:next]
		clusters = append(clusters, string(seg))
		widths = append(widths, ClusterWidth(seg))
		pos = next
	}
	return clusters, widths
}

func takeTailClusters(widths []int, budget int) (start, used int) {
	start = len(widths)
	for start > 0 {
		w := widths[start-1]
		if used+w > budget {
			break
		}
		used += w
		start--
	}
	return start, used
}

func takeHeadClusters(widths []int, budget int) (end, used int) {
	for end < len(widths) {
		w := widths[end]
		if used+w > budget {
			break
		}
		used += w
		end++
	}
	return end, used
}

func VisibleWidth(s string) int {
	if s == "" {
		return 0
	}
	return StringWidth(SanitizeDisplay(s))
}

func PadRightVisible(s string, targetCols int) string {
	w := VisibleWidth(s)
	if w >= targetCols {
		return s
	}
	return s + strings.Repeat(" ", targetCols-w)
}
