// Package opsfmt 为 cmdops 提供纯函数格式化、语义着色映射与 Playbook Schema 构造辅助。
package opsfmt

import (
	"fmt"
	"strings"
	"time"
)

func FormatDuration(d time.Duration) string {
	if d <= 0 {
		return "0ms"
	}
	if d < time.Millisecond {
		ms := float64(d) / float64(time.Millisecond)
		if ms < 0.1 {
			return "<0.1ms"
		}
		return fmt.Sprintf("%.1fms", ms)
	}
	if d < time.Second {
		return fmt.Sprintf("%dms", d.Round(time.Millisecond)/time.Millisecond)
	}
	if d < time.Minute {
		sec := float64(d.Round(100*time.Millisecond)) / float64(time.Second)
		if sec >= 60 {
			return "1m0s"
		}
		if sec == float64(int(sec)) {
			return fmt.Sprintf("%ds", int(sec))
		}
		return fmt.Sprintf("%.1fs", sec)
	}
	rounded := d.Round(time.Second)
	mins := int(rounded / time.Minute)
	secs := int((rounded % time.Minute) / time.Second)
	if mins >= 60 {
		hrs := mins / 60
		mins %= 60
		if secs == 0 {
			return fmt.Sprintf("%dh%dm", hrs, mins)
		}
		return fmt.Sprintf("%dh%dm%ds", hrs, mins, secs)
	}
	return fmt.Sprintf("%dm%ds", mins, secs)
}

func internalPrefixList() [7]string {
	return [7]string{
		"usecase/automation: ",
		"usecase/credential: ",
		"usecase/inventory: ",
		"usecase/session: ",
		"usecase/transfer: ",
		"usecase/observability: ",
		"engine: ",
	}
}

func StripInternalPrefixes(raw string) string {
	prefixes := internalPrefixList()
	s := strings.TrimSpace(raw)
	for {
		changed := false
		for _, p := range prefixes {
			if strings.HasPrefix(s, p) {
				s = strings.TrimSpace(strings.TrimPrefix(s, p))
				changed = true
			}
			if idx := strings.Index(s, ": "+p); idx >= 0 {
				s = s[:idx+2] + s[idx+2+len(p):]
				changed = true
			}
		}
		if !changed {
			return s
		}
	}
}
