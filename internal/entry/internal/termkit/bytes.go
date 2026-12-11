// Package termkit 为入站展示与交互层提供共享字节格式、字素簇列宽、防注入清洗与单行编辑缓冲。
package termkit

import (
	"fmt"
	"math"
	"strings"
)

func FormatIEC(size int64) string {
	if size < 0 {
		return "-"
	}
	return FormatIECUint64(uint64(size))
}

func FormatIECUint64(n uint64) string {
	if n < 1024 {
		return fmt.Sprintf("%d B", n)
	}
	val, unit := scaleIEC(n)
	return fmt.Sprintf("%.1f %s", val, unit)
}

func FormatIECCompact(n uint64) string {
	if n < 1024 {
		return fmt.Sprintf("%dB", n)
	}
	val, unit := scaleIEC(n)
	return fmt.Sprintf("%.1f%s", val, unit)
}

func FormatIECRateCompact(bytesPerSec uint64) string {
	return FormatIECCompact(bytesPerSec) + "/s"
}

func scaleIEC(n uint64) (float64, string) {
	iecSuffixes := [...]string{"KiB", "MiB", "GiB", "TiB", "PiB", "EiB"}
	val := float64(n) / 1024.0
	idx := 0
	for val >= 1023.95 && idx < len(iecSuffixes)-1 {
		val /= 1024.0
		idx++
	}
	return val, iecSuffixes[idx]
}

func ParseByteSize(raw string) (int64, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, false
	}
	split := firstNonDigit(s)
	if split == 0 {
		return 0, false
	}
	numStr := s[:split]
	unitStr := strings.ToUpper(strings.TrimSpace(s[split:]))
	mult, ok := byteSizeMultiplier(unitStr)
	if !ok {
		return 0, false
	}
	base, ok := parseUint64Decimal(numStr)
	if !ok {
		return 0, false
	}
	if mult > 0 && base > uint64(math.MaxInt64)/mult {
		return 0, false
	}
	return int64(base * mult), true
}

func parseUint64Decimal(s string) (uint64, bool) {
	if s == "" {
		return 0, false
	}
	var acc uint64
	for i := range len(s) {
		c := s[i]
		if c < '0' || c > '9' {
			return 0, false
		}
		d := uint64(c - '0')
		if acc > (uint64(math.MaxInt64)-d)/10 {
			return 0, false
		}
		acc = acc*10 + d
	}
	return acc, true
}

func firstNonDigit(s string) int {
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return i
		}
	}
	return len(s)
}

func byteSizeMultiplier(unit string) (uint64, bool) {
	switch unit {
	case "", "B":
		return 1, true
	case "K", "KIB":
		return 1024, true
	case "KB":
		return 1000, true
	case "M", "MIB":
		return 1024 * 1024, true
	case "MB":
		return 1000 * 1000, true
	case "G", "GIB":
		return 1024 * 1024 * 1024, true
	case "GB":
		return 1000 * 1000 * 1000, true
	case "T", "TIB":
		return 1024 * 1024 * 1024 * 1024, true
	case "TB":
		return 1000 * 1000 * 1000 * 1000, true
	default:
		return 0, false
	}
}
