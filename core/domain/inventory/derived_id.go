package inventory

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"
	"unicode/utf8"
)

func FormatBoundedDerivedID(prefix, body string) string {
	cand := prefix + body
	if len(cand) <= maxIDLen {
		return cand
	}
	sum := sha256.Sum256([]byte(cand))
	hexTag := hex.EncodeToString(sum[:8])
	tag := "-" + hexTag
	keep := maxIDLen - len(prefix) - len(tag)
	if keep <= 0 {
		pKeep := min(len(prefix), maxIDLen-len(tag))
		if pKeep < len(prefix) {
			for pKeep > 0 && !utf8.RuneStart(prefix[pKeep]) {
				pKeep--
			}
		}
		if pTrunc := strings.TrimRight(prefix[:pKeep], ".-_"); pTrunc != "" {
			return pTrunc + tag
		}
		return hexTag
	}
	if keep > len(body) {
		keep = len(body)
	}
	for keep > 0 && !utf8.RuneStart(body[keep]) {
		keep--
	}
	if truncated := strings.TrimRight(body[:keep], ".-_"); truncated != "" {
		return prefix + truncated + tag
	}
	return prefix + hexTag
}

func AllocateBoundedDerivedID(prefix, body string, isUsed func(string) bool) string {
	cand := FormatBoundedDerivedID(prefix, body)
	if isUsed == nil {
		return cand
	}
	for suffix := 2; isUsed(cand); suffix++ {
		cand = FormatBoundedDerivedID(prefix, body+"-"+strconv.Itoa(suffix))
	}
	return cand
}
