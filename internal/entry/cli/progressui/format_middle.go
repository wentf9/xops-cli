package progressui

import "strings"

const (
	asciiEllipsis = "..."
	minASCIIEll   = 7
)

func truncateMiddleLabel(label string, maxCols int) string {
	if maxCols <= 0 || label == "" {
		return ""
	}
	if stringDisplayWidth(label) <= maxCols {
		return label
	}
	if maxCols == 1 {
		return ellipsisPrefix
	}
	ell := ellipsisPrefix
	ellW := 1
	if maxCols >= minASCIIEll {
		ell = asciiEllipsis
		ellW = 3
	}
	if res, ok := truncateMiddlePath(label, maxCols, ell, ellW); ok {
		return res
	}
	return truncateMiddleBalanced(label, maxCols, ell, ellW)
}

func truncateMiddlePath(label string, maxCols int, ell string, ellW int) (string, bool) {
	lastSep := strings.LastIndexAny(label, "/\\")
	if lastSep < 0 || lastSep+1 >= len(label) {
		return "", false
	}
	prefixEnd := detectNodePrefixEnd(label)
	minHead := label[:prefixEnd]
	minHeadW := stringDisplayWidth(minHead)

	tail := label[lastSep:]
	tailW := stringDisplayWidth(tail)
	headBudget := maxCols - ellW - tailW
	if headBudget >= max(minHeadW, 1) {
		head := fitPathHead(label[:lastSep], prefixEnd, headBudget)
		cand := head + ell + tail
		if stringDisplayWidth(cand) <= maxCols {
			return cand, true
		}
	}
	if minHeadW > 0 && minHeadW+ellW+2 <= maxCols {
		base := label[lastSep+1:]
		rem := maxCols - minHeadW - ellW
		cand := minHead + ell + tailColumns(base, rem)
		if stringDisplayWidth(cand) <= maxCols {
			return cand, true
		}
	}
	return "", false
}

func detectNodePrefixEnd(label string) int {
	if strings.HasPrefix(label, "[") {
		if closeIdx := strings.Index(label, "] "); closeIdx > 1 {
			return closeIdx + 2
		}
	}
	sepIdx := strings.IndexAny(label, "/\\")
	colonIdx := strings.IndexByte(label, ':')
	if colonIdx <= 0 {
		return 0
	}
	if sepIdx >= 0 && colonIdx > sepIdx {
		return 0
	}
	if colonIdx == 1 && isASCIIAlphaByte(label[0]) && colonIdx+1 < len(label) && (label[colonIdx+1] == '/' || label[colonIdx+1] == '\\') {
		return colonIdx + 2
	}
	return colonIdx + 1
}

func fitPathHead(prefix string, minPrefixEnd, budget int) string {
	raw := truncateColumns(prefix, budget)
	if len(raw) == len(prefix) {
		return raw
	}
	if strings.HasSuffix(raw, "/") || strings.HasSuffix(raw, `\`) {
		return raw
	}
	if minPrefixEnd < len(raw) {
		if sep := strings.LastIndexAny(raw[minPrefixEnd:], "/\\"); sep >= 0 {
			snapped := raw[:minPrefixEnd+sep+1]
			if snapped != "" {
				return snapped
			}
		}
		if minPrefixEnd > 0 {
			return raw[:minPrefixEnd]
		}
	}
	return raw
}

func truncateMiddleBalanced(label string, maxCols int, ell string, ellW int) string {
	avail := maxCols - ellW
	if avail <= 0 {
		return truncateColumns(ell, maxCols)
	}
	headCols := (avail + 1) / 2
	tailCols := avail - headCols
	head := truncateColumns(label, headCols)
	tail := tailColumns(label, tailCols)
	return head + ell + tail
}

func isASCIIAlphaByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}
