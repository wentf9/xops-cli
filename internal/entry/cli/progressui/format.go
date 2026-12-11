package progressui

import (
	"fmt"
	"strings"

	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

const minSingleBarWidth = 8

type styledSegment struct {
	text string
	role termstyle.Role
}

func formatProgressLine(label string, snap progressSnapshot, maxWidth, barWidth int, frameSeq uint64, st termstyle.Styler) string {
	determinate := snap.totalBytes > 0 && !snap.unknownTotal
	statsSegs, statsCols := buildProgressStatsSegments(snap, determinate)
	countText := ""
	countCols := 0
	if snap.itemCount > 1 {
		countText = fmt.Sprintf("[%d/%d]", snap.doneCount, snap.itemCount)
		countCols = len(countText) + 1
	}
	labelPart, effBar := fitSingleLineLayout(label, countCols, statsCols, maxWidth, barWidth)
	segs := make([]styledSegment, 0, 12+len(statsSegs))
	if labelPart != "" {
		segs = append(segs,
			styledSegment{text: labelPart, role: termstyle.RoleAccent},
			styledSegment{text: " ", role: termstyle.RoleNone},
		)
	}
	if countText != "" {
		segs = append(segs,
			styledSegment{text: countText, role: termstyle.RoleMuted},
			styledSegment{text: " ", role: termstyle.RoleNone},
		)
	}
	if effBar > 0 {
		segs = appendProgressBarSegments(segs, snap.bytesTransferred, snap.totalBytes, determinate, effBar, frameSeq)
		segs = append(segs, styledSegment{text: " ", role: termstyle.RoleNone})
	}
	segs = append(segs, statsSegs...)
	return renderFittedSegments(segs, maxWidth, st)
}

func buildProgressStatsSegments(snap progressSnapshot, determinate bool) ([]styledSegment, int) {
	if determinate {
		transferred := min(snap.bytesTransferred, snap.totalBytes)
		pct := (transferred * 100) / snap.totalBytes
		pctText := fmt.Sprintf("%3d%%", pct)
		bytesText := fmt.Sprintf("%s/%s", formatBytes(transferred), formatBytes(snap.totalBytes))
		segs := make([]styledSegment, 0, 7)
		segs = append(segs,
			styledSegment{text: pctText, role: percentRole(transferred, snap.totalBytes, true)},
			styledSegment{text: " ", role: termstyle.RoleNone},
			styledSegment{text: bytesText, role: termstyle.RoleNone},
		)
		cols := len(pctText) + 1 + len(bytesText)
		if snap.rateBytesPerSec > 0 {
			rateText := fmt.Sprintf("%s/s", formatBytes(snap.rateBytesPerSec))
			segs = append(segs,
				styledSegment{text: " ", role: termstyle.RoleNone},
				styledSegment{text: rateText, role: termstyle.RoleMuted},
			)
			cols += 1 + len(rateText)
			if rem := snap.totalBytes - transferred; rem > 0 {
				etaSec := (rem + snap.rateBytesPerSec - 1) / snap.rateBytesPerSec
				etaText := fmt.Sprintf("ETA %s", formatSeconds(etaSec))
				segs = append(segs,
					styledSegment{text: " ", role: termstyle.RoleNone},
					styledSegment{text: etaText, role: termstyle.RoleMuted},
				)
				cols += 1 + len(etaText)
			}
		}
		return segs, cols
	}
	bytesText := formatBytes(snap.bytesTransferred)
	segs := make([]styledSegment, 0, 3)
	segs = append(segs, styledSegment{text: bytesText, role: termstyle.RoleNone})
	cols := len(bytesText)
	if snap.rateBytesPerSec > 0 {
		rateText := fmt.Sprintf("%s/s", formatBytes(snap.rateBytesPerSec))
		segs = append(segs,
			styledSegment{text: " ", role: termstyle.RoleNone},
			styledSegment{text: rateText, role: termstyle.RoleMuted},
		)
		cols += 1 + len(rateText)
	}
	return segs, cols
}

func percentRole(done, total uint64, determinate bool) termstyle.Role {
	if determinate && total > 0 && done >= total {
		return termstyle.RoleSuccess
	}
	return termstyle.RoleHeading
}

func renderFittedSegments(segs []styledSegment, maxCols int, st termstyle.Styler) string {
	if maxCols <= 0 || len(segs) == 0 {
		return ""
	}
	if !st.Enabled() {
		var plain strings.Builder
		for _, seg := range segs {
			plain.WriteString(seg.text)
		}
		return truncateColumns(plain.String(), maxCols)
	}
	var out strings.Builder
	rem := maxCols
	for _, seg := range segs {
		if seg.text == "" || rem <= 0 {
			continue
		}
		w := stringDisplayWidth(seg.text)
		if w <= rem {
			out.WriteString(st.Paint(seg.role, seg.text))
			rem -= w
			continue
		}
		if part := truncateColumns(seg.text, rem); part != "" {
			out.WriteString(st.Paint(seg.role, part))
		}
		break
	}
	return out.String()
}

func appendProgressBarSegments(dst []styledSegment, done, total uint64, determinate bool, barWidth int, frameSeq uint64) []styledSegment {
	if determinate && total > 0 {
		return appendDeterminateBarSegments(dst, done, total, barWidth)
	}
	return appendIndeterminateBarSegments(dst, barWidth, frameSeq)
}

func appendDeterminateBarSegments(dst []styledSegment, done, total uint64, barWidth int) []styledSegment {
	clamped := min(done, total)
	filled := int((clamped * uint64(barWidth)) / total)
	fillRole := termstyle.RoleAccent
	if clamped >= total {
		fillRole = termstyle.RoleSuccess
	}
	var fillPart string
	if filled < barWidth {
		fillPart = strings.Repeat("=", filled) + ">"
	} else {
		fillPart = strings.Repeat("=", barWidth)
	}
	emptyPart := strings.Repeat(" ", barWidth-len(fillPart))
	dst = append(dst, styledSegment{text: "[", role: termstyle.RoleMuted})
	if fillPart != "" {
		dst = append(dst, styledSegment{text: fillPart, role: fillRole})
	}
	if emptyPart != "" {
		dst = append(dst, styledSegment{text: emptyPart, role: termstyle.RoleNone})
	}
	return append(dst, styledSegment{text: "]", role: termstyle.RoleMuted})
}

func appendIndeterminateBarSegments(dst []styledSegment, barWidth int, frameSeq uint64) []styledSegment {
	span := max(barWidth-3, 1)
	pos := int(frameSeq % uint64(span))
	left := min(pos, barWidth)
	sliderLen := min(3, max(barWidth-left, 0))
	right := max(barWidth-left-sliderLen, 0)
	dst = append(dst, styledSegment{text: "[", role: termstyle.RoleMuted})
	if left > 0 {
		dst = append(dst, styledSegment{text: strings.Repeat(" ", left), role: termstyle.RoleNone})
	}
	if sliderLen > 0 {
		dst = append(dst, styledSegment{text: "<=>"[:sliderLen], role: termstyle.RoleAccent})
	}
	if right > 0 {
		dst = append(dst, styledSegment{text: strings.Repeat(" ", right), role: termstyle.RoleNone})
	}
	return append(dst, styledSegment{text: "]", role: termstyle.RoleMuted})
}

func fitSingleLineLayout(label string, countCols, statsCols, maxWidth, barWidth int) (labelPart string, effBar int) {
	avail := maxWidth - countCols - statsCols
	if avail < 4 {
		return "", 0
	}
	preferredLabelCap := max(maxWidth/3, avail-barWidth-4)
	labelPart = truncateMiddleLabel(label, max(preferredLabelCap, 0))
	labelNeed := labelColsWithSpace(labelPart)
	if barAvail := avail - labelNeed - 3; barAvail >= min(barWidth, minSingleBarWidth) {
		return labelPart, min(barWidth, barAvail)
	}
	minBar := max(min(barWidth, minSingleBarWidth), 1)
	if labelBudget := avail - (minBar + 3) - 1; labelBudget > 0 && label != "" {
		labelPart = truncateMiddleLabel(label, labelBudget)
		usedLabel := labelColsWithSpace(labelPart)
		return labelPart, min(barWidth, avail-usedLabel-3)
	}
	if avail-3 >= 3 {
		return "", min(barWidth, avail-3)
	}
	return "", 0
}

func labelColsWithSpace(labelPart string) int {
	if labelPart == "" {
		return 0
	}
	return stringDisplayWidth(labelPart) + 1
}

func formatBytes(n uint64) string {
	return termkit.FormatIECCompact(n)
}

func formatSeconds(sec uint64) string {
	if sec < 60 {
		return fmt.Sprintf("%ds", sec)
	}
	if sec < 3600 {
		return fmt.Sprintf("%dm%02ds", sec/60, sec%60)
	}
	return fmt.Sprintf("%dh%02dm", sec/3600, (sec%3600)/60)
}

func sanitizeText(s string) string {
	return termkit.SanitizeTrimmed(s)
}

func truncateColumns(s string, maxCols int) string {
	return termkit.TruncateCols(s, maxCols)
}

func stringDisplayWidth(s string) int {
	return termkit.StringWidth(s)
}

func runeDisplayWidth(r rune) int {
	return termkit.RuneWidth(r)
}
