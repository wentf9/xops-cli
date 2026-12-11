package progressui

import (
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/wentf9/xops-cli/internal/termstyle"
)

const (
	ellipsisPrefix          = "\u2026"
	dualFileKeyword         = "File:"
	dualFilePrefix          = dualFileKeyword + " "
	dualTotalKeyword        = "Total"
	dualMinRegularBar       = 8
	dualMinNarrowBar        = 4
	dualFileBarCapMax       = 16
	dualFileBarCapMin       = 12
	dualMinNameReserve      = 12
	barWithSpaceBracketCols = 3
	barBracketCols          = 2
)

func formatDualProgressLines(label string, snap progressSnapshot, maxCols, barWidth int, frameSeq uint64, st termstyle.Styler) (line1, line2 string) {
	line1 = formatTotalLine(label, snap, maxCols, barWidth, frameSeq, st)
	line2 = formatFileLine(snap, maxCols, barWidth, frameSeq, st)
	return line1, line2
}

type totalLineParts struct {
	label       string
	pct         string
	bytes       string
	rate        string
	eta         string
	count       string
	determinate bool
}

func buildTotalLineParts(label string, snap progressSnapshot, maxCols int) totalLineParts {
	parts := totalLineParts{
		label: truncateMiddleLabel(label, max(maxCols/4, 1)),
		count: fmt.Sprintf("[%d/%d]", snap.filesCompleted, snap.filesTotal),
	}
	if snap.totalBytes > 0 && !snap.unknownTotal {
		parts.determinate = true
		transferred := min(snap.bytesTransferred, snap.totalBytes)
		parts.pct = fmt.Sprintf("%d%%", (transferred*100)/snap.totalBytes)
		parts.bytes = fmt.Sprintf("%s/%s", formatBytes(transferred), formatBytes(snap.totalBytes))
		if snap.rateBytesPerSec > 0 {
			parts.rate = formatBytes(snap.rateBytesPerSec) + "/s"
			if rem := snap.totalBytes - transferred; rem > 0 {
				etaSec := (rem + snap.rateBytesPerSec - 1) / snap.rateBytesPerSec
				parts.eta = "ETA " + formatSeconds(etaSec)
			}
		}
		return parts
	}
	parts.bytes = formatBytes(snap.bytesTransferred)
	if snap.rateBytesPerSec > 0 {
		parts.rate = formatBytes(snap.rateBytesPerSec) + "/s"
	}
	return parts
}

type totalLineTier struct {
	useLabel bool
	useBytes bool
	useRate  bool
	useETA   bool
	minBar   int
}

func formatTotalLine(label string, snap progressSnapshot, maxCols, barWidth int, frameSeq uint64, st termstyle.Styler) string {
	parts := buildTotalLineParts(label, snap, maxCols)
	tiers := [...]totalLineTier{
		{useLabel: true, useBytes: true, useRate: true, useETA: true, minBar: dualMinRegularBar},
		{useLabel: true, useBytes: true, useRate: true, useETA: false, minBar: dualMinRegularBar},
		{useLabel: true, useBytes: true, useRate: false, useETA: false, minBar: dualMinRegularBar},
		{useLabel: false, useBytes: true, useRate: false, useETA: false, minBar: dualMinRegularBar},
		{useLabel: false, useBytes: true, useRate: false, useETA: false, minBar: dualMinNarrowBar},
		{useLabel: false, useBytes: true, useRate: false, useETA: false, minBar: 0},
		{useLabel: false, useBytes: false, useRate: false, useETA: false, minBar: 0},
	}
	for _, tier := range tiers {
		if segs, ok := tryComposeTotalLine(parts, snap, tier, maxCols, barWidth, frameSeq); ok {
			return renderFittedSegments(segs, maxCols, st)
		}
	}
	segs := make([]styledSegment, 0, 5)
	segs = append(segs, styledSegment{text: dualTotalKeyword, role: termstyle.RoleHeading})
	segs = appendSpacedSeg(segs, parts.pct, percentRole(snap.bytesTransferred, snap.totalBytes, parts.determinate))
	segs = appendSpacedSeg(segs, parts.count, termstyle.RoleMuted)
	return renderFittedSegments(segs, maxCols, st)
}

func tryComposeTotalLine(
	parts totalLineParts,
	snap progressSnapshot,
	tier totalLineTier,
	maxCols, barWidth int,
	frameSeq uint64,
) ([]styledSegment, bool) {
	prefix := dualTotalKeyword
	if tier.useLabel && parts.label != "" {
		prefix = parts.label + " " + dualTotalKeyword
	}
	tail := buildTotalTail(parts, tier)
	baseCols := stringDisplayWidth(prefix) + 1 + stringDisplayWidth(tail)
	barW := 0
	if tier.minBar > 0 {
		availBar := maxCols - baseCols - barWithSpaceBracketCols
		if availBar < tier.minBar {
			return nil, false
		}
		barW = min(barWidth, availBar)
	} else if baseCols > maxCols {
		return nil, false
	}
	segs := make([]styledSegment, 0, 18)
	if tier.useLabel && parts.label != "" {
		segs = append(segs,
			styledSegment{text: parts.label, role: termstyle.RoleAccent},
			styledSegment{text: " ", role: termstyle.RoleNone},
		)
	}
	segs = append(segs, styledSegment{text: dualTotalKeyword, role: termstyle.RoleHeading})
	if barW > 0 {
		segs = append(segs, styledSegment{text: " ", role: termstyle.RoleNone})
		segs = appendProgressBarSegments(segs, snap.bytesTransferred, snap.totalBytes, parts.determinate, barW, frameSeq)
	}
	segs = appendTotalTailSegments(segs, parts, snap, tier)
	return segs, true
}

func appendTotalTailSegments(dst []styledSegment, parts totalLineParts, snap progressSnapshot, tier totalLineTier) []styledSegment {
	dst = appendSpacedSeg(dst, parts.pct, percentRole(snap.bytesTransferred, snap.totalBytes, parts.determinate))
	if tier.useBytes {
		dst = appendSpacedSeg(dst, parts.bytes, termstyle.RoleNone)
	}
	if tier.useRate {
		dst = appendSpacedSeg(dst, parts.rate, termstyle.RoleMuted)
	}
	if tier.useETA {
		dst = appendSpacedSeg(dst, parts.eta, termstyle.RoleMuted)
	}
	return appendSpacedSeg(dst, parts.count, termstyle.RoleMuted)
}

func buildTotalTail(parts totalLineParts, tier totalLineTier) string {
	var b strings.Builder
	appendToken(&b, parts.pct)
	if tier.useBytes {
		appendToken(&b, parts.bytes)
	}
	if tier.useRate {
		appendToken(&b, parts.rate)
	}
	if tier.useETA {
		appendToken(&b, parts.eta)
	}
	appendToken(&b, parts.count)
	return b.String()
}

type fileLineTier struct {
	useBar   bool
	useBytes bool
	minBar   int
	relaxed  bool
}

func formatFileLine(snap progressSnapshot, maxCols, barWidth int, frameSeq uint64, st termstyle.Styler) string {
	determinate := snap.fileTotalBytes > 0
	var pct, bytesText string
	if determinate {
		done := min(snap.fileBytesTransferred, snap.fileTotalBytes)
		pct = fmt.Sprintf("%d%%", (done*100)/snap.fileTotalBytes)
		bytesText = fmt.Sprintf("%s/%s", formatBytes(done), formatBytes(snap.fileTotalBytes))
	} else {
		bytesText = formatBytes(snap.fileBytesTransferred)
	}
	fileBarMax := min(max(barWidth/2, dualFileBarCapMin), dualFileBarCapMax)
	minName := min(stringDisplayWidth(snap.filePath), dualMinNameReserve)
	tiers := [...]fileLineTier{
		{useBar: true, useBytes: true, minBar: dualMinRegularBar},
		{useBar: true, useBytes: true, minBar: dualMinNarrowBar},
		{useBar: false, useBytes: true, minBar: 0},
		{useBar: false, useBytes: false, minBar: 0, relaxed: true},
	}
	for _, tier := range tiers {
		if segs, ok := tryComposeFileLine(snap, pct, bytesText, determinate, minName, fileBarMax, tier, maxCols, frameSeq); ok {
			return renderFittedSegments(segs, maxCols, st)
		}
	}
	nameRoom := max(maxCols-len(dualFilePrefix), 1)
	name := truncatePathTail(snap.filePath, nameRoom)
	segs := []styledSegment{
		{text: dualFileKeyword, role: termstyle.RoleHeading},
		{text: " ", role: termstyle.RoleNone},
		{text: name, role: termstyle.RoleAccent},
	}
	return renderFittedSegments(segs, maxCols, st)
}

func tryComposeFileLine(
	snap progressSnapshot,
	pct, bytesText string,
	determinate bool,
	minName, fileBarMax int,
	tier fileLineTier,
	maxCols int,
	frameSeq uint64,
) ([]styledSegment, bool) {
	reqName := minName
	if tier.relaxed {
		reqName = 1
	}
	fixedTail := buildFileFixedTail(pct, bytesText, tier.useBytes)
	fixedCols := len(dualFilePrefix) + tailWidthWithSpace(fixedTail)
	barW := 0
	var nameRoom int
	if tier.useBar {
		avail := maxCols - fixedCols - reqName - barWithSpaceBracketCols
		if avail < tier.minBar {
			return nil, false
		}
		barW = min(fileBarMax, avail)
		suffixCols := fileSuffixDisplayWidth(pct, barW, bytesText, tier.useBytes)
		nameRoom = maxCols - len(dualFilePrefix) - (1 + suffixCols)
	} else {
		nameRoom = maxCols - fixedCols
		if nameRoom < reqName {
			return nil, false
		}
	}
	name := truncatePathTail(snap.filePath, nameRoom)
	segs := make([]styledSegment, 0, 14)
	segs = append(segs,
		styledSegment{text: dualFileKeyword, role: termstyle.RoleHeading},
		styledSegment{text: " ", role: termstyle.RoleNone},
	)
	if name != "" {
		segs = append(segs, styledSegment{text: name, role: termstyle.RoleAccent})
	}
	segs = appendSpacedSeg(segs, pct, percentRole(snap.fileBytesTransferred, snap.fileTotalBytes, determinate))
	if barW > 0 {
		segs = append(segs, styledSegment{text: " ", role: termstyle.RoleNone})
		segs = appendProgressBarSegments(segs, snap.fileBytesTransferred, snap.fileTotalBytes, determinate, barW, frameSeq)
	}
	if tier.useBytes {
		segs = appendSpacedSeg(segs, bytesText, termstyle.RoleNone)
	}
	return segs, true
}

func fileSuffixDisplayWidth(pct string, barW int, bytesText string, useBytes bool) int {
	cols := barW + barBracketCols
	if pct != "" {
		cols += stringDisplayWidth(pct) + 1
	}
	if useBytes && bytesText != "" {
		cols += 1 + stringDisplayWidth(bytesText)
	}
	return cols
}

func appendSpacedSeg(dst []styledSegment, text string, role termstyle.Role) []styledSegment {
	if text == "" {
		return dst
	}
	return append(dst,
		styledSegment{text: " ", role: termstyle.RoleNone},
		styledSegment{text: text, role: role},
	)
}

func buildFileFixedTail(pct, bytesText string, useBytes bool) string {
	if !useBytes {
		return pct
	}
	return joinNonEmpty(" ", pct, bytesText)
}

func tailWidthWithSpace(tail string) int {
	if tail == "" {
		return 0
	}
	return 1 + stringDisplayWidth(tail)
}

func truncatePathTail(path string, maxCols int) string {
	if maxCols <= 0 || path == "" {
		return ""
	}
	if stringDisplayWidth(path) <= maxCols {
		return path
	}
	if maxCols == 1 {
		return ellipsisPrefix
	}
	if seg, ok := fitTrailingPathSegments(path, maxCols); ok {
		return seg
	}
	base := path
	if sep := strings.LastIndexAny(path, "/\\"); sep >= 0 && sep+1 < len(path) {
		base = path[sep+1:]
	}
	return ellipsisPrefix + tailColumns(base, maxCols-1)
}

func fitTrailingPathSegments(path string, maxCols int) (string, bool) {
	for i := 0; i < len(path); i++ {
		if path[i] != '/' && path[i] != '\\' {
			continue
		}
		if i == 0 || i+1 >= len(path) {
			continue
		}
		cand := ellipsisPrefix + path[i:]
		if stringDisplayWidth(cand) <= maxCols {
			return cand, true
		}
	}
	return "", false
}

func tailColumns(s string, maxCols int) string {
	if maxCols <= 0 || s == "" {
		return ""
	}
	used := 0
	cut := len(s)
	for i := len(s); i > 0; {
		r, sz := utf8.DecodeLastRuneInString(s[:i])
		w := runeDisplayWidth(r)
		if used+w > maxCols {
			break
		}
		used += w
		i -= sz
		if w > 0 {
			cut = i
		}
	}
	return s[cut:]
}

func appendToken(b *strings.Builder, tok string) {
	if tok == "" {
		return
	}
	if b.Len() > 0 {
		b.WriteByte(' ')
	}
	b.WriteString(tok)
}

func joinNonEmpty(sep string, parts ...string) string {
	var b strings.Builder
	for _, p := range parts {
		if p == "" {
			continue
		}
		if b.Len() > 0 {
			b.WriteString(sep)
		}
		b.WriteString(p)
	}
	return b.String()
}
