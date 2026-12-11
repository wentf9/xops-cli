package xferfmt

import (
	"fmt"
	"io/fs"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

const (
	fullwidthColonRune = rune(0xFF1A)
)

func PaintParam(st termstyle.Styler, role termstyle.Role, raw string) string {
	return termstyle.PaintBoundedParam(st, role, raw)
}

func SanitizeParam(_ termstyle.Styler, raw string) string {
	return termkit.SanitizeDisplay(raw)
}

func FormatPositiveCount(n int, st termstyle.Styler, role termstyle.Role) string {
	s := strconv.Itoa(n)
	if n > 0 && st.Enabled() {
		return st.Paint(role, s)
	}
	return s
}

func StyleBeforeArrow(line string, st termstyle.Styler, leftRole termstyle.Role) string {
	if !st.Enabled() {
		return line
	}
	left, right, ok := strings.Cut(line, " -> ")
	if !ok {
		return line
	}
	return st.Paint(leftRole, left) + " -> " + right
}

func StyleArrowSplit(line string, st termstyle.Styler, leftRole, rightRole termstyle.Role) string {
	left, right, ok := strings.Cut(line, " -> ")
	if !ok {
		return st.PaintUntrusted(leftRole, line)
	}
	return st.Paint(leftRole, left) + " -> " + st.PaintUntrusted(rightRole, right)
}

func StyleLeadingBracketBadge(line string, st termstyle.Styler, role termstyle.Role) string {
	if !st.Enabled() {
		return line
	}
	openIdx := 0
	for openIdx < len(line) && line[openIdx] == ' ' {
		openIdx++
	}
	if openIdx >= len(line) || line[openIdx] != '[' {
		return line
	}
	closeRel := strings.IndexByte(line[openIdx:], ']')
	if closeRel <= 1 {
		return line
	}
	closeIdx := openIdx + closeRel + 1
	return line[:openIdx] + st.Paint(role, line[openIdx:closeIdx]) + line[closeIdx:]
}

func StyleCardLabels(rendered string, st termstyle.Styler, labelRole termstyle.Role) string {
	if !st.Enabled() || rendered == "" {
		return rendered
	}
	lines := strings.Split(rendered, "\n")
	for i, line := range lines {
		lines[i] = styleLineLabelPrefix(line, st, labelRole)
	}
	return strings.Join(lines, "\n")
}

func styleLineLabelPrefix(line string, st termstyle.Styler, role termstyle.Role) string {
	for idx, r := range line {
		if r == ':' || r == fullwidthColonRune {
			end := idx + utf8.RuneLen(r)
			return st.Paint(role, line[:end]) + line[end:]
		}
	}
	return line
}

func FormatSFTPLSEntryLine(e engine.RemoteDirEntry, st termstyle.Styler) string {
	typeRaw := e.FileType().String()
	sizeCol := fmt.Sprintf("%10s", termkit.FormatIEC(e.Size()))
	modeRaw := fmt.Sprintf("%04o", e.Perm())
	mtimeRaw := FormatSFTPLSMTime(e.ModTime())
	cleanName := termkit.SanitizeDisplay(e.Name().String())
	if !st.Enabled() {
		return fmt.Sprintf("%-8s %s %s %-16s %s", typeRaw, sizeCol, modeRaw, mtimeRaw, cleanName)
	}
	typeCol := termkit.PadRightVisible(st.Muted(typeRaw), 8)
	modeCol := st.Muted(modeRaw)
	mtimeCol := termkit.PadRightVisible(st.Muted(mtimeRaw), 16)
	nameCol := st.Paint(SFTPEntryNameRole(e.FileType(), e.Perm()), cleanName)
	return fmt.Sprintf("%s %s %s %s %s", typeCol, sizeCol, modeCol, mtimeCol, nameCol)
}

func SFTPEntryNameRole(ft engine.RemoteFileType, perm fs.FileMode) termstyle.Role {
	switch ft {
	case engine.RemoteFileDir:
		return termstyle.RoleDir
	case engine.RemoteFileSymlink:
		return termstyle.RoleSymlink
	case engine.RemoteFileRegular:
		if perm&0o111 != 0 {
			return termstyle.RoleExecutable
		}
		return termstyle.RoleNone
	case engine.RemoteFileOther:
		return termstyle.RoleSpecial
	case engine.RemoteFileTypeInvalid:
		return termstyle.RoleNone
	default:
		return termstyle.RoleNone
	}
}
