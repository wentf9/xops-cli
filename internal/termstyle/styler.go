package termstyle

import (
	"hash/fnv"
	"slices"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/security"
)

const (
	sgrReset = "\x1b[0m"

	sgrFgCyan       = "\x1b[36m"
	sgrFgGreen      = "\x1b[32m"
	sgrFgYellow     = "\x1b[33m"
	sgrFgBlue       = "\x1b[34m"
	sgrFgMagenta    = "\x1b[35m"
	sgrFgBrightCyan = "\x1b[96m"

	sgrParamReserveBytes = 32
	MaxBoundedParamBytes = domi18n.MaxParamStringBytes - sgrParamReserveBytes
)

func PaintBoundedParam(st Styler, role Role, raw string) string {
	clean := domi18n.BoundDisplayText(security.StripTerminalEscapes(raw, security.TerminalStripOptions{}), MaxBoundedParamBytes)
	if !st.Enabled() {
		return clean
	}
	return st.Paint(role, clean)
}

//xops:opaque
//xops:failclosed
type Styler struct {
	profile Profile
}

func NewStyler(profile Profile) Styler {
	if !profile.IsValid() {
		return Styler{}
	}
	return Styler{profile: profile}
}

func Disabled() Styler {
	return Styler{}
}

func (s Styler) Enabled() bool {
	return s.profile.Enabled()
}

func (s Styler) Profile() Profile {
	if !s.profile.IsValid() {
		return ProfileNone
	}
	return s.profile
}

func (s Styler) Paint(role Role, text string) string {
	if !s.Enabled() || text == "" || role == RoleNone || !role.IsValid() {
		return text
	}
	open := roleSGROpen(role)
	if open == "" {
		return text
	}
	if !strings.ContainsRune(text, '\n') {
		return open + text + sgrReset
	}
	return paintLines(open, text)
}

func paintLines(open, text string) string {
	var b strings.Builder
	lineCount := strings.Count(text, "\n") + 1
	b.Grow(len(text) + lineCount*(len(open)+len(sgrReset)))
	rest := text
	for {
		line, after, hasNL := strings.Cut(rest, "\n")
		body, hasCR := strings.CutSuffix(line, "\r")
		if body != "" {
			b.WriteString(open)
			b.WriteString(body)
			b.WriteString(sgrReset)
		}
		if hasCR {
			b.WriteByte('\r')
		}
		if !hasNL {
			break
		}
		b.WriteByte('\n')
		rest = after
	}
	return b.String()
}

func (s Styler) PaintUntrusted(role Role, raw string) string {
	clean := security.StripTerminalEscapes(raw, security.TerminalStripOptions{})
	return s.Paint(role, clean)
}

func (s Styler) PaintSpans(runes []rune, spans []Span, baseRole, matchRole Role) string {
	if len(runes) == 0 {
		return ""
	}
	if !s.Enabled() {
		return string(runes)
	}
	merged := normalizeSpans(spans, len(runes))
	if len(merged) == 0 {
		return s.Paint(baseRole, string(runes))
	}
	var b strings.Builder
	pos := 0
	for _, sp := range merged {
		if sp.Start > pos {
			b.WriteString(s.Paint(baseRole, string(runes[pos:sp.Start])))
		}
		b.WriteString(s.Paint(matchRole, string(runes[sp.Start:sp.End])))
		pos = sp.End
	}
	if pos < len(runes) {
		b.WriteString(s.Paint(baseRole, string(runes[pos:])))
	}
	return b.String()
}

func normalizeSpans(spans []Span, limit int) []Span {
	if len(spans) == 0 || limit <= 0 {
		return nil
	}
	norm := make([]Span, 0, len(spans))
	for _, sp := range spans {
		start := max(sp.Start, 0)
		end := min(sp.End, limit)
		if start < end {
			norm = append(norm, Span{Start: start, End: end})
		}
	}
	if len(norm) <= 1 {
		return norm
	}
	sortSpans(norm)
	return mergeSpans(norm)
}

func sortSpans(spans []Span) {
	slices.SortFunc(spans, func(a, b Span) int {
		if a.Start != b.Start {
			if a.Start < b.Start {
				return -1
			}
			return 1
		}
		if a.End < b.End {
			return -1
		}
		if a.End > b.End {
			return 1
		}
		return 0
	})
}

func mergeSpans(sorted []Span) []Span {
	merged := sorted[:0]
	for _, sp := range sorted {
		if len(merged) == 0 || sp.Start > merged[len(merged)-1].End {
			merged = append(merged, sp)
			continue
		}
		if sp.End > merged[len(merged)-1].End {
			merged[len(merged)-1].End = sp.End
		}
	}
	return merged
}

func (s Styler) HostPrefix(label string) string {
	clean := security.StripTerminalEscapes(label, security.TerminalStripOptions{})
	if clean == "" {
		return ""
	}
	bracketed := "[" + clean + "]"
	if !s.Enabled() {
		return bracketed
	}
	return hostPrefixSGROpen(clean) + bracketed + sgrReset
}

func hostPrefixSGROpen(clean string) string {
	h := fnv.New32a()
	_, _ = h.Write([]byte(clean))
	switch h.Sum32() % 6 {
	case 0:
		return sgrFgCyan
	case 1:
		return sgrFgGreen
	case 2:
		return sgrFgYellow
	case 3:
		return sgrFgBlue
	case 4:
		return sgrFgMagenta
	default:
		return sgrFgBrightCyan
	}
}

func roleSGROpen(role Role) string {
	switch role {
	case RoleError:
		return "\x1b[31m"
	case RoleErrorStrong:
		return "\x1b[1;31m"
	case RoleWarn:
		return "\x1b[33m"
	case RoleSuccess:
		return "\x1b[32m"
	case RoleInfo:
		return "\x1b[34m"
	case RoleChanged:
		return "\x1b[36m"
	case RoleDebug:
		return "\x1b[2m"
	case RoleHeading:
		return "\x1b[1m"
	case RoleTableHeader:
		return "\x1b[2m"
	case RoleLabel:
		return "\x1b[2m"
	case RoleMuted:
		return "\x1b[2m"
	case RoleAccent:
		return "\x1b[36m"
	case RoleHint:
		return "\x1b[36m"
	case RoleHighlight:
		return "\x1b[7m"
	case RoleMatch:
		return "\x1b[1;4m"
	case RoleMatchSel:
		return "\x1b[7;1;4m"
	case RoleDir:
		return "\x1b[1;34m"
	case RoleSymlink:
		return "\x1b[36m"
	case RoleExecutable:
		return "\x1b[32m"
	case RoleSpecial:
		return "\x1b[33m"
	case RoleNone:
		return ""
	default:
		return ""
	}
}

func (s Styler) Error(text string) string { return s.Paint(RoleError, text) }

func (s Styler) ErrorStrong(text string) string { return s.Paint(RoleErrorStrong, text) }

func (s Styler) Warn(text string) string { return s.Paint(RoleWarn, text) }

func (s Styler) Success(text string) string { return s.Paint(RoleSuccess, text) }

func (s Styler) Info(text string) string { return s.Paint(RoleInfo, text) }

func (s Styler) Changed(text string) string { return s.Paint(RoleChanged, text) }

func (s Styler) Debug(text string) string { return s.Paint(RoleDebug, text) }

func (s Styler) Heading(text string) string { return s.Paint(RoleHeading, text) }

func (s Styler) TableHeader(text string) string { return s.Paint(RoleTableHeader, text) }

func (s Styler) Label(text string) string { return s.Paint(RoleLabel, text) }

func (s Styler) Muted(text string) string { return s.Paint(RoleMuted, text) }

func (s Styler) Accent(text string) string { return s.Paint(RoleAccent, text) }

func (s Styler) Hint(text string) string { return s.Paint(RoleHint, text) }

func (s Styler) Highlight(text string) string { return s.Paint(RoleHighlight, text) }

func (s Styler) Dir(text string) string { return s.Paint(RoleDir, text) }

func (s Styler) Symlink(text string) string { return s.Paint(RoleSymlink, text) }

func (s Styler) Executable(text string) string { return s.Paint(RoleExecutable, text) }

func (s Styler) Special(text string) string { return s.Paint(RoleSpecial, text) }
