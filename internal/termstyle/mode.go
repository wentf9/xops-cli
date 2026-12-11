package termstyle

import (
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

//xops:failclosed
type Mode uint8

const (
	ModeUnset Mode = iota
	ModeAuto
	ModeAlways
	ModeNever
)

var ErrInvalidMode = domi18n.Sentinel(domi18n.KeyCommonInvalidArgument)

func ParseMode(raw string) (Mode, error) {
	if m, ok := parseModeKeyword(raw); ok {
		return m, nil
	}
	return ModeUnset, domi18n.EF(
		ErrInvalidMode,
		domi18n.KeyCommonFieldInvalid,
		domi18n.Str("field", "color_mode"),
		domi18n.BoundStr("value", raw),
	)
}

func parseModeKeyword(raw string) (Mode, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "auto":
		return ModeAuto, true
	case "always":
		return ModeAlways, true
	case "never":
		return ModeNever, true
	default:
		return ModeUnset, false
	}
}

func (m Mode) IsValid() bool {
	switch m {
	case ModeAuto, ModeAlways, ModeNever:
		return true
	case ModeUnset:
		return false
	default:
		return false
	}
}

func (m Mode) IsZero() bool {
	return m == ModeUnset
}

func (m Mode) String() string {
	switch m {
	case ModeUnset:
		return "unset"
	case ModeAuto:
		return "auto"
	case ModeAlways:
		return "always"
	case ModeNever:
		return "never"
	default:
		return "invalid"
	}
}

//xops:failclosed
type Profile uint8

const (
	ProfileNone Profile = iota
	ProfileANSI16
	ProfileANSI256
	ProfileTrueColor
)

func (p Profile) IsValid() bool {
	switch p {
	case ProfileNone, ProfileANSI16, ProfileANSI256, ProfileTrueColor:
		return true
	default:
		return false
	}
}

func (p Profile) Enabled() bool {
	switch p {
	case ProfileANSI16, ProfileANSI256, ProfileTrueColor:
		return true
	case ProfileNone:
		return false
	default:
		return false
	}
}

func (p Profile) String() string {
	switch p {
	case ProfileNone:
		return "none"
	case ProfileANSI16:
		return "ansi16"
	case ProfileANSI256:
		return "ansi256"
	case ProfileTrueColor:
		return "truecolor"
	default:
		return "invalid"
	}
}

//xops:failclosed
type Role uint8

const (
	RoleNone Role = iota

	RoleError
	RoleErrorStrong
	RoleWarn
	RoleSuccess
	RoleInfo
	RoleChanged
	RoleDebug

	RoleHeading
	RoleTableHeader
	RoleLabel
	RoleMuted
	RoleAccent
	RoleHint

	RoleHighlight
	RoleMatch
	RoleMatchSel
	RoleDir
	RoleSymlink
	RoleExecutable
	RoleSpecial
)

func (r Role) IsValid() bool {
	switch r {
	case RoleNone,
		RoleError, RoleErrorStrong, RoleWarn, RoleSuccess, RoleInfo, RoleChanged, RoleDebug,
		RoleHeading, RoleTableHeader, RoleLabel, RoleMuted, RoleAccent, RoleHint,
		RoleHighlight, RoleMatch, RoleMatchSel,
		RoleDir, RoleSymlink, RoleExecutable, RoleSpecial:
		return true
	default:
		return false
	}
}

func (r Role) String() string {
	switch r {
	case RoleNone:
		return "none"
	case RoleError:
		return "error"
	case RoleErrorStrong:
		return "error_strong"
	case RoleWarn:
		return "warn"
	case RoleSuccess:
		return "success"
	case RoleInfo:
		return "info"
	case RoleChanged:
		return "changed"
	case RoleDebug:
		return "debug"
	case RoleHeading:
		return "heading"
	case RoleTableHeader:
		return "table_header"
	case RoleLabel:
		return "label"
	case RoleMuted:
		return "muted"
	case RoleAccent:
		return "accent"
	case RoleHint:
		return "hint"
	case RoleHighlight:
		return "highlight"
	case RoleMatch:
		return "match"
	case RoleMatchSel:
		return "match_sel"
	case RoleDir:
		return "dir"
	case RoleSymlink:
		return "symlink"
	case RoleExecutable:
		return "executable"
	case RoleSpecial:
		return "special"
	default:
		return "invalid"
	}
}

type Span struct {
	Start int
	End   int
}
