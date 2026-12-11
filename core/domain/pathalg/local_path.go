package pathalg

import (
	"cmp"
	"encoding"
	"slices"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

var (
	_ encoding.TextAppender    = LocalDir{}
	_ encoding.TextMarshaler   = LocalDir{}
	_ encoding.TextUnmarshaler = (*LocalDir)(nil)
	_ encoding.TextAppender    = LocalSourcePath{}
	_ encoding.TextMarshaler   = LocalSourcePath{}
	_ encoding.TextUnmarshaler = (*LocalSourcePath)(nil)
)

//xops:failclosed
type LocalPathKind uint8

const (
	LocalPathInvalid      LocalPathKind = 0
	LocalPathPOSIXAbs     LocalPathKind = 1
	LocalPathWindowsDrive LocalPathKind = 2
	LocalPathRelative     LocalPathKind = 3
)

func (k LocalPathKind) String() string {
	switch k {
	case LocalPathPOSIXAbs:
		return "posix_abs"
	case LocalPathWindowsDrive:
		return "windows_drive"
	case LocalPathRelative:
		return "relative"
	default:
		return "invalid"
	}
}

//xops:opaque
//xops:failclosed
type LocalDir struct {
	canon string
	kind  LocalPathKind
	drive byte
}

func ParseLocalDir(raw string) (LocalDir, error) {
	canon, kind, drive, err := parseLocalPath(raw, true, LocalPathFlavorInvalid)
	if err != nil {
		return LocalDir{}, domi18n.WrapSentinel(ErrInvalidLocalDir, err)
	}
	return LocalDir{canon: canon, kind: kind, drive: drive}, nil
}

func ParseLocalDirFor(raw string, flavor LocalPathFlavor) (LocalDir, error) {
	if !flavor.IsValid() {
		return LocalDir{}, domi18n.EF(ErrInvalidLocalDir, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "local_path_flavor"))
	}
	canon, kind, drive, err := parseLocalPath(raw, true, flavor)
	if err != nil {
		return LocalDir{}, domi18n.WrapSentinel(ErrInvalidLocalDir, err)
	}
	return LocalDir{canon: canon, kind: kind, drive: drive}, nil
}

func (d LocalDir) IsValid() bool { return d.kind != LocalPathInvalid }

func (d LocalDir) IsZero() bool { return d.kind == LocalPathInvalid }

func (d LocalDir) Kind() LocalPathKind { return d.kind }

func (d LocalDir) IsAbs() bool {
	return d.kind == LocalPathPOSIXAbs || d.kind == LocalPathWindowsDrive
}

func (d LocalDir) Drive() (byte, bool) {
	if d.kind != LocalPathWindowsDrive {
		return 0, false
	}
	return d.drive, true
}

func (d LocalDir) String() string { return d.canon }

func (d LocalDir) JoinComponent(name string) (LocalDir, error) {
	return d.JoinComponentFor(name, LocalPathFlavorWindows)
}

func (d LocalDir) JoinComponentFor(name string, flavor LocalPathFlavor) (LocalDir, error) {
	if !d.IsValid() {
		return LocalDir{}, domi18n.EF(ErrInvalidLocalDir, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "local_dir"))
	}
	if !flavor.IsValid() {
		return LocalDir{}, domi18n.EF(ErrInvalidLocalDir, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "local_path_flavor"))
	}
	if d.kind == LocalPathWindowsDrive {
		flavor = LocalPathFlavorWindows
	}
	if err := ValidateLocalComponentFor(name, flavor); err != nil {
		return LocalDir{}, domi18n.WrapSentinel(ErrInvalidLocalDir, err)
	}
	return joinLocalDirRel(d, name)
}

func (d LocalDir) JoinDest(dest LocalRootedDest) (LocalDir, error) {
	if !d.IsValid() {
		return LocalDir{}, domi18n.EF(ErrInvalidLocalDir, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "local_dir"))
	}
	if !dest.IsValid() {
		return LocalDir{}, domi18n.WrapSentinel(ErrInvalidLocalDir, ErrInvalidLocalDest)
	}
	if d.kind == LocalPathWindowsDrive {
		for seg := range strings.SplitSeq(dest.rel, "/") {
			if err := ValidateLocalComponentFor(seg, LocalPathFlavorWindows); err != nil {
				return LocalDir{}, domi18n.WrapSentinel(ErrInvalidLocalDir, err)
			}
		}
	}
	return joinLocalDirRel(d, dest.rel)
}

func joinLocalDirRel(d LocalDir, rel string) (LocalDir, error) {
	var joined string
	switch {
	case d.canon == ".":
		if d.kind == LocalPathRelative && hasWindowsDrivePrefix(rel) {
			joined = "./" + rel
		} else {
			joined = rel
		}
	case strings.HasSuffix(d.canon, "/"):
		joined = d.canon + rel
	default:
		joined = d.canon + "/" + rel
	}
	if len(joined) > MaxLocalPathBytes {
		return LocalDir{}, domi18n.EF(ErrInvalidLocalDir, domi18n.KeyCommonSizeLimit, domi18n.Str("kind", "local_dir"), domi18n.Int("size", len(joined)), domi18n.Int("limit", MaxLocalPathBytes))
	}
	return LocalDir{canon: joined, kind: d.kind, drive: d.drive}, nil
}

func (d LocalDir) Equal(other LocalDir) bool {
	return d.IsValid() && other.IsValid() && d.kind == other.kind && d.drive == other.drive && d.canon == other.canon
}

func (d LocalDir) Compare(other LocalDir) int {
	if c := cmp.Compare(d.kind, other.kind); c != 0 {
		return c
	}
	return cmp.Compare(d.canon, other.canon)
}

func (d LocalDir) AppendText(b []byte) ([]byte, error) {
	if !d.IsValid() {
		return nil, ErrInvalidLocalDir
	}
	return append(b, d.canon...), nil
}

func (d LocalDir) MarshalText() ([]byte, error) { return d.AppendText(nil) }

func (d *LocalDir) UnmarshalText(text []byte) error {
	if d == nil {
		return ErrNilReceiver
	}
	parsed, err := ParseLocalDir(string(text))
	if err != nil {
		*d = LocalDir{}
		return err
	}
	*d = parsed
	return nil
}

//xops:opaque
//xops:failclosed
type LocalSourcePath struct {
	canon string
	kind  LocalPathKind
	drive byte
}

func ParseLocalSourcePath(raw string) (LocalSourcePath, error) {
	canon, kind, drive, err := parseLocalPath(raw, false, LocalPathFlavorInvalid)
	if err != nil {
		return LocalSourcePath{}, domi18n.WrapSentinel(ErrInvalidLocalSource, err)
	}
	return LocalSourcePath{canon: canon, kind: kind, drive: drive}, nil
}

func ParseLocalSourcePathFor(raw string, flavor LocalPathFlavor) (LocalSourcePath, error) {
	if !flavor.IsValid() {
		return LocalSourcePath{}, domi18n.EF(ErrInvalidLocalSource, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "local_path_flavor"))
	}
	canon, kind, drive, err := parseLocalPath(raw, false, flavor)
	if err != nil {
		return LocalSourcePath{}, domi18n.WrapSentinel(ErrInvalidLocalSource, err)
	}
	return LocalSourcePath{canon: canon, kind: kind, drive: drive}, nil
}

func (s LocalSourcePath) IsValid() bool { return s.kind != LocalPathInvalid }

func (s LocalSourcePath) IsZero() bool { return s.kind == LocalPathInvalid }

func (s LocalSourcePath) Kind() LocalPathKind { return s.kind }

func (s LocalSourcePath) IsAbs() bool {
	return s.kind == LocalPathPOSIXAbs || s.kind == LocalPathWindowsDrive
}

func (s LocalSourcePath) Drive() (byte, bool) {
	if s.kind != LocalPathWindowsDrive {
		return 0, false
	}
	return s.drive, true
}

func (s LocalSourcePath) String() string { return s.canon }

func (s LocalSourcePath) Base() string {
	if !s.IsValid() {
		return ""
	}
	if idx := strings.LastIndexByte(s.canon, '/'); idx >= 0 {
		return s.canon[idx+1:]
	}
	return s.canon
}

func (s LocalSourcePath) Dir() LocalDir {
	if !s.IsValid() {
		return LocalDir{}
	}
	idx := strings.LastIndexByte(s.canon, '/')
	switch s.kind {
	case LocalPathPOSIXAbs:
		if idx <= 0 {
			return LocalDir{canon: "/", kind: LocalPathPOSIXAbs}
		}
		return LocalDir{canon: s.canon[:idx], kind: LocalPathPOSIXAbs}
	case LocalPathWindowsDrive:
		if idx <= 2 {
			return LocalDir{canon: s.canon[:3], kind: LocalPathWindowsDrive, drive: s.drive}
		}
		return LocalDir{canon: s.canon[:idx], kind: LocalPathWindowsDrive, drive: s.drive}
	case LocalPathRelative:
		if idx < 0 {
			return LocalDir{canon: ".", kind: LocalPathRelative}
		}
		return LocalDir{canon: s.canon[:idx], kind: LocalPathRelative}
	default:
		return LocalDir{}
	}
}

func (s LocalSourcePath) Equal(other LocalSourcePath) bool {
	return s.IsValid() && other.IsValid() && s.kind == other.kind && s.drive == other.drive && s.canon == other.canon
}

func (s LocalSourcePath) Compare(other LocalSourcePath) int {
	if c := cmp.Compare(s.kind, other.kind); c != 0 {
		return c
	}
	return cmp.Compare(s.canon, other.canon)
}

func (s LocalSourcePath) AppendText(b []byte) ([]byte, error) {
	if !s.IsValid() {
		return nil, ErrInvalidLocalSource
	}
	return append(b, s.canon...), nil
}

func (s LocalSourcePath) MarshalText() ([]byte, error) { return s.AppendText(nil) }

func (s *LocalSourcePath) UnmarshalText(text []byte) error {
	if s == nil {
		return ErrNilReceiver
	}
	parsed, err := ParseLocalSourcePath(string(text))
	if err != nil {
		*s = LocalSourcePath{}
		return err
	}
	*s = parsed
	return nil
}

func parseLocalPath(raw string, allowRootOrDot bool, flavor LocalPathFlavor) (canon string, kind LocalPathKind, drive byte, err error) {
	if raw == "" {
		return "", LocalPathInvalid, 0, domi18n.E(domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "local_path"))
	}
	if len(raw) > MaxLocalPathBytes {
		return "", LocalPathInvalid, 0, domi18n.E(domi18n.KeyCommonSizeLimit, domi18n.Str("kind", "local_path"), domi18n.Int("size", len(raw)), domi18n.Int("limit", MaxLocalPathBytes))
	}
	if hasForbiddenPathText(raw) {
		return "", LocalPathInvalid, 0, domi18n.E(domi18n.KeyCommonInvalidTextChars, domi18n.Str("field", "local_path"))
	}
	if hasDisallowedLocalPrefix(raw) {
		return "", LocalPathInvalid, 0, domi18n.E(domi18n.KeyCommonPathForbidden, domi18n.BoundStr("path", raw), domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyPathalgReasonDisallowedPfx)))
	}
	if hasWindowsDrivePrefix(raw) {
		return parseWindowsDriveLocalPath(raw, allowRootOrDot)
	}
	if strings.HasPrefix(raw, "/") {
		return parsePOSIXAbsLocalPath(raw, allowRootOrDot, flavor)
	}
	return parseRelativeLocalPath(raw, allowRootOrDot, flavor)
}

func hasWindowsDrivePrefix(raw string) bool {
	return len(raw) >= 2 && isASCIIAlpha(raw[0]) && raw[1] == ':'
}

func hasDisallowedLocalPrefix(raw string) bool {
	if strings.HasPrefix(raw, `\`) || strings.HasPrefix(raw, "//") {
		return true
	}
	return strings.HasPrefix(raw, "/??/") || raw == "/??"
}

func parseWindowsDriveLocalPath(raw string, allowRoot bool) (string, LocalPathKind, byte, error) {
	if len(raw) < 3 || (raw[2] != '\\' && raw[2] != '/') {
		return "", LocalPathInvalid, 0, domi18n.E(domi18n.KeyCommonPathForbidden, domi18n.BoundStr("path", raw), domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyPathalgReasonDriveRelative)))
	}
	drive := toUpperASCII(raw[0])
	rest := strings.ReplaceAll(raw[3:], "\\", "/")
	segs, err := parseLocalSegments(rest, LocalPathFlavorWindows)
	if err != nil {
		return "", LocalPathInvalid, 0, err
	}
	if len(segs) == 0 {
		if !allowRoot {
			return "", LocalPathInvalid, 0, domi18n.E(domi18n.KeyCommonPathForbidden, domi18n.BoundStr("path", raw), domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyPathalgReasonBareDriveRoot)))
		}
		return string([]byte{drive, ':', '/'}), LocalPathWindowsDrive, drive, nil
	}
	return string([]byte{drive, ':', '/'}) + strings.Join(segs, "/"), LocalPathWindowsDrive, drive, nil
}

func parsePOSIXAbsLocalPath(raw string, allowRoot bool, flavor LocalPathFlavor) (string, LocalPathKind, byte, error) {
	if strings.ContainsRune(raw, '\\') {
		return "", LocalPathInvalid, 0, domi18n.E(domi18n.KeyPathalgForbiddenChar, domi18n.BoundStr("value", raw), domi18n.Str("char", `\`))
	}
	segFlavor := LocalPathFlavorPOSIX
	if flavor == LocalPathFlavorWindows {
		segFlavor = LocalPathFlavorWindows
	}
	segs, err := parseLocalSegments(raw[1:], segFlavor)
	if err != nil {
		return "", LocalPathInvalid, 0, err
	}
	if len(segs) == 0 {
		if !allowRoot {
			return "", LocalPathInvalid, 0, domi18n.E(domi18n.KeyCommonPathForbidden, domi18n.BoundStr("path", raw), domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyPathalgReasonBareRoot)))
		}
		return "/", LocalPathPOSIXAbs, 0, nil
	}
	return "/" + strings.Join(segs, "/"), LocalPathPOSIXAbs, 0, nil
}

func parseRelativeLocalPath(raw string, allowDot bool, flavor LocalPathFlavor) (string, LocalPathKind, byte, error) {
	hasBackslash := strings.ContainsRune(raw, '\\')
	normalized := strings.ReplaceAll(raw, "\\", "/")
	segFlavor := LocalPathFlavorPOSIX
	if flavor == LocalPathFlavorWindows || hasBackslash {
		segFlavor = LocalPathFlavorWindows
	}
	segs, err := parseLocalSegments(normalized, segFlavor)
	if err != nil {
		return "", LocalPathInvalid, 0, err
	}
	if len(segs) == 0 {
		if !allowDot {
			return "", LocalPathInvalid, 0, domi18n.E(domi18n.KeyCommonPathForbidden, domi18n.BoundStr("path", raw), domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyPathalgReasonCurrentDir)))
		}
		return ".", LocalPathRelative, 0, nil
	}
	joined := strings.Join(segs, "/")
	if hasWindowsDrivePrefix(segs[0]) {
		if len(joined)+2 > MaxLocalPathBytes {
			return "", LocalPathInvalid, 0, domi18n.E(domi18n.KeyCommonSizeLimit, domi18n.Str("kind", "local_path"), domi18n.Int("size", len(joined)+2), domi18n.Int("limit", MaxLocalPathBytes))
		}
		return "./" + joined, LocalPathRelative, 0, nil
	}
	return joined, LocalPathRelative, 0, nil
}

func parseLocalSegments(rest string, segFlavor LocalPathFlavor) ([]string, error) {
	var out []string
	for seg := range strings.SplitSeq(rest, "/") {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			return nil, domi18n.E(domi18n.KeyPathalgTraversalForbidden, domi18n.Str("segment", ".."))
		}
		if err := ValidateLocalComponentFor(seg, segFlavor); err != nil {
			return nil, err
		}
		out = append(out, seg)
	}
	return slices.Clip(out), nil
}
