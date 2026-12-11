package pathalg

import (
	"cmp"
	"encoding"
	"path"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

var (
	_ encoding.TextAppender    = RemoteName{}
	_ encoding.TextMarshaler   = RemoteName{}
	_ encoding.TextUnmarshaler = (*RemoteName)(nil)
	_ encoding.TextAppender    = RemotePath{}
	_ encoding.TextMarshaler   = RemotePath{}
	_ encoding.TextUnmarshaler = (*RemotePath)(nil)
)

//xops:opaque
//xops:failclosed
type RemoteName struct {
	name string
}

func ParseRemoteName(raw string) (RemoteName, error) {
	if raw == "" {
		return RemoteName{}, domi18n.EF(ErrInvalidRemoteName, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "remote_name"))
	}
	if len(raw) > MaxComponentBytes {
		return RemoteName{}, domi18n.EF(ErrInvalidRemoteName, domi18n.KeyCommonSizeLimit, domi18n.Str("kind", "remote_name"), domi18n.Int("size", len(raw)), domi18n.Int("limit", MaxComponentBytes))
	}
	if raw == "." || raw == ".." {
		return RemoteName{}, domi18n.EF(ErrInvalidRemoteName, domi18n.KeyPathalgTraversalForbidden, domi18n.BoundStr("segment", raw))
	}
	if strings.ContainsRune(raw, '/') {
		return RemoteName{}, domi18n.EF(ErrInvalidRemoteName, domi18n.KeyPathalgForbiddenChar, domi18n.BoundStr("value", raw), domi18n.Str("char", "/"))
	}
	if hasForbiddenPathText(raw) {
		return RemoteName{}, domi18n.EF(ErrInvalidRemoteName, domi18n.KeyCommonInvalidTextChars, domi18n.Str("field", "remote_name"))
	}
	return RemoteName{name: raw}, nil
}

func (n RemoteName) IsValid() bool { return n.name != "" }

func (n RemoteName) IsZero() bool { return n.name == "" }

func (n RemoteName) String() string { return n.name }

func (n RemoteName) Equal(other RemoteName) bool {
	return n.IsValid() && other.IsValid() && n.name == other.name
}

func (n RemoteName) Compare(other RemoteName) int {
	return cmp.Compare(n.name, other.name)
}

func (n RemoteName) AppendText(b []byte) ([]byte, error) {
	if !n.IsValid() {
		return nil, ErrInvalidRemoteName
	}
	return append(b, n.name...), nil
}

func (n RemoteName) MarshalText() ([]byte, error) { return n.AppendText(nil) }

func (n *RemoteName) UnmarshalText(text []byte) error {
	if n == nil {
		return ErrNilReceiver
	}
	parsed, err := ParseRemoteName(string(text))
	if err != nil {
		*n = RemoteName{}
		return err
	}
	*n = parsed
	return nil
}

//xops:opaque
//xops:failclosed
type RemotePath struct {
	clean string
}

func ParseRemotePath(raw string) (RemotePath, error) {
	if raw == "" {
		return RemotePath{}, domi18n.EF(ErrInvalidRemotePath, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "remote_path"))
	}
	if len(raw) > MaxRemotePathBytes {
		return RemotePath{}, domi18n.EF(ErrInvalidRemotePath, domi18n.KeyCommonSizeLimit, domi18n.Str("kind", "remote_path"), domi18n.Int("size", len(raw)), domi18n.Int("limit", MaxRemotePathBytes))
	}
	if hasForbiddenPathText(raw) {
		return RemotePath{}, domi18n.EF(ErrInvalidRemotePath, domi18n.KeyCommonInvalidTextChars, domi18n.Str("field", "remote_path"))
	}
	cleaned := path.Clean(raw)
	if err := validateRemotePathSegments(cleaned); err != nil {
		return RemotePath{}, err
	}
	return RemotePath{clean: cleaned}, nil
}

func ParseAbsRemotePath(raw string) (RemotePath, error) {
	p, err := ParseRemotePath(raw)
	if err != nil {
		return RemotePath{}, err
	}
	if !p.IsAbs() {
		return RemotePath{}, domi18n.EF(
			ErrInvalidRemotePath,
			domi18n.KeyCommonPathForbidden,
			domi18n.BoundStr("path", raw),
			domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyPathalgReasonMustBeAbs)),
		)
	}
	return p, nil
}

func validateRemotePathSegments(cleaned string) error {
	if len(cleaned) > MaxRemotePathBytes {
		return domi18n.EF(ErrInvalidRemotePath, domi18n.KeyCommonSizeLimit, domi18n.Str("kind", "remote_path"), domi18n.Int("size", len(cleaned)), domi18n.Int("limit", MaxRemotePathBytes))
	}
	for seg := range strings.SplitSeq(cleaned, "/") {
		if len(seg) > MaxComponentBytes {
			return domi18n.EF(ErrInvalidRemotePath, domi18n.KeyCommonSizeLimit, domi18n.Str("kind", "component"), domi18n.Int("size", len(seg)), domi18n.Int("limit", MaxComponentBytes))
		}
	}
	return nil
}

func (p RemotePath) IsValid() bool { return p.clean != "" }

func (p RemotePath) IsZero() bool { return p.clean == "" }

func (p RemotePath) IsAbs() bool { return p.IsValid() && strings.HasPrefix(p.clean, "/") }

func (p RemotePath) IsRoot() bool { return p.clean == "/" }

// IsWindowsDrive matches bare drive paths (C: or C:/...) without changing IsAbs()'s POSIX leading-'/' contract.
func (p RemotePath) IsWindowsDrive() bool {
	return p.IsValid() && isWindowsDrivePath(p.clean)
}

func (p RemotePath) IsWindowsDriveRoot() bool {
	if !p.IsValid() {
		return false
	}
	s := strings.TrimPrefix(p.clean, "/")
	return len(s) == 2 && isASCIIAlpha(s[0]) && s[1] == ':'
}

// Projects Windows drive paths ('c:/...' or '/c:/...') to idempotent uppercase Win32-OpenSSH SFTP form '/C:/...'; non-drive paths return false.
func (p RemotePath) AsSFTPWindowsAbs() (RemotePath, bool) {
	if !p.IsValid() {
		return RemotePath{}, false
	}
	if isWindowsDrivePath(p.clean) {
		if len(p.clean)+1 > MaxRemotePathBytes {
			return RemotePath{}, false
		}
		return RemotePath{clean: "/" + string(toUpperASCII(p.clean[0])) + p.clean[1:]}, true
	}
	if strings.HasPrefix(p.clean, "/") && isWindowsDrivePath(p.clean[1:]) {
		upper := toUpperASCII(p.clean[1])
		if p.clean[1] == upper {
			return p, true
		}
		return RemotePath{clean: "/" + string(upper) + p.clean[2:]}, true
	}
	return RemotePath{}, false
}

func isWindowsDrivePath(s string) bool {
	return len(s) >= 2 && isASCIIAlpha(s[0]) && s[1] == ':' && (len(s) == 2 || s[2] == '/')
}

func (p RemotePath) String() string { return p.clean }

func (p RemotePath) Canonical() RemotePath {
	if !p.IsValid() {
		return RemotePath{}
	}
	return p
}

func (p RemotePath) Dir() RemotePath {
	if !p.IsValid() {
		return RemotePath{}
	}
	return RemotePath{clean: path.Dir(p.clean)}
}

func (p RemotePath) Base() (RemoteName, bool) {
	if !p.IsValid() || p.clean == "/" || p.clean == "." || p.clean == ".." {
		return RemoteName{}, false
	}
	base := path.Base(p.clean)
	if base == "" || base == "/" || base == "." || base == ".." {
		return RemoteName{}, false
	}
	return RemoteName{name: base}, true
}

func (p RemotePath) Join(names ...RemoteName) (RemotePath, error) {
	if !p.IsValid() {
		return RemotePath{}, domi18n.EF(ErrInvalidRemotePath, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "remote_path"))
	}
	cur := p.clean
	for _, n := range names {
		if !n.IsValid() {
			return RemotePath{}, domi18n.EF(ErrInvalidRemotePath, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "remote_name"))
		}
		cur = path.Join(cur, n.name)
	}
	if len(cur) > MaxRemotePathBytes {
		return RemotePath{}, domi18n.EF(ErrInvalidRemotePath, domi18n.KeyCommonSizeLimit, domi18n.Str("kind", "remote_path"), domi18n.Int("size", len(cur)), domi18n.Int("limit", MaxRemotePathBytes))
	}
	return RemotePath{clean: cur}, nil
}

func (p RemotePath) Resolve(target RemotePath) (RemotePath, error) {
	if !p.IsValid() || !target.IsValid() {
		return RemotePath{}, domi18n.EF(ErrInvalidRemotePath, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "remote_path"))
	}
	if target.IsAbs() {
		return target, nil
	}
	joined := path.Join(p.clean, target.clean)
	if err := validateRemotePathSegments(joined); err != nil {
		return RemotePath{}, err
	}
	return RemotePath{clean: joined}, nil
}

func (p RemotePath) Rel(target RemotePath) (RemotePath, error) {
	if !p.IsValid() || !target.IsValid() {
		return RemotePath{}, domi18n.EF(ErrInvalidRemotePath, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "remote_path"))
	}
	if p.IsAbs() != target.IsAbs() {
		return RemotePath{}, domi18n.EF(
			ErrInvalidRemotePath,
			domi18n.KeyCommonPathForbidden,
			domi18n.BoundStr("path", target.clean),
			domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyPathalgReasonAbsRelMismatch)),
		)
	}
	if p.clean == target.clean {
		return RemotePath{clean: "."}, nil
	}
	baseSegs := remotePathSegments(p.clean)
	targSegs := remotePathSegments(target.clean)
	common := commonSegmentPrefix(baseSegs, targSegs)
	remBase := baseSegs[common:]
	remTarg := targSegs[common:]
	if len(remBase) > 0 && remBase[0] == ".." {
		return RemotePath{}, domi18n.EF(
			ErrInvalidRemotePath,
			domi18n.KeyCommonPathForbidden,
			domi18n.BoundStr("path", p.clean),
			domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyPathalgReasonUnresolvBase)),
		)
	}
	out := make([]string, 0, len(remBase)+len(remTarg))
	for range remBase {
		out = append(out, "..")
	}
	out = append(out, remTarg...)
	rel := "."
	if len(out) > 0 {
		rel = strings.Join(out, "/")
	}
	if len(rel) > MaxRemotePathBytes {
		return RemotePath{}, domi18n.EF(ErrInvalidRemotePath, domi18n.KeyCommonSizeLimit, domi18n.Str("kind", "remote_path"), domi18n.Int("size", len(rel)), domi18n.Int("limit", MaxRemotePathBytes))
	}
	return RemotePath{clean: rel}, nil
}

func remotePathSegments(cleaned string) []string {
	if cleaned == "/" || cleaned == "." {
		return nil
	}
	trimmed := strings.TrimPrefix(cleaned, "/")
	return strings.Split(trimmed, "/")
}

func commonSegmentPrefix(a, b []string) int {
	n := min(len(a), len(b))
	i := 0
	for i < n && a[i] == b[i] {
		i++
	}
	return i
}

func (p RemotePath) HasPrefix(prefix RemotePath) bool {
	if !p.IsValid() || !prefix.IsValid() || p.IsAbs() != prefix.IsAbs() {
		return false
	}
	if p.clean == prefix.clean {
		return true
	}
	if prefix.clean == "/" {
		return strings.HasPrefix(p.clean, "/")
	}
	if prefix.clean == "." {
		return !p.IsAbs() && p.clean != ".." && !strings.HasPrefix(p.clean, "../")
	}
	rem, ok := strings.CutPrefix(p.clean, prefix.clean+"/")
	return ok && rem != ".." && !strings.HasPrefix(rem, "../")
}

func (p RemotePath) Equal(other RemotePath) bool {
	return p.IsValid() && other.IsValid() && p.clean == other.clean
}

func (p RemotePath) Compare(other RemotePath) int {
	return cmp.Compare(p.clean, other.clean)
}

func (p RemotePath) AppendText(b []byte) ([]byte, error) {
	if !p.IsValid() {
		return nil, ErrInvalidRemotePath
	}
	return append(b, p.clean...), nil
}

func (p RemotePath) MarshalText() ([]byte, error) { return p.AppendText(nil) }

func (p *RemotePath) UnmarshalText(text []byte) error {
	if p == nil {
		return ErrNilReceiver
	}
	parsed, err := ParseRemotePath(string(text))
	if err != nil {
		*p = RemotePath{}
		return err
	}
	*p = parsed
	return nil
}
