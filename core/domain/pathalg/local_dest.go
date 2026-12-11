package pathalg

import (
	"cmp"
	"encoding"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

var (
	_ encoding.TextAppender    = LocalRootedDest{}
	_ encoding.TextMarshaler   = LocalRootedDest{}
	_ encoding.TextUnmarshaler = (*LocalRootedDest)(nil)
)

//xops:opaque
//xops:failclosed
type LocalRootedDest struct {
	rel string
}

func ParseLocalRootedDest(raw string) (LocalRootedDest, error) {
	return ParseLocalRootedDestFor(raw, LocalPathFlavorWindows)
}

func ParseLocalRootedDestFor(raw string, flavor LocalPathFlavor) (LocalRootedDest, error) {
	if !flavor.IsValid() {
		return LocalRootedDest{}, domi18n.EF(ErrInvalidLocalDest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "local_path_flavor"))
	}
	if raw == "" {
		return LocalRootedDest{}, domi18n.EF(ErrInvalidLocalDest, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "local_dest"))
	}
	if len(raw) > MaxRemotePathBytes {
		return LocalRootedDest{}, domi18n.EF(
			ErrInvalidLocalDest,
			domi18n.KeyCommonSizeLimit,
			domi18n.Str("kind", "local_dest"),
			domi18n.Int("size", len(raw)),
			domi18n.Int("limit", MaxRemotePathBytes),
		)
	}
	if strings.HasPrefix(raw, "/") || strings.HasSuffix(raw, "/") {
		return LocalRootedDest{}, domi18n.EF(
			ErrInvalidLocalDest,
			domi18n.KeyCommonPathForbidden,
			domi18n.BoundStr("path", raw),
			domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyPathalgReasonEdgeSlash)),
		)
	}
	if strings.ContainsRune(raw, '\\') {
		return LocalRootedDest{}, domi18n.EF(ErrInvalidLocalDest, domi18n.KeyPathalgForbiddenChar, domi18n.BoundStr("value", raw), domi18n.Str("char", `\`))
	}
	for seg := range strings.SplitSeq(raw, "/") {
		if err := ValidateLocalComponentFor(seg, flavor); err != nil {
			return LocalRootedDest{}, domi18n.WrapSentinel(ErrInvalidLocalDest, err)
		}
	}
	return LocalRootedDest{rel: raw}, nil
}

func LocalRootedDestFromComponents(parts ...string) (LocalRootedDest, error) {
	return LocalRootedDestFromComponentsFor(LocalPathFlavorWindows, parts...)
}

func LocalRootedDestFromComponentsFor(flavor LocalPathFlavor, parts ...string) (LocalRootedDest, error) {
	if !flavor.IsValid() {
		return LocalRootedDest{}, domi18n.EF(ErrInvalidLocalDest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "local_path_flavor"))
	}
	if len(parts) == 0 {
		return LocalRootedDest{}, domi18n.EF(ErrInvalidLocalDest, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "components"))
	}
	for _, seg := range parts {
		if err := ValidateLocalComponentFor(seg, flavor); err != nil {
			return LocalRootedDest{}, domi18n.WrapSentinel(ErrInvalidLocalDest, err)
		}
	}
	joined := strings.Join(parts, "/")
	if len(joined) > MaxRemotePathBytes {
		return LocalRootedDest{}, domi18n.EF(
			ErrInvalidLocalDest,
			domi18n.KeyCommonSizeLimit,
			domi18n.Str("kind", "local_dest"),
			domi18n.Int("size", len(joined)),
			domi18n.Int("limit", MaxRemotePathBytes),
		)
	}
	return LocalRootedDest{rel: joined}, nil
}

func (d LocalRootedDest) JoinComponent(name string) (LocalRootedDest, error) {
	return d.JoinComponentFor(name, LocalPathFlavorWindows)
}

func (d LocalRootedDest) JoinComponentFor(name string, flavor LocalPathFlavor) (LocalRootedDest, error) {
	if !d.IsValid() {
		return LocalRootedDest{}, domi18n.EF(ErrInvalidLocalDest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "local_dest"))
	}
	if err := ValidateLocalComponentFor(name, flavor); err != nil {
		return LocalRootedDest{}, domi18n.WrapSentinel(ErrInvalidLocalDest, err)
	}
	joined := d.rel + "/" + name
	if len(joined) > MaxRemotePathBytes {
		return LocalRootedDest{}, domi18n.EF(
			ErrInvalidLocalDest,
			domi18n.KeyCommonSizeLimit,
			domi18n.Str("kind", "local_dest"),
			domi18n.Int("size", len(joined)),
			domi18n.Int("limit", MaxRemotePathBytes),
		)
	}
	return LocalRootedDest{rel: joined}, nil
}

func (d LocalRootedDest) JoinRemoteName(name RemoteName) (LocalRootedDest, error) {
	return d.JoinRemoteNameFor(name, LocalPathFlavorWindows)
}

func (d LocalRootedDest) JoinRemoteNameFor(name RemoteName, flavor LocalPathFlavor) (LocalRootedDest, error) {
	if !name.IsValid() {
		return LocalRootedDest{}, domi18n.EF(ErrInvalidLocalDest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "remote_name"))
	}
	return d.JoinComponentFor(name.name, flavor)
}

func (d LocalRootedDest) IsValid() bool { return d.rel != "" }

func (d LocalRootedDest) IsZero() bool { return d.rel == "" }

func (d LocalRootedDest) String() string { return d.rel }

func (d LocalRootedDest) Segments() []string {
	if !d.IsValid() {
		return nil
	}
	return strings.Split(d.rel, "/")
}

func (d LocalRootedDest) Depth() int {
	if !d.IsValid() {
		return 0
	}
	return strings.Count(d.rel, "/") + 1
}

func (d LocalRootedDest) Base() string {
	if !d.IsValid() {
		return ""
	}
	if idx := strings.LastIndexByte(d.rel, '/'); idx >= 0 {
		return d.rel[idx+1:]
	}
	return d.rel
}

func (d LocalRootedDest) Parent() (LocalRootedDest, bool) {
	if !d.IsValid() {
		return LocalRootedDest{}, false
	}
	idx := strings.LastIndexByte(d.rel, '/')
	if idx <= 0 {
		return LocalRootedDest{}, false
	}
	return LocalRootedDest{rel: d.rel[:idx]}, true
}

func (d LocalRootedDest) Equal(other LocalRootedDest) bool {
	return d.IsValid() && other.IsValid() && d.rel == other.rel
}

func (d LocalRootedDest) Compare(other LocalRootedDest) int {
	return cmp.Compare(d.rel, other.rel)
}

func (d LocalRootedDest) AppendText(b []byte) ([]byte, error) {
	if !d.IsValid() {
		return nil, ErrInvalidLocalDest
	}
	return append(b, d.rel...), nil
}

func (d LocalRootedDest) MarshalText() ([]byte, error) { return d.AppendText(nil) }

func (d *LocalRootedDest) UnmarshalText(text []byte) error {
	if d == nil {
		return ErrNilReceiver
	}
	parsed, err := ParseLocalRootedDest(string(text))
	if err != nil {
		*d = LocalRootedDest{}
		return err
	}
	*d = parsed
	return nil
}
