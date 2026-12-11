package secret

import (
	"cmp"
	"encoding"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
)

const maxRefSegmentLen = 128

var (
	_ encoding.TextAppender    = Ref{}
	_ encoding.TextMarshaler   = Ref{}
	_ encoding.TextUnmarshaler = (*Ref)(nil)
)

//xops:opaque
//xops:failclosed
type Ref struct {
	store string
	item  string
}

// NewRef rejects Windows DOS reserved device stems (CON/PRN/AUX/NUL/COM1-9/LPT1-9) to keep cross-platform dirfd mapping safe.
func NewRef(store, item string) (Ref, error) {
	if !isValidRefSegment(store) {
		return Ref{}, domi18n.EF(ErrInvalidRef, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "store"), domi18n.BoundStr("value", store))
	}
	if !isValidRefSegment(item) {
		return Ref{}, domi18n.EF(ErrInvalidRef, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "item"), domi18n.BoundStr("value", item))
	}
	return Ref{
		store: store,
		item:  item,
	}, nil
}

func ParseRef(raw string) (Ref, error) {
	store, item, ok := strings.Cut(raw, "/")
	if !ok {
		return Ref{}, domi18n.EF(ErrInvalidRef, domi18n.KeySecretRefFormat, domi18n.BoundStr("value", raw))
	}
	return NewRef(store, item)
}

func (r Ref) IsValid() bool {
	return r.store != "" && r.item != ""
}

func (r Ref) IsZero() bool {
	return !r.IsValid()
}

func (r Ref) Store() string {
	return r.store
}

func (r Ref) Item() string {
	return r.item
}

func (r Ref) String() string {
	if !r.IsValid() {
		return ""
	}
	return r.store + "/" + r.item
}

func (r Ref) Equal(other Ref) bool {
	if !r.IsValid() || !other.IsValid() {
		return false
	}
	return r.store == other.store && r.item == other.item
}

func (r Ref) Compare(other Ref) int {
	if !r.IsValid() && !other.IsValid() {
		return 0
	}
	if !r.IsValid() {
		return -1
	}
	if !other.IsValid() {
		return 1
	}
	if c := cmp.Compare(r.store, other.store); c != 0 {
		return c
	}
	return cmp.Compare(r.item, other.item)
}

func (r Ref) AppendText(b []byte) ([]byte, error) {
	if !r.IsValid() {
		return nil, ErrInvalidRef
	}
	b = append(b, r.store...)
	b = append(b, '/')
	b = append(b, r.item...)
	return b, nil
}

func (r Ref) MarshalText() ([]byte, error) {
	return r.AppendText(nil)
}

func (r *Ref) UnmarshalText(text []byte) error {
	if r == nil {
		return ErrNilReceiver
	}
	parsed, err := ParseRef(string(text))
	if err != nil {
		*r = Ref{}
		return err
	}
	*r = parsed
	return nil
}

func isValidRefSegment(seg string) bool {
	if len(seg) == 0 || len(seg) > maxRefSegmentLen {
		return false
	}
	if !isRefStartByte(seg[0]) || seg[len(seg)-1] == '.' {
		return false
	}
	for i := 1; i < len(seg); i++ {
		if !isRefBodyByte(seg[i]) {
			return false
		}
	}
	return !pathalg.IsWindowsReservedDeviceStem(seg)
}

func isRefStartByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

func isRefBodyByte(b byte) bool {
	return isRefStartByte(b) || b == '-' || b == '.'
}
