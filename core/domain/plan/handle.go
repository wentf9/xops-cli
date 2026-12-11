package plan

import (
	"cmp"
	"encoding/hex"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/security"
)

const (
	handleIDEntropyBytes   = 16
	managedHandleDomainTag = "xops.plan.managed_handle.v1"
)

//xops:failclosed
type HandleKind interface {
	sealedHandleKind()
}

type sealedHandleMixin struct{}

func (sealedHandleMixin) sealedHandleKind() {}

type (
	KindPTY      struct{ sealedHandleMixin }
	KindTunnel   struct{ sealedHandleMixin }
	KindTransfer struct{ sealedHandleMixin }
	KindMux      struct{ sealedHandleMixin }
	KindSession  struct{ sealedHandleMixin }
)

//xops:opaque
//xops:failclosed
type HandleKindCode uint8

const (
	HandleKindInvalid HandleKindCode = iota
	HandleKindPTY
	HandleKindTunnel
	HandleKindTransfer
	HandleKindMux
	HandleKindSession
)

func HandleKindOf[K HandleKind]() HandleKindCode {
	var zero K
	return handleKindFromValue(zero)
}

func handleKindFromValue(k HandleKind) HandleKindCode {
	switch k.(type) {
	case KindPTY, *KindPTY:
		return HandleKindPTY
	case KindTunnel, *KindTunnel:
		return HandleKindTunnel
	case KindTransfer, *KindTransfer:
		return HandleKindTransfer
	case KindMux, *KindMux:
		return HandleKindMux
	case KindSession, *KindSession:
		return HandleKindSession
	default:
		return HandleKindInvalid
	}
}

func ParseHandleKindCode(raw string) (HandleKindCode, error) {
	if raw != "" && !strings.ContainsFunc(raw, isForbiddenRune) {
		switch strings.ToLower(strings.TrimSpace(raw)) {
		case "pty":
			return HandleKindPTY, nil
		case "tunnel":
			return HandleKindTunnel, nil
		case "transfer":
			return HandleKindTransfer, nil
		case "mux":
			return HandleKindMux, nil
		case "session":
			return HandleKindSession, nil
		}
	}
	return HandleKindInvalid, fmt.Errorf("%w: invalid handle_kind: %s", ErrInvalidHandleKind, raw)
}

func (c HandleKindCode) IsValid() bool { return c >= HandleKindPTY && c <= HandleKindSession }
func (c HandleKindCode) IsZero() bool  { return c == HandleKindInvalid }
func (c HandleKindCode) String() string {
	return enumName(uint8(c), "invalid", "invalid", "pty", "tunnel", "transfer", "mux", "session")
}
func (c HandleKindCode) AppendText(b []byte) ([]byte, error) {
	return appendValidText(b, c.IsValid(), c.String(), ErrInvalidHandleKind)
}
func (c HandleKindCode) MarshalText() ([]byte, error) { return c.AppendText(nil) }
func (c *HandleKindCode) UnmarshalText(text []byte) error {
	return unmarshalTextWithReset(c, HandleKindInvalid, text, ParseHandleKindCode)
}

//xops:opaque
//xops:failclosed
type HandleID struct{ value string }

func HandleIDFromBytes(raw [handleIDEntropyBytes]byte) HandleID {
	return HandleID{value: hex.EncodeToString(raw[:])}
}

func NewHandleIDFrom(entropy io.Reader) (HandleID, error) {
	if entropy == nil {
		return HandleID{}, fmt.Errorf("%w: %w", ErrInvalidHandleID, ErrNilEntropy)
	}
	var buf [handleIDEntropyBytes]byte
	if _, err := io.ReadFull(entropy, buf[:]); err != nil {
		return HandleID{}, fmt.Errorf("%w: %w", ErrInvalidHandleID, err)
	}
	return HandleIDFromBytes(buf), nil
}

func ParseHandleID(raw string) (HandleID, error) {
	if !isValidASCIIToken(raw, maxHandleIDLen) || strings.ContainsRune(raw, ':') {
		return HandleID{}, fmt.Errorf("%w: invalid handle_id: %s", ErrInvalidHandleID, raw)
	}
	return HandleID{value: raw}, nil
}

func (id HandleID) IsValid() bool         { return id.value != "" }
func (id HandleID) IsZero() bool          { return id.value == "" }
func (id HandleID) String() string        { return id.value }
func (id HandleID) Equal(o HandleID) bool { return id.IsValid() && o.IsValid() && id.value == o.value }
func (id HandleID) Compare(o HandleID) int {
	if !id.IsValid() || !o.IsValid() {
		return compareValidity(id.IsValid(), o.IsValid())
	}
	return cmp.Compare(id.value, o.value)
}
func (id HandleID) AppendText(b []byte) ([]byte, error) {
	return appendValidText(b, id.IsValid(), id.value, ErrInvalidHandleID)
}
func (id HandleID) MarshalText() ([]byte, error) { return id.AppendText(nil) }
func (id *HandleID) UnmarshalText(text []byte) error {
	return unmarshalTextWithReset(id, HandleID{}, text, ParseHandleID)
}

//xops:opaque
//xops:failclosed
//xops:canonicalhash
type ManagedHandle[K HandleKind] struct {
	id         HandleID
	gen        uint64
	planDigest PlanDigest
	binding    security.OperationBinding
	valid      bool
}

func NewManagedHandle[K HandleKind](id HandleID, gen uint64, planDigest PlanDigest, binding security.OperationBinding) (ManagedHandle[K], error) {
	kind := HandleKindOf[K]()
	if !kind.IsValid() {
		return ManagedHandle[K]{}, fmt.Errorf("%w: %w", ErrInvalidManagedHandle, ErrInvalidHandleKind)
	}
	if !id.IsValid() || gen == 0 || !planDigest.IsValid() || !binding.IsValid() {
		return ManagedHandle[K]{}, fmt.Errorf("%w: managed_handle is invalid", ErrInvalidManagedHandle)
	}
	bpd, ok := binding.PlanDigest().Get()
	if !ok || !bpd.Equal(planDigest.SecurityDigest()) {
		return ManagedHandle[K]{}, fmt.Errorf("%w: binding.plan_digest is invalid", ErrInvalidManagedHandle)
	}
	return ManagedHandle[K]{
		id: id, gen: gen, planDigest: planDigest, binding: binding, valid: true,
	}, nil
}

func (h ManagedHandle[K]) IsValid() bool {
	bpd, ok := h.binding.PlanDigest().Get()
	return h.valid && HandleKindOf[K]().IsValid() && h.id.IsValid() && h.gen > 0 &&
		h.planDigest.IsValid() && h.binding.IsValid() && ok && bpd.Equal(h.planDigest.SecurityDigest())
}
func (h ManagedHandle[K]) IsZero() bool { return !h.IsValid() }
func (h ManagedHandle[K]) Kind() HandleKindCode {
	if h.IsValid() {
		return HandleKindOf[K]()
	}
	return HandleKindInvalid
}
func (h ManagedHandle[K]) ID() HandleID       { return h.id }
func (h ManagedHandle[K]) Generation() uint64 { return algebraic.OrZero(h.IsValid(), h.gen) }
func (h ManagedHandle[K]) PlanDigest() PlanDigest {
	if h.IsValid() {
		return h.planDigest
	}
	return PlanDigest{}
}
func (h ManagedHandle[K]) Binding() security.OperationBinding { return h.binding }

func (h ManagedHandle[K]) MatchesGeneration(gen uint64) bool {
	return h.IsValid() && gen > 0 && h.gen == gen
}

func (h ManagedHandle[K]) MatchesPlan(pd PlanDigest) bool {
	return h.IsValid() && h.planDigest.Equal(pd)
}

func (h ManagedHandle[K]) Equal(o ManagedHandle[K]) bool {
	return h.IsValid() && o.IsValid() && h.id.Equal(o.id) && h.gen == o.gen &&
		h.planDigest.Equal(o.planDigest) && h.binding.Equal(o.binding)
}

func (h ManagedHandle[K]) String() string {
	b, err := h.AppendText(nil)
	if err != nil {
		return ""
	}
	return string(b)
}

func (h ManagedHandle[K]) AppendText(b []byte) ([]byte, error) {
	if !h.IsValid() {
		return nil, ErrInvalidManagedHandle
	}
	b = append(b, HandleKindOf[K]().String()...)
	b = append(b, ':')
	b = append(b, h.id.String()...)
	b = append(b, ":g"...)
	b = strconv.AppendUint(b, h.gen, 10)
	b = append(b, ':')
	return h.planDigest.AppendText(b)
}

func (h ManagedHandle[K]) MarshalText() ([]byte, error) { return h.AppendText(nil) }

func (h ManagedHandle[K]) WriteCanonical(w io.Writer) error {
	if w == nil {
		return ErrNilWriter
	}
	if !h.valid || !h.IsValid() {
		return ErrInvalidManagedHandle
	}
	enc := &canonicalEncoder{w: w}
	enc.writeString(managedHandleDomainTag)
	enc.writeUint8(uint8(HandleKindOf[K]()))
	enc.writeString(h.id.String())
	enc.writeUint64(h.gen)
	sum, ok := h.planDigest.Bytes()
	if !ok {
		return ErrInvalidManagedHandle
	}
	enc.writeBytes(sum[:])
	if enc.err == nil {
		enc.fail(h.binding.WriteCanonical(w))
	}
	return enc.err
}

type managedHandleWire struct {
	Kind       algebraic.Option[HandleKindCode]            `json:"kind"`
	ID         algebraic.Option[HandleID]                  `json:"id"`
	Gen        algebraic.Option[uint64]                    `json:"gen"`
	PlanDigest algebraic.Option[PlanDigest]                `json:"plan_digest"`
	Binding    algebraic.Option[security.OperationBinding] `json:"binding"`
}

func (h ManagedHandle[K]) MarshalJSONTo(enc *jsontext.Encoder) error {
	if !h.IsValid() {
		return ErrInvalidManagedHandle
	}
	return jsonv2.MarshalEncode(enc, managedHandleWire{
		Kind:       algebraic.Some(HandleKindOf[K]()),
		ID:         algebraic.Some(h.id),
		Gen:        algebraic.Some(h.gen),
		PlanDigest: algebraic.Some(h.planDigest),
		Binding:    algebraic.Some(h.binding),
	})
}

func (h *ManagedHandle[K]) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	return unmarshalJSONWithNullReject(h, dec, ErrInvalidManagedHandle, func(w managedHandleWire) (ManagedHandle[K], error) {
		kind, okK := w.Kind.Get()
		id, okID := w.ID.Get()
		gen, okG := w.Gen.Get()
		pd, okP := w.PlanDigest.Get()
		binding, okB := w.Binding.Get()
		if !okK || !okID || !okG || !okP || !okB {
			return ManagedHandle[K]{}, fmt.Errorf("%w: missing required field managed_handle", ErrInvalidManagedHandle)
		}
		if kind != HandleKindOf[K]() {
			return ManagedHandle[K]{}, fmt.Errorf("%w: handle_kind mismatch: expected %s, got %s", ErrInvalidHandleKind, HandleKindOf[K]().String(), kind.String())
		}
		return NewManagedHandle[K](id, gen, pd, binding)
	})
}
