// Package fsm 提供多步协议的纯 Mealy 状态机模型。
package fsm

import (
	"crypto/sha256"
	"encoding"
	"encoding/binary"
	"errors"
	"io"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/security"
)

const (
	MaxTransferBytes      uint64 = 10 << 30
	MaxTransferChunkBytes uint64 = 64 << 20
	MaxJournalRecords            = 1 << 20
	MaxEnsureRetries      uint8  = 10
	MaxPendingSecretRefs         = 64
	maxReasonBytes               = 512
	maxLabelLen                  = 128
)

var (
	ErrInvalidState            = errors.New("fsm: invalid or uninitialized state")
	ErrInvalidInput            = errors.New("fsm: invalid or uninitialized input")
	ErrIllegalTransition       = errors.New("fsm: illegal state transition for current state")
	ErrInvalidContext          = errors.New("fsm: invalid state machine context")
	ErrInvalidDurability       = errors.New("fsm: invalid DurabilityStatus")
	ErrInvalidOutcome          = errors.New("fsm: invalid SideEffectOutcome")
	ErrInvalidJournal          = errors.New("fsm: invalid transfer journal record")
	ErrCorruptJournal          = errors.New("fsm: corrupt, out-of-order, or tampered transfer journal")
	ErrTransferSizeExceeded    = errors.New("fsm: transfer size exceeds 10 GiB limit or offset overflows")
	ErrInvalidChunkOffset      = errors.New("fsm: non-contiguous chunk offset or invalid length")
	ErrInvalidApprovalEnvelope = errors.New("fsm: approval envelope does not match context or binding")
	ErrInvalidEnsureStep       = errors.New("fsm: invalid Ensure step parameters")
	ErrInvalidEnrollLease      = errors.New("fsm: invalid pending enrollment lease context")
	ErrNilWriter               = errors.New("fsm: canonical writer must not be nil")
	ErrNilReceiver             = errors.New("fsm: unmarshal receiver must not be nil")
)

type (
	//xops:opaque
	//xops:failclosed
	DurabilityStatus uint8
	//xops:opaque
	//xops:failclosed
	SideEffectOutcome uint8
)

const (
	DurabilityUnknown DurabilityStatus = iota
	DurabilityNotApplied
	DurabilityCommitted
	DurabilityAppliedNotDurable
	DurabilityOutcomeUnknown
)
const (
	SideEffectInvalid SideEffectOutcome = iota
	SideEffectSucceeded
	SideEffectFailedNotApplied
	SideEffectOutcomeUnknown
)

func ClassifyDurability(applied, durable, outcomeKnown bool) DurabilityStatus {
	if !outcomeKnown {
		return DurabilityOutcomeUnknown
	}
	if applied {
		if durable {
			return DurabilityCommitted
		}
		return DurabilityAppliedNotDurable
	}
	if !durable {
		return DurabilityNotApplied
	}
	return DurabilityUnknown
}
func (d DurabilityStatus) IsZero() bool { return d == DurabilityUnknown }
func (d DurabilityStatus) Applied() bool {
	return d == DurabilityCommitted || d == DurabilityAppliedNotDurable
}
func (d DurabilityStatus) Durable() bool { return d == DurabilityCommitted }
func (o SideEffectOutcome) IsZero() bool { return o == SideEffectInvalid }

type validKind interface {
	~uint8
	IsValid() bool
	encoding.TextAppender
	encoding.TextMarshaler
}

//xops:opaque
//xops:failclosed
type Event[K validKind] struct {
	kind   K
	detail string
	valid  bool
}

func (e Event[K]) IsValid() bool  { return e.valid && e.kind.IsValid() }
func (e Event[K]) IsZero() bool   { return !e.IsValid() }
func (e Event[K]) Kind() K        { return e.kind }
func (e Event[K]) Detail() string { return e.detail }
func (e Event[K]) Equal(o Event[K]) bool {
	return e.IsValid() && o.IsValid() && e.kind == o.kind && e.detail == o.detail
}
func newEvent[K validKind](k K, d string) Event[K] { return Event[K]{k, sanitizeReason(d), true} }
func hasForbiddenStrictText(s string) bool         { return security.HasForbiddenStrictText(s) }
func sanitizeReason(raw string) string {
	return security.TruncateUTF8Bytes(security.SanitizePromptText(raw), maxReasonBytes)
}

func isValidRFC3339Time(t time.Time) bool { return security.IsValidRFC3339Time(t) }
func isValidTimeWindow(startUTC time.Time, ttl algebraic.Duration) bool {
	end := startUTC.Add(ttl.Std())
	return isValidRFC3339Time(startUTC) && ttl.IsPositive() && end.After(startUTC) && isValidRFC3339Time(end)
}
func equalOptionFunc[T any](a, b algebraic.Option[T], eq func(T, T) bool) bool {
	va, oka := a.Get()
	vb, okb := b.Get()
	return oka == okb && (!oka || eq(va, vb))
}

type canonicalEncoder struct {
	w   io.Writer
	err error
}

func digestCanonical(writeFn func(io.Writer) error) (security.Digest, error) {
	h := sha256.New()
	if err := writeFn(h); err != nil {
		return algebraic.Zero[security.Digest](), err
	}
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	return security.DigestFromSHA256(sum), nil
}
func (e *canonicalEncoder) writeRaw(p []byte) {
	if e.err == nil && len(p) > 0 {
		_, e.err = e.w.Write(p)
	}
}
func (e *canonicalEncoder) writeUint8(v uint8) { e.writeRaw([]byte{v}) }
func (e *canonicalEncoder) writeBool(v bool) {
	if v {
		e.writeUint8(1)
		return
	}
	e.writeUint8(0)
}
func (e *canonicalEncoder) writeUint64(v uint64) {
	var buf [8]byte
	e.writeRaw(binary.BigEndian.AppendUint64(buf[:0], v))
}
func (e *canonicalEncoder) writeBytes(p []byte)  { e.writeUint64(uint64(len(p))); e.writeRaw(p) }
func (e *canonicalEncoder) writeString(s string) { e.writeBytes([]byte(s)) }
