// Package plan 提供 Merkle 链式连接计划与世代句柄模型。
package plan

import (
	"encoding/binary"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"unicode"
	"unicode/utf8"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
)

const (
	maxNodeIDLen   = 128
	maxHandleIDLen = 128
	maxPlanHops    = 32
)

var (
	ErrInvalidDigest          = errors.New("plan: invalid SHA-256 digest")
	ErrInvalidTransportPolicy = errors.New("plan: invalid TransportPolicySpec")
	ErrInvalidHopSpec         = errors.New("plan: invalid HopSpec")
	ErrInvalidConnectionPlan  = errors.New("plan: invalid SealedConnectionPlan")
	ErrTamperedPlanDigest     = errors.New("plan: encoded plan or hop Merkle digest does not match recomputed value")
	ErrInvalidHandleKind      = errors.New("plan: invalid HandleKind")
	ErrInvalidHandleID        = errors.New("plan: invalid HandleID")
	ErrInvalidManagedHandle   = errors.New("plan: invalid ManagedHandle")
	ErrNilEntropy             = errors.New("plan: entropy reader must not be nil")
	ErrNilWriter              = errors.New("plan: canonical writer must not be nil")
	ErrNilReceiver            = errors.New("plan: unmarshal receiver must not be nil")
)

func enumName(idx uint8, fallback string, names ...string) string {
	if int(idx) < len(names) {
		return names[idx]
	}
	return fallback
}

func appendValidText(b []byte, valid bool, text string, baseErr error) ([]byte, error) {
	if !valid {
		return nil, baseErr
	}
	return append(b, text...), nil
}

func unmarshalTextWithReset[T any](dst *T, zero T, text []byte, parse func(string) (T, error)) error {
	if dst == nil {
		return ErrNilReceiver
	}
	parsed, err := parse(string(text))
	if err != nil {
		*dst = zero
		return err
	}
	*dst = parsed
	return nil
}

func unmarshalJSONWithNullReject[T, W any](dst *T, dec *jsontext.Decoder, baseErr error, build func(W) (T, error)) error {
	return algebraic.UnmarshalJSONNoNull(dst, dec, ErrNilReceiver, baseErr, build, jsonv2.RejectUnknownMembers(true))
}

func isForbiddenRune(r rune) bool {
	return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029'
}

func isValidNodeLabel(s string) bool {
	if s == "" || len(s) > maxNodeIDLen || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsSpace(r) || isForbiddenRune(r) {
			return false
		}
	}
	return true
}

func isValidASCIIToken(s string, maxLen int) bool {
	if s == "" || len(s) > maxLen {
		return false
	}
	for i := range len(s) {
		if s[i] < 0x21 || s[i] > 0x7E {
			return false
		}
	}
	return true
}

func isLowerHexString(raw string) bool {
	for i := range len(raw) {
		c := raw[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func compareValidity(a, b bool) int {
	if a == b {
		return 0
	}
	if !a {
		return -1
	}
	return 1
}

type canonicalEncoder struct {
	w   io.Writer
	err error
}

func (e *canonicalEncoder) fail(err error) {
	if err != nil && e.err == nil {
		e.err = err
	}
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
func (e *canonicalEncoder) writeUint32(v uint32) { e.writeUint64(uint64(v)) }
func (e *canonicalEncoder) writeInt64(v int64)   { e.writeUint64(uint64(v)) }
func (e *canonicalEncoder) writeUint64(v uint64) {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], v)
	e.writeRaw(buf[:])
}

func (e *canonicalEncoder) writeBytes(p []byte) {
	e.writeUint64(uint64(len(p)))
	e.writeRaw(p)
}

func (e *canonicalEncoder) writeString(s string) {
	e.writeUint64(uint64(len(s)))
	e.writeRaw([]byte(s))
}

func (e *canonicalEncoder) writeStrings(items []string) {
	e.writeUint64(uint64(len(items)))
	for _, s := range items {
		e.writeString(s)
	}
}
