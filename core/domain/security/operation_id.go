package security

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"io"
)

//xops:opaque
//xops:failclosed
type TraceID struct{ value string }

func TraceIDFromBytes(raw [operationIDEntropyBytes]byte) TraceID {
	return TraceID{value: hex.EncodeToString(raw[:])}
}

func NewTraceIDFrom(entropy io.Reader) (TraceID, error) {
	val, err := readHexID(entropy, ErrInvalidTraceID, ErrNilEntropy)
	return TraceID{value: val}, err
}

func ParseTraceID(raw string) (TraceID, error) {
	val, err := parseToken(raw, ErrInvalidTraceID)
	return TraceID{value: val}, err
}

func (id TraceID) IsValid() bool  { return id.value != "" }
func (id TraceID) IsZero() bool   { return id.value == "" }
func (id TraceID) String() string { return id.value }
func (id TraceID) Equal(other TraceID) bool {
	return id.IsValid() && other.IsValid() && id.value == other.value
}
func (id TraceID) Compare(other TraceID) int { return compareToken(id.value, other.value) }

func (id TraceID) AppendText(b []byte) ([]byte, error) {
	return appendValidToken(b, id.value, ErrInvalidTraceID)
}
func (id TraceID) MarshalText() ([]byte, error) { return id.AppendText(nil) }
func (id *TraceID) UnmarshalText(text []byte) error {
	return unmarshalTextWithReset(id, TraceID{}, text, ParseTraceID)
}

//xops:opaque
//xops:failclosed
type OperationID struct{ value string }

func OperationIDFromBytes(raw [operationIDEntropyBytes]byte) OperationID {
	return OperationID{value: hex.EncodeToString(raw[:])}
}

func NewOperationIDFrom(entropy io.Reader) (OperationID, error) {
	val, err := readHexID(entropy, ErrInvalidOperationID, ErrNilEntropy)
	return OperationID{value: val}, err
}

func ParseOperationID(raw string) (OperationID, error) {
	val, err := parseToken(raw, ErrInvalidOperationID)
	return OperationID{value: val}, err
}

func (id OperationID) IsValid() bool  { return id.value != "" }
func (id OperationID) IsZero() bool   { return id.value == "" }
func (id OperationID) String() string { return id.value }
func (id OperationID) Equal(other OperationID) bool {
	return id.IsValid() && other.IsValid() && id.value == other.value
}
func (id OperationID) Compare(other OperationID) int {
	return compareToken(id.value, other.value)
}

func (id OperationID) AppendText(b []byte) ([]byte, error) {
	return appendValidToken(b, id.value, ErrInvalidOperationID)
}
func (id OperationID) MarshalText() ([]byte, error) { return id.AppendText(nil) }
func (id *OperationID) UnmarshalText(text []byte) error {
	return unmarshalTextWithReset(id, OperationID{}, text, ParseOperationID)
}

//xops:opaque
//xops:failclosed
type Digest struct {
	sum   [sha256.Size]byte
	valid bool
}

func DigestFromSHA256(sum [sha256.Size]byte) Digest { return Digest{sum: sum, valid: true} }

func DigestBytes(data []byte) Digest { return DigestFromSHA256(sha256.Sum256(data)) }

func ParseDigest(raw string) (Digest, error) {
	sum, err := parseSHA256Digest(raw, ErrInvalidDigest)
	if err != nil {
		return Digest{}, err
	}
	return Digest{sum: sum, valid: true}, nil
}

func (d Digest) IsValid() bool { return d.valid }
func (d Digest) IsZero() bool  { return !d.valid }
func (d Digest) Bytes() ([sha256.Size]byte, bool) {
	if d.valid {
		return d.sum, d.valid
	}
	return [sha256.Size]byte{}, d.valid
}
func (d Digest) Hex() string {
	if d.valid {
		return hex.EncodeToString(d.sum[:])
	}
	return ""
}
func (d Digest) String() string {
	if d.valid {
		return sha256DigestPrefix + d.Hex()
	}
	return ""
}
func (d Digest) Equal(other Digest) bool {
	return d.valid && other.valid && subtle.ConstantTimeCompare(d.sum[:], other.sum[:]) == 1
}
func (d Digest) Compare(other Digest) int {
	if !d.valid || !other.valid {
		return compareValidity(d.valid, other.valid)
	}
	return bytes.Compare(d.sum[:], other.sum[:])
}

func (d Digest) AppendText(b []byte) ([]byte, error) {
	if !d.valid {
		return nil, ErrInvalidDigest
	}
	return hex.AppendEncode(append(b, sha256DigestPrefix...), d.sum[:]), nil
}
func (d Digest) MarshalText() ([]byte, error) { return d.AppendText(nil) }
func (d *Digest) UnmarshalText(text []byte) error {
	return unmarshalTextWithReset(d, Digest{}, text, ParseDigest)
}
