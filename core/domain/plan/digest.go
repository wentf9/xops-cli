package plan

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/security"
)

const (
	sha256Prefix = "sha256:"
	sha256HexLen = sha256.Size * 2
)

func parseSHA256Bytes(raw string) ([sha256.Size]byte, error) {
	var sum [sha256.Size]byte
	hexPart, ok := strings.CutPrefix(raw, sha256Prefix)
	if !ok || len(hexPart) != sha256HexLen || !isLowerHexString(hexPart) {
		return sum, fmt.Errorf("%w: invalid digest: %s", ErrInvalidDigest, raw)
	}
	if _, err := hex.Decode(sum[:], []byte(hexPart)); err != nil {
		return [sha256.Size]byte{}, fmt.Errorf("%w: %w", ErrInvalidDigest, err)
	}
	return sum, nil
}

//xops:opaque
//xops:failclosed
type HopDigest struct {
	sum   [sha256.Size]byte
	valid bool
}

func HopDigestFromSHA256(sum [sha256.Size]byte) HopDigest { return HopDigest{sum: sum, valid: true} }

func ParseHopDigest(raw string) (HopDigest, error) {
	sum, err := parseSHA256Bytes(raw)
	if err != nil {
		return HopDigest{}, err
	}
	return HopDigestFromSHA256(sum), nil
}

func (d HopDigest) IsValid() bool { return d.valid }
func (d HopDigest) IsZero() bool  { return !d.valid }
func (d HopDigest) Bytes() ([sha256.Size]byte, bool) {
	if d.valid {
		return d.sum, d.valid
	}
	return [sha256.Size]byte{}, d.valid
}
func (d HopDigest) Hex() string {
	if !d.valid {
		return ""
	}
	return hex.EncodeToString(d.sum[:])
}
func (d HopDigest) String() string {
	if !d.valid {
		return ""
	}
	return sha256Prefix + d.Hex()
}

func (d HopDigest) SecurityDigest() security.Digest {
	if !d.valid {
		var zero security.Digest
		return zero
	}
	return security.DigestFromSHA256(d.sum)
}

func (d HopDigest) Equal(other HopDigest) bool {
	return d.valid && other.valid && subtle.ConstantTimeCompare(d.sum[:], other.sum[:]) == 1
}

func (d HopDigest) Compare(other HopDigest) int {
	if !d.valid || !other.valid {
		return compareValidity(d.valid, other.valid)
	}
	return bytes.Compare(d.sum[:], other.sum[:])
}

func (d HopDigest) AppendText(b []byte) ([]byte, error) {
	if !d.valid {
		return nil, ErrInvalidDigest
	}
	return hex.AppendEncode(append(b, sha256Prefix...), d.sum[:]), nil
}
func (d HopDigest) MarshalText() ([]byte, error) { return d.AppendText(nil) }
func (d *HopDigest) UnmarshalText(text []byte) error {
	return unmarshalTextWithReset(d, HopDigest{}, text, ParseHopDigest)
}

//xops:opaque
//xops:failclosed
type PlanDigest struct {
	sum   [sha256.Size]byte
	valid bool
}

func PlanDigestFromSHA256(sum [sha256.Size]byte) PlanDigest { return PlanDigest{sum: sum, valid: true} }

func ParsePlanDigest(raw string) (PlanDigest, error) {
	sum, err := parseSHA256Bytes(raw)
	if err != nil {
		return PlanDigest{}, err
	}
	return PlanDigestFromSHA256(sum), nil
}

func (d PlanDigest) IsValid() bool { return d.valid }
func (d PlanDigest) IsZero() bool  { return !d.valid }
func (d PlanDigest) Bytes() ([sha256.Size]byte, bool) {
	if d.valid {
		return d.sum, d.valid
	}
	return [sha256.Size]byte{}, d.valid
}
func (d PlanDigest) Hex() string {
	if !d.valid {
		return ""
	}
	return hex.EncodeToString(d.sum[:])
}
func (d PlanDigest) String() string {
	if !d.valid {
		return ""
	}
	return sha256Prefix + d.Hex()
}

func (d PlanDigest) SecurityDigest() security.Digest {
	if !d.valid {
		var zero security.Digest
		return zero
	}
	return security.DigestFromSHA256(d.sum)
}

func (d PlanDigest) Equal(other PlanDigest) bool {
	return d.valid && other.valid && subtle.ConstantTimeCompare(d.sum[:], other.sum[:]) == 1
}

func (d PlanDigest) Compare(other PlanDigest) int {
	if !d.valid || !other.valid {
		return compareValidity(d.valid, other.valid)
	}
	return bytes.Compare(d.sum[:], other.sum[:])
}

func (d PlanDigest) AppendText(b []byte) ([]byte, error) {
	if !d.valid {
		return nil, ErrInvalidDigest
	}
	return hex.AppendEncode(append(b, sha256Prefix...), d.sum[:]), nil
}
func (d PlanDigest) MarshalText() ([]byte, error) { return d.AppendText(nil) }
func (d *PlanDigest) UnmarshalText(text []byte) error {
	return unmarshalTextWithReset(d, PlanDigest{}, text, ParsePlanDigest)
}
