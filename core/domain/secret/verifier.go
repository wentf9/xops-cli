package secret

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"unicode/utf8"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

const MaxBearerTokenBytes = 4096

var ErrEmptyBearerToken = domi18n.Sentinel(domi18n.KeySecretEmptyBearerToken)

var ErrInvalidBearerToken = domi18n.Sentinel(domi18n.KeySecretInvalidBearerToken)

func IsValidBearerToken(raw []byte) bool {
	if len(raw) == 0 || len(raw) > MaxBearerTokenBytes || !utf8.Valid(raw) {
		return false
	}
	for _, b := range raw {
		if b <= 0x20 || b == 0x7f {
			return false
		}
	}
	return true
}

//xops:opaque
//xops:failclosed
type Verifier struct {
	key         [sha256.Size]byte
	expectedMAC [sha256.Size]byte
	valid       bool
}

func NewVerifier(
	key [sha256.Size]byte,
	//xops:borrowed
	box *SecretBox,
) (*Verifier, error) {
	if key == ([sha256.Size]byte{}) {
		return nil, fmt.Errorf("%w: entropy source returned all-zero bytes", ErrSecretInvalid)
	}
	if box == nil {
		return nil, ErrSecretInvalid
	}
	var expected [sha256.Size]byte
	err := box.Use(func(plain []byte) error {
		mac := hmac.New(sha256.New, key[:])
		_, _ = mac.Write(plain)
		mac.Sum(expected[:0])
		return nil
	})
	if err != nil {
		clear(expected[:])
		return nil, err
	}
	return &Verifier{key: key, expectedMAC: expected, valid: true}, nil
}

// NewBearerTokenVerifier validates and hashes exact token bytes without stripping newlines (for token_env).
func NewBearerTokenVerifier(
	key [sha256.Size]byte,
	//xops:borrowed
	box *SecretBox,
) (*Verifier, error) {
	return newBearerVerifierFromBox(key, box, false)
}

// NewBearerTokenFileVerifier strips at most one trailing "\r\n" or "\n" (never double newlines or whitespace) before hashing a token_file.
func NewBearerTokenFileVerifier(
	key [sha256.Size]byte,
	//xops:borrowed
	box *SecretBox,
) (*Verifier, error) {
	return newBearerVerifierFromBox(key, box, true)
}

func newBearerVerifierFromBox(
	key [sha256.Size]byte,
	//xops:borrowed
	box *SecretBox,
	stripSingleEOL bool,
) (*Verifier, error) {
	if key == ([sha256.Size]byte{}) {
		return nil, fmt.Errorf("%w: entropy source returned all-zero bytes", ErrSecretInvalid)
	}
	if box == nil {
		return nil, ErrSecretInvalid
	}
	var expected [sha256.Size]byte
	err := box.Use(func(plain []byte) error {
		tok := plain
		if stripSingleEOL {
			tok = tok[:len(tok)-trailingSingleEOLLen(tok)]
		}
		if len(tok) == 0 {
			return ErrEmptyBearerToken
		}
		if !IsValidBearerToken(tok) {
			return ErrInvalidBearerToken
		}
		mac := hmac.New(sha256.New, key[:])
		_, _ = mac.Write(tok)
		mac.Sum(expected[:0])
		return nil
	})
	if err != nil {
		clear(expected[:])
		return nil, wrapBearerVerifierError(err)
	}
	return &Verifier{key: key, expectedMAC: expected, valid: true}, nil
}

func trailingSingleEOLLen(raw []byte) int {
	if bytes.HasSuffix(raw, []byte("\r\n")) {
		return 2
	}
	if bytes.HasSuffix(raw, []byte("\n")) {
		return 1
	}
	return 0
}

func wrapBearerVerifierError(err error) error {
	if errors.Is(err, ErrEmptyBearerToken) || errors.Is(err, ErrInvalidBearerToken) {
		return fmt.Errorf("%w: %w", ErrSecretInvalid, err)
	}
	return err
}

func (v *Verifier) VerifyBytes(candidate []byte) bool {
	if !v.IsValid() {
		return false
	}
	var equal bool
	Do(func() {
		got := computeHMACSHA256(v.key, candidate)
		equal = subtle.ConstantTimeCompare(got[:], v.expectedMAC[:]) == 1
		clear(got[:])
	})
	return equal
}

func (v *Verifier) VerifyBox(
	//xops:borrowed
	box *SecretBox,
) bool {
	if !v.IsValid() || !box.IsValid() {
		return false
	}
	var equal bool
	Do(func() {
		got := computeHMACSHA256(v.key, box.raw)
		equal = subtle.ConstantTimeCompare(got[:], v.expectedMAC[:]) == 1
		clear(got[:])
	})
	return equal
}

func (v *Verifier) Wipe() {
	if v == nil {
		return
	}
	clear(v.key[:])
	clear(v.expectedMAC[:])
	v.valid = false
}

func (v *Verifier) IsValid() bool {
	return v != nil && v.valid && v.key != ([sha256.Size]byte{})
}

func (v *Verifier) IsZero() bool { return !v.IsValid() }

func (v Verifier) String() string { return redactedSecretPlaceholder }

func (v Verifier) GoString() string { return redactedSecretPlaceholder }

func computeHMACSHA256(key [sha256.Size]byte, data []byte) [sha256.Size]byte {
	var sum [sha256.Size]byte
	mac := hmac.New(sha256.New, key[:])
	_, _ = mac.Write(data)
	mac.Sum(sum[:0])
	return sum
}
