package secret

import "crypto/subtle"

const redactedSecretPlaceholder = "[REDACTED]"

//xops:opaque
//xops:failclosed
type SecretBox struct {
	raw   []byte
	valid bool
	wiped bool
}

//xops:syncclosure
//xops:borrowed
func WithBytes(raw []byte, fn func(box *SecretBox) error) error {
	defer clear(raw)
	if fn == nil {
		return ErrNilCallback
	}
	box := &SecretBox{}
	defer box.Wipe()
	Do(func() {
		cp := make([]byte, len(raw))
		copy(cp, raw)
		clear(raw)
		box.raw = cp
		box.valid = true
	})
	return fn(box)
}

// Use passes a freshly copied plaintext buffer cleared on exit, so callbacks may mutate or clear(plain) without affecting later Use or Equal calls.
//
//xops:syncclosure
//xops:borrowed
//xops:secretuse
func (b *SecretBox) Use(fn func(plain []byte) error) error {
	if b == nil {
		return ErrSecretInvalid
	}
	if b.wiped {
		return ErrSecretWiped
	}
	if !b.valid {
		return ErrSecretInvalid
	}
	if fn == nil {
		return ErrNilCallback
	}
	var cbErr error
	Do(func() {
		buf := make([]byte, len(b.raw))
		copy(buf, b.raw)
		defer clear(buf)
		cbErr = fn(buf)
	})
	return cbErr
}

func (b *SecretBox) Equal(other *SecretBox) bool {
	if !b.IsValid() || !other.IsValid() {
		return false
	}
	equal := false
	Do(func() {
		equal = subtle.ConstantTimeCompare(b.raw, other.raw) == 1
	})
	return equal
}

func (b *SecretBox) Wipe() {
	if b == nil {
		return
	}
	clear(b.raw)
	b.raw = nil
	b.valid = false
	b.wiped = true
}

func (b *SecretBox) IsValid() bool {
	if b == nil || !b.valid || b.wiped {
		return false
	}
	return true
}

func (b *SecretBox) IsWiped() bool {
	if b == nil || !b.wiped {
		return false
	}
	return true
}

func (b *SecretBox) Len() int {
	if !b.IsValid() {
		return 0
	}
	return len(b.raw)
}

func (b SecretBox) String() string {
	return redactedSecretPlaceholder
}

func (b SecretBox) GoString() string {
	return redactedSecretPlaceholder
}
