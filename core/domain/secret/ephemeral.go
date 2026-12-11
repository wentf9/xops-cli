package secret

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"io"
)

const (
	ephemeralKeyBytes   = sha256.Size
	ephemeralNonceBytes = 16
	ephemeralEncDomain  = "xops.secret.ephemeral.enc.v1"
	ephemeralMACDomain  = "xops.secret.ephemeral.mac.v1"
	ephemeralTagDomain  = "xops.secret.ephemeral.tag.v1"
)

//xops:opaque
//xops:failclosed
type EphemeralBox struct {
	key        [ephemeralKeyBytes]byte
	nonce      [ephemeralNonceBytes]byte
	ciphertext []byte
	tag        [sha256.Size]byte
	valid      bool
	wiped      bool
}

func SealEphemeral(
	entropy io.Reader,
	//xops:borrowed
	box *SecretBox,
) (*EphemeralBox, error) {
	if entropy == nil {
		return nil, fmt.Errorf("%w: Entropy is required", ErrSecretInvalid)
	}
	if box == nil {
		return nil, ErrSecretInvalid
	}
	if box.wiped {
		return nil, ErrSecretWiped
	}
	if !box.valid {
		return nil, ErrSecretInvalid
	}
	var key [ephemeralKeyBytes]byte
	var nonce [ephemeralNonceBytes]byte
	defer clear(key[:])
	defer clear(nonce[:])
	if _, err := io.ReadFull(entropy, key[:]); err != nil {
		return nil, err
	}
	if key == ([ephemeralKeyBytes]byte{}) {
		return nil, fmt.Errorf("%w: entropy source returned all-zero bytes", ErrSecretInvalid)
	}
	if _, err := io.ReadFull(entropy, nonce[:]); err != nil {
		return nil, err
	}
	var (
		ct  []byte
		tag [sha256.Size]byte
	)
	Do(func() {
		encKey := deriveEphemeralSubkey(key, ephemeralEncDomain)
		macKey := deriveEphemeralSubkey(key, ephemeralMACDomain)
		defer clear(encKey[:])
		defer clear(macKey[:])
		ct = make([]byte, len(box.raw))
		xorHMACCTR(ct, box.raw, encKey, nonce)
		tag = computeEphemeralTag(macKey, nonce, ct)
	})
	return &EphemeralBox{
		key:        key,
		nonce:      nonce,
		ciphertext: ct,
		tag:        tag,
		valid:      true,
	}, nil
}

//xops:syncclosure
//xops:borrowed
func (e *EphemeralBox) Open(fn func(box *SecretBox) error) error {
	if fn == nil {
		return ErrNilCallback
	}
	return e.OpenWithWiper(func(box *SecretBox, _ func()) error {
		return fn(box)
	})
}

// OpenWithWiper passes a temporary *SecretBox plus an early wipe closure so callers can zero plaintext right after auth succeeds without waiting for session exit.
//
//xops:syncclosure
func (e *EphemeralBox) OpenWithWiper(
	fn func(
		//xops:borrowed
		box *SecretBox,
		wipe func(),
	) error,
) error {
	if err := e.checkOpenReady(fn); err != nil {
		return err
	}
	var (
		box     *SecretBox
		tagGood bool
	)
	Do(func() {
		macKey := deriveEphemeralSubkey(e.key, ephemeralMACDomain)
		defer clear(macKey[:])
		expected := computeEphemeralTag(macKey, e.nonce, e.ciphertext)
		tagGood = subtle.ConstantTimeCompare(expected[:], e.tag[:]) == 1
		clear(expected[:])
		if !tagGood {
			return
		}
		encKey := deriveEphemeralSubkey(e.key, ephemeralEncDomain)
		defer clear(encKey[:])
		plain := make([]byte, len(e.ciphertext))
		xorHMACCTR(plain, e.ciphertext, encKey, e.nonce)
		box = &SecretBox{raw: plain, valid: true}
	})
	if !tagGood || box == nil {
		return ErrSecretInvalid
	}
	defer box.Wipe()
	return fn(box, box.Wipe)
}

func (e *EphemeralBox) checkOpenReady(fn func(*SecretBox, func()) error) error {
	if e == nil {
		return ErrSecretInvalid
	}
	if e.wiped {
		return ErrSecretWiped
	}
	if !e.valid || e.key == ([ephemeralKeyBytes]byte{}) {
		return ErrSecretInvalid
	}
	if fn == nil {
		return ErrNilCallback
	}
	return nil
}

func (e *EphemeralBox) Wipe() {
	if e == nil {
		return
	}
	clear(e.key[:])
	clear(e.nonce[:])
	clear(e.ciphertext)
	clear(e.tag[:])
	e.ciphertext = nil
	e.valid = false
	e.wiped = true
}

func (e *EphemeralBox) IsValid() bool {
	return e != nil && e.valid && !e.wiped && e.key != ([ephemeralKeyBytes]byte{})
}

func (e *EphemeralBox) IsWiped() bool {
	return e != nil && e.wiped
}

func (e EphemeralBox) String() string { return redactedSecretPlaceholder }

func (e EphemeralBox) GoString() string { return redactedSecretPlaceholder }

func deriveEphemeralSubkey(master [ephemeralKeyBytes]byte, domain string) [sha256.Size]byte {
	var out [sha256.Size]byte
	mac := hmac.New(sha256.New, master[:])
	_, _ = mac.Write([]byte(domain))
	mac.Sum(out[:0])
	return out
}

func computeEphemeralTag(macKey [sha256.Size]byte, nonce [ephemeralNonceBytes]byte, ct []byte) [sha256.Size]byte {
	var (
		tag    [sha256.Size]byte
		lenBuf [8]byte
	)
	binary.BigEndian.PutUint64(lenBuf[:], uint64(len(ct)))
	mac := hmac.New(sha256.New, macKey[:])
	_, _ = mac.Write([]byte(ephemeralTagDomain))
	_, _ = mac.Write(nonce[:])
	_, _ = mac.Write(lenBuf[:])
	_, _ = mac.Write(ct)
	mac.Sum(tag[:0])
	return tag
}

func xorHMACCTR(dst, src []byte, encKey [sha256.Size]byte, nonce [ephemeralNonceBytes]byte) {
	var (
		ctrBuf [8]byte
		stream [sha256.Size]byte
	)
	defer clear(stream[:])
	for offset, blockIdx := 0, uint64(0); offset < len(src); offset, blockIdx = offset+sha256.Size, blockIdx+1 {
		binary.BigEndian.PutUint64(ctrBuf[:], blockIdx)
		mac := hmac.New(sha256.New, encKey[:])
		_, _ = mac.Write(nonce[:])
		_, _ = mac.Write(ctrBuf[:])
		mac.Sum(stream[:0])
		n := min(sha256.Size, len(src)-offset)
		for i := range n {
			dst[offset+i] = src[offset+i] ^ stream[i]
		}
	}
}
