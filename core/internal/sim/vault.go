package sim

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"fmt"
	"io"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/internal/sim/memtree"
	"github.com/wentf9/xops-cli/core/internal/sim/simports"
	"github.com/wentf9/xops-cli/core/ports"
)

//xops:opaque
//xops:failclosed
type SeededRand struct {
	simBase
	state   [4]uint64
	readErr error
}

func NewSeededRand(seed uint64) *SeededRand {
	return &SeededRand{simBase: newSimBase(nil), state: memtree.SeedXoshiro256(seed)}
}
func (r *SeededRand) nextLocked() uint64 { return memtree.NextXoshiro256(&r.state) }

func (r *SeededRand) SetReadFault(err error) { r.withLock(func() { r.readErr = err }) }
func (r *SeededRand) Uint64() uint64         { return withLockRet(&r.simBase, 0, r.nextLocked) }
func (r *SeededRand) Bool() bool             { return r.Uint64()&1 == 1 }
func (r *SeededRand) Fork() *SeededRand      { return NewSeededRand(r.Uint64()) }
func (r *SeededRand) Chance(num, den int) bool {
	return num > 0 && den > 0 && r.ok() && (num >= den || r.IntN(den) < num)
}
func (r *SeededRand) IntN(n int) int {
	if n <= 1 || !r.ok() {
		return 0
	}
	return int(r.Uint64() % uint64(n))
}
func (r *SeededRand) Perm(n int) []int {
	if n <= 0 {
		return nil
	}
	out := make([]int, n)
	for i := range n {
		j := r.IntN(i + 1)
		out[i], out[j] = out[j], i
	}
	return out
}
func (r *SeededRand) Read(p []byte) (int, error) {
	if !r.ok() {
		return 0, ErrSimNotInitialized
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.readErr != nil {
		return 0, r.readErr
	}
	memtree.FillXoshiro256Bytes(&r.state, p)
	return len(p), nil
}

type vaultCipherRecord struct{ nonce, ciphertext []byte }

func cloneVaultRecord(r vaultCipherRecord) vaultCipherRecord {
	return vaultCipherRecord{bytes.Clone(r.nonce), bytes.Clone(r.ciphertext)}
}

type simVaultSnapshot struct {
	generation uint64
	unlockMode algebraic.Option[ports.VaultUnlockMode]
	masterHash [32]byte
	key        [32]byte
	entries    map[secret.Ref]vaultCipherRecord
}

//xops:opaque
//xops:failclosed
type SimVault struct {
	simBase
	vaultInited, locked, verifyMismatch bool
	unlockMode                          algebraic.Option[ports.VaultUnlockMode]
	nonInteractive                      bool
	promptTimeout                       algebraic.Option[algebraic.Duration]
	kdfParams                           algebraic.Option[ports.VaultKDFParams]
	generation                          uint64
	orphanTempFiles                     uint64
	staleReencryptDirs                  uint64
	activeLocks                         uint64
	masterHash, key, wrappedKey         [32]byte
	rng                                 *SeededRand
	entries                             map[secret.Ref]vaultCipherRecord
	clones                              map[string]simVaultSnapshot
}

func NewSimVault(rng *SeededRand) *SimVault {
	v := NewUninitializedSimVault(rng)
	v.vaultInited, v.locked, v.masterHash, v.key = true, false, sha256.Sum256([]byte("sim-default-master")), v.wrappedKey
	return v
}

func NewUninitializedSimVault(rng *SeededRand) *SimVault {
	if rng == nil {
		rng = NewSeededRand(1)
	}
	var key [32]byte
	_, _ = io.ReadFull(rng, key[:])
	return &SimVault{
		simBase: newSimBase(rng), locked: true, wrappedKey: key, rng: rng,
		entries: make(map[secret.Ref]vaultCipherRecord),
		clones:  make(map[string]simVaultSnapshot),
	}
}

func (v *SimVault) SetVerifyMismatch(en bool) { v.withLock(func() { v.verifyMismatch = en }) }
func (v *SimVault) IsLocked() bool {
	return withLockRet(&v.simBase, true, func() bool { return !v.vaultInited || v.locked })
}
func (v *SimVault) CiphertextFor(ref secret.Ref) (ct []byte, ok bool) {
	if ref.IsValid() {
		v.withLock(func() { rec, ex := v.entries[ref]; ct, ok = bytes.Clone(rec.ciphertext), ex })
	}
	return ct, ok
}
func (v *SimVault) TamperCiphertext(ref secret.Ref) bool {
	return ref.IsValid() && withLockRet(&v.simBase, false, func() bool {
		if rec, ok := v.entries[ref]; ok && len(rec.ciphertext) > 0 {
			rec.ciphertext[0] ^= 0xff
			v.entries[ref] = rec
			return true
		}
		return false
	})
}

//xops:syncclosure
//xops:borrowed
func (v *SimVault) WithSecret(ctx context.Context, ref secret.Ref, fn func(box *secret.SecretBox) error) error {
	if err := v.checkFn(ctx, fn != nil, "vault.get", ref.IsValid()); err != nil {
		return err
	}
	var stored vaultCipherRecord
	if err := withLockRet(&v.simBase, ErrSimNotInitialized, func() error {
		if !v.vaultInited || v.locked {
			return ports.ErrVaultLocked
		}
		r, ok := v.entries[ref]
		if !ok {
			return ports.ErrSecretNotFound
		}
		stored = cloneVaultRecord(r)
		return nil
	}); err != nil {
		return err
	}
	plain, err := openAESGCM(v.key, stored, []byte(ref.String()))
	if err != nil {
		return fmt.Errorf("%w: %w", ports.ErrCorruptData, err)
	}
	defer clear(plain)
	return secret.WithBytes(plain, func(box *secret.SecretBox) error { return fn(box) })
}

func (v *SimVault) PutAndVerify(
	ctx context.Context,
	ref secret.Ref,
	//xops:borrowed
	box *secret.SecretBox,
) error {
	if err := v.check(ctx, "vault.put", ref.IsValid(), box.IsValid()); err != nil {
		return err
	}
	rec, err := sealSecretBox(v.key, v.rng, []byte(ref.String()), box)
	if err != nil {
		return err
	}
	v.mu.Lock()
	locked, mismatch := !v.vaultInited || v.locked, v.verifyMismatch
	prev, hadPrev := v.entries[ref]
	var stored vaultCipherRecord
	if !locked {
		v.entries[ref] = cloneVaultRecord(rec)
		stored = cloneVaultRecord(v.entries[ref])
	}
	v.mu.Unlock()
	if locked {
		return ports.ErrVaultLocked
	}
	if err := v.verifyStoredRecord(ref, stored, mismatch, box); err != nil {
		v.withLock(func() {
			if hadPrev {
				v.entries[ref] = prev
			} else {
				delete(v.entries, ref)
			}
		})
		return err
	}
	return nil
}
func (v *SimVault) verifyStoredRecord(ref secret.Ref, stored vaultCipherRecord, mismatch bool, box *secret.SecretBox) error {
	plain, err := openAESGCM(v.key, stored, []byte(ref.String()))
	if err != nil {
		return fmt.Errorf("%w: %w", ports.ErrSecretVerifyFailed, err)
	}
	defer clear(plain)
	rbBytes := plain
	if mismatch {
		n := len(plain)
		clear(plain)
		rbBytes = make([]byte, n+1)
	}
	return secret.WithBytes(rbBytes, func(rb *secret.SecretBox) error {
		if !rb.Equal(box) {
			return ports.ErrSecretVerifyFailed
		}
		return nil
	})
}

func (v *SimVault) Delete(ctx context.Context, ref secret.Ref) error {
	if err := v.check(ctx, "vault.delete", ref.IsValid()); err != nil {
		return err
	}
	return withLockRet(&v.simBase, ErrSimNotInitialized, func() error {
		if !v.vaultInited || v.locked {
			return ports.ErrVaultLocked
		}
		if _, ok := v.entries[ref]; !ok {
			return ports.ErrSecretNotFound
		}
		delete(v.entries, ref)
		return nil
	})
}
func hashSecretBox(box *secret.SecretBox) (sum [32]byte, err error) {
	err = box.Use(func(plain []byte) error {
		h := sha256.New()
		_, _ = h.Write(plain)
		h.Sum(sum[:0])
		return nil
	})
	return sum, err
}
func sealSecretBox(key [32]byte, rng io.Reader, aad []byte, box *secret.SecretBox) (rec vaultCipherRecord, err error) {
	err = box.Use(func(plain []byte) error {
		block, bErr := aes.NewCipher(key[:])
		if bErr != nil {
			return bErr
		}
		aead, gErr := cipher.NewGCM(block)
		if gErr != nil {
			return gErr
		}
		nBuf := make([]byte, aead.NonceSize())
		if _, rErr := io.ReadFull(rng, nBuf); rErr != nil {
			return rErr
		}
		rec = vaultCipherRecord{nBuf, aead.Seal(nil, nBuf, plain, aad)}
		return nil
	})
	return rec, err
}
func openAESGCM(key [32]byte, rec vaultCipherRecord, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(rec.nonce) != aead.NonceSize() {
		return nil, ports.ErrCorruptData
	}
	return aead.Open(nil, rec.nonce, rec.ciphertext, aad)
}

type SimVaultControlRouter = simports.VaultControlRouter

func NewSimVaultControlRouter(stores map[string]ports.VaultControlPort) (*SimVaultControlRouter, error) {
	return simports.NewVaultControlRouter(stores)
}
