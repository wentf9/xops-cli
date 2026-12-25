package simports

import (
	"context"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/internal/sim/simstate"
	"github.com/wentf9/xops-cli/core/ports"
)

//xops:opaque
//xops:failclosed
type KeySigner struct {
	simBase
	keys   []ports.PublicKeyInfo
	byPath map[string]inventory.KeyFingerprint
}

func NewKeySigner(keys ...ports.PublicKeyInfo) *KeySigner {
	s := &KeySigner{simBase: newSimBase(), byPath: make(map[string]inventory.KeyFingerprint)}
	for _, k := range keys {
		s.AddKey(k, "")
	}
	return s
}

func (s *KeySigner) AddKey(pub ports.PublicKeyInfo, keyPath string) {
	if pub.IsValid() {
		s.withLock(func() {
			s.keys = append(s.keys, pub)
			if keyPath != "" {
				s.byPath[keyPath] = pub.Fingerprint()
			}
		})
	}
}

func (s *KeySigner) ListPublicKeys(ctx context.Context, auth inventory.AuthMethod) ([]ports.PublicKeyInfo, error) {
	if err := s.check(ctx, "signer.list", auth != nil && auth.IsValid()); err != nil {
		return nil, err
	}
	return withLockRet(&s.simBase, nil, func() []ports.PublicKeyInfo { return slices.Clone(s.keys) }), nil
}

func (s *KeySigner) Sign(ctx context.Context, key inventory.KeyFingerprint, algorithm string, data []byte) (out ports.Signature, err error) {
	if err = s.check(ctx, "signer.sign", key.IsValid(), algorithm != ""); err != nil {
		return out, err
	}
	if !withLockRet(&s.simBase, false, func() bool {
		return slices.ContainsFunc(s.keys, func(k ports.PublicKeyInfo) bool { return k.Fingerprint().Equal(key) })
	}) {
		return out, ports.ErrSignerUnavailable
	}
	return simstate.SignSimKey("", key, algorithm, data)
}

func (s *KeySigner) InspectPrivateKeyFingerprint(ctx context.Context, keyPath inventory.KeyPathSpec, _ algebraic.Option[secret.Ref]) (out inventory.KeyFingerprint, err error) {
	if err = s.check(ctx, "signer.inspect", keyPath.IsValid()); err != nil {
		return out, err
	}
	if fp := withLockRet(&s.simBase, out, func() inventory.KeyFingerprint { return s.byPath[keyPath.String()] }); fp.IsValid() {
		return fp, nil
	}
	return out, ports.ErrNotFound
}

//xops:opaque
//xops:failclosed
type HostTrust struct {
	simBase
	trusted map[string][]ports.PublicKeyInfo
	revoked map[inventory.KeyFingerprint]bool
}

func NewHostTrust() *HostTrust {
	return &HostTrust{simBase: newSimBase(), trusted: make(map[string][]ports.PublicKeyInfo), revoked: make(map[inventory.KeyFingerprint]bool)}
}

func (t *HostTrust) RevokeKey(fp inventory.KeyFingerprint) {
	if fp.IsValid() {
		t.withLock(func() { t.revoked[fp] = true })
	}
}

func (t *HostTrust) activeKnownLocked(epKey string) []ports.PublicKeyInfo {
	var active []ports.PublicKeyInfo
	for _, k := range t.trusted[epKey] {
		if !t.revoked[k.Fingerprint()] {
			active = append(active, k)
		}
	}
	return active
}

func (t *HostTrust) PreferredAlgorithms(ctx context.Context, ep netaddr.Endpoint, _ option.KnownHostsList) ([]string, error) {
	if err := t.check(ctx, "trust.algos", ep.IsValid()); err != nil {
		return nil, err
	}
	return withLockRet(&t.simBase, nil, func() []string { return simstate.PreferredAlgosFromKeys(t.activeKnownLocked(ep.String())) }), nil
}

func (t *HostTrust) VerifyHostKey(ctx context.Context, req ports.HostTrustRequest) (out ports.HostTrustCheck, err error) {
	if err = t.check(ctx, "trust.verify", req.IsValid()); err != nil {
		return out, err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return simstate.BuildHostTrustCheck(req, t.activeKnownLocked(req.Endpoint().String()), t.revoked[req.Presented().Fingerprint()])
}

func (t *HostTrust) RecordHostKey(ctx context.Context, ep netaddr.Endpoint, key ports.PublicKeyInfo, _ option.KnownHostsList) error {
	if err := t.check(ctx, "trust.record", ep.IsValid(), key.IsValid()); err != nil {
		return err
	}
	var revErr error
	t.withLock(func() {
		if t.revoked[key.Fingerprint()] {
			revErr = ports.ErrHostKeyRevoked
			return
		}
		if k := ep.String(); !slices.ContainsFunc(t.trusted[k], func(ex ports.PublicKeyInfo) bool { return ex.Fingerprint().Equal(key.Fingerprint()) }) {
			t.trusted[k] = append(t.trusted[k], key)
		}
	})
	return revErr
}
