// Package assembly 负责引擎构造期与运行期的底层基础设施装配与接线。
package assembly

import (
	"context"
	"sync"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/ports"
)

type HostTrustObserver struct {
	inner ports.HostTrustPort
	mu    sync.Mutex
	byEP  map[string]inventory.KeyFingerprint
}

func NewHostTrustObserver(inner ports.HostTrustPort) *HostTrustObserver {
	return &HostTrustObserver{inner: inner, byEP: map[string]inventory.KeyFingerprint{}}
}

type (
	globalKnownHostsAlgoProvider interface {
		PreferredAlgorithmsWithGlobal(ctx context.Context, endpoint netaddr.Endpoint, userKnownHosts, globalKnownHosts option.KnownHostsList) ([]string, error)
	}
	policyHostTrustVerifier interface {
		VerifyHostKeyWithPolicy(ctx context.Context, req ports.HostTrustRequest, globalKnownHosts option.KnownHostsList, verifyDNS option.VerifyHostKeyDNSMode) (ports.HostTrustCheck, error)
	}
	sshfpPolicyCapable interface {
		HandlesVerifyHostKeyDNS() bool
	}
	hashedHostKeyRecorder interface {
		RecordHostKeyWithHash(ctx context.Context, endpoint netaddr.Endpoint, key ports.PublicKeyInfo, knownHosts option.KnownHostsList, hashHostnames bool) error
	}
)

func (o *HostTrustObserver) PreferredAlgorithms(ctx context.Context, ep netaddr.Endpoint, kh option.KnownHostsList) ([]string, error) {
	return o.inner.PreferredAlgorithms(ctx, ep, kh)
}

func (o *HostTrustObserver) PreferredAlgorithmsWithGlobal(ctx context.Context, ep netaddr.Endpoint, userKH, globalKH option.KnownHostsList) ([]string, error) {
	if gp, ok := o.inner.(globalKnownHostsAlgoProvider); ok {
		return gp.PreferredAlgorithmsWithGlobal(ctx, ep, userKH, globalKH)
	}
	return o.inner.PreferredAlgorithms(ctx, ep, userKH)
}

func (o *HostTrustObserver) VerifyHostKey(ctx context.Context, req ports.HostTrustRequest) (ports.HostTrustCheck, error) {
	chk, err := o.inner.VerifyHostKey(ctx, req)
	o.observeCheck(chk, err)
	return chk, err
}

func (o *HostTrustObserver) VerifyHostKeyWithPolicy(
	ctx context.Context,
	req ports.HostTrustRequest,
	globalKH option.KnownHostsList,
	verifyDNS option.VerifyHostKeyDNSMode,
) (ports.HostTrustCheck, error) {
	var (
		chk ports.HostTrustCheck
		err error
	)
	if pv, ok := o.inner.(policyHostTrustVerifier); ok {
		chk, err = pv.VerifyHostKeyWithPolicy(ctx, req, globalKH, verifyDNS)
	} else {
		chk, err = o.inner.VerifyHostKey(ctx, req)
	}
	o.observeCheck(chk, err)
	return chk, err
}

func (o *HostTrustObserver) HandlesVerifyHostKeyDNS() bool {
	if o == nil || o.inner == nil {
		return false
	}
	if sshfpCap, ok := o.inner.(sshfpPolicyCapable); ok {
		return sshfpCap.HandlesVerifyHostKeyDNS()
	}
	_, hasPolicy := o.inner.(policyHostTrustVerifier)
	return hasPolicy
}

func (o *HostTrustObserver) ObserveHostTrustCheck(chk ports.HostTrustCheck) {
	if o == nil {
		return
	}
	o.observeCheck(chk, nil)
}

func (o *HostTrustObserver) RecordHostKey(ctx context.Context, ep netaddr.Endpoint, key ports.PublicKeyInfo, kh option.KnownHostsList) error {
	err := o.inner.RecordHostKey(ctx, ep, key, kh)
	o.observeRecord(ep, key, err)
	return err
}

func (o *HostTrustObserver) RecordHostKeyWithHash(ctx context.Context, ep netaddr.Endpoint, key ports.PublicKeyInfo, kh option.KnownHostsList, hashHostnames bool) error {
	var err error
	if hr, ok := o.inner.(hashedHostKeyRecorder); ok {
		err = hr.RecordHostKeyWithHash(ctx, ep, key, kh, hashHostnames)
	} else {
		err = o.inner.RecordHostKey(ctx, ep, key, kh)
	}
	o.observeRecord(ep, key, err)
	return err
}

func (o *HostTrustObserver) observeCheck(chk ports.HostTrustCheck, err error) {
	if err == nil && chk.Endpoint().IsValid() {
		switch chk.Status() {
		case ports.HostTrustTrusted:
			o.set(chk.Endpoint(), chk.Presented().Fingerprint(), chk.Presented().IsValid())
		case ports.HostTrustMismatch, ports.HostTrustRevoked:
			o.set(chk.Endpoint(), algebraic.Zero[inventory.KeyFingerprint](), false)
		}
	}
}

func (o *HostTrustObserver) observeRecord(ep netaddr.Endpoint, key ports.PublicKeyInfo, err error) {
	if err == nil && ep.IsValid() && key.IsValid() {
		o.set(ep, key.Fingerprint(), true)
	}
}

func (o *HostTrustObserver) set(ep netaddr.Endpoint, fp inventory.KeyFingerprint, keep bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if keep {
		o.byEP[ep.String()] = fp
		return
	}
	delete(o.byEP, ep.String())
}

func (o *HostTrustObserver) Lookup(ep netaddr.Endpoint) (inventory.KeyFingerprint, bool) {
	if o == nil || !ep.IsValid() {
		return algebraic.Zero[inventory.KeyFingerprint](), false
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	fp, ok := o.byEP[ep.String()]
	return fp, ok && fp.IsValid()
}
