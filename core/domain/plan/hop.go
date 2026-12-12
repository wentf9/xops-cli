package plan

import (
	"crypto/sha256"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"fmt"
	"io"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/security"
)

const hopSpecDomainTag = "xops.plan.hop_spec.v1"

type HopSpecInput struct {
	HopIndex         uint32
	NodeID           string
	Origin           option.OriginKind
	Endpoint         netaddr.Endpoint
	OriginalHost     option.OriginalHostSpec
	CanonicalHost    algebraic.Option[netaddr.CanonicalHost]
	ResolvedEndpoint algebraic.Option[netaddr.Endpoint]
	Username         option.Username
	Auth             inventory.AuthMethod
	Transport        TransportPolicySpec
}

//xops:opaque
//xops:failclosed
//xops:canonicalhash
type HopSpec struct {
	hopIndex         uint32
	nodeID           string
	origin           option.OriginKind
	endpoint         netaddr.Endpoint
	originalHost     option.OriginalHostSpec
	canonicalHost    algebraic.Option[netaddr.CanonicalHost]
	resolvedEndpoint algebraic.Option[netaddr.Endpoint]
	username         option.Username
	auth             inventory.AuthMethod
	authKind         inventory.AuthMethodKind
	authDigest       security.Digest
	transport        TransportPolicySpec
	valid            bool
}

func AuthMethodDigest(auth inventory.AuthMethod) (security.Digest, error) {
	h := sha256.New()
	if err := inventory.WriteAuthMethodCanonical(h, auth); err != nil {
		var zero security.Digest
		return zero, fmt.Errorf("%w: %w", ErrInvalidHopSpec, err)
	}
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	return security.DigestFromSHA256(sum), nil
}

func NewHopSpec(in HopSpecInput) (HopSpec, error) {
	if err := validateHopSpecInput(in); err != nil {
		return HopSpec{}, err
	}
	digest, err := AuthMethodDigest(in.Auth)
	if err != nil {
		return HopSpec{}, err
	}
	return HopSpec{
		hopIndex: in.HopIndex, nodeID: in.NodeID, origin: in.Origin,
		endpoint: in.Endpoint, originalHost: in.OriginalHost,
		canonicalHost: in.CanonicalHost, resolvedEndpoint: in.ResolvedEndpoint,
		username: in.Username, auth: in.Auth, authKind: in.Auth.Kind(), authDigest: digest,
		transport: in.Transport, valid: true,
	}, nil
}

func (h HopSpec) WithFrozenCanonical(canonicalHost algebraic.Option[netaddr.CanonicalHost], resolvedEndpoint algebraic.Option[netaddr.Endpoint]) (HopSpec, error) {
	if !h.IsValid() {
		return HopSpec{}, ErrInvalidHopSpec
	}
	if err := validateFrozenCanonical(h.origin, h.endpoint, canonicalHost, resolvedEndpoint); err != nil {
		return HopSpec{}, err
	}
	out := h
	out.canonicalHost = canonicalHost
	out.resolvedEndpoint = resolvedEndpoint
	return out, nil
}

func NewHopSpecFromAuth(hopIndex uint32, nodeID string, user option.Username, auth inventory.AuthMethod, policy option.EffectivePolicy) (HopSpec, error) {
	if !policy.IsValid() {
		return HopSpec{}, fmt.Errorf("%w: effective_policy is invalid", ErrInvalidHopSpec)
	}
	tp, err := TransportPolicyFromEffective(policy)
	if err != nil {
		return HopSpec{}, fmt.Errorf("%w: %w", ErrInvalidHopSpec, err)
	}
	return NewHopSpec(HopSpecInput{
		HopIndex: hopIndex, NodeID: nodeID, Origin: policy.Origin(),
		Endpoint: policy.Endpoint(), OriginalHost: policy.OriginalHost(),
		Username: user, Auth: auth, Transport: tp,
	})
}

func NewIntermediateHopSpecFromAuth(hopIndex uint32, nodeID string, user option.Username, auth inventory.AuthMethod, policy option.EffectivePolicy) (HopSpec, error) {
	if !policy.IsValid() {
		return HopSpec{}, fmt.Errorf("%w: effective_policy is invalid", ErrInvalidHopSpec)
	}
	return NewHopSpecFromAuth(hopIndex, nodeID, user, auth, policy.ForIntermediateHop())
}

func (h HopSpec) StripForIntermediateHop() HopSpec {
	if !h.IsValid() {
		return HopSpec{}
	}
	out := h
	out.transport = h.transport.StripForIntermediateHop()
	return out
}

func (h HopSpec) withoutControlPolicy() HopSpec {
	if !h.IsValid() {
		return HopSpec{}
	}
	out := h
	out.transport = h.transport.withoutControlPolicy()
	return out
}

func (h HopSpec) withoutForwardAgent() HopSpec {
	if !h.IsValid() {
		return HopSpec{}
	}
	out := h
	out.transport = h.transport.withoutForwardAgent()
	return out
}

func (h HopSpec) withoutForwardX11() HopSpec {
	if !h.IsValid() {
		return HopSpec{}
	}
	out := h
	out.transport = h.transport.withoutForwardX11()
	return out
}

func validateHopSpecInput(in HopSpecInput) error {
	switch {
	case !isValidNodeLabel(in.NodeID):
		return fmt.Errorf("%w: invalid node_id: %s", ErrInvalidHopSpec, in.NodeID)
	case !in.Origin.IsValid():
		return fmt.Errorf("%w: origin is invalid", ErrInvalidHopSpec)
	case !in.Endpoint.IsValid() || !in.OriginalHost.IsValid():
		return fmt.Errorf("%w: endpoint is invalid", ErrInvalidHopSpec)
	case !in.Username.IsValid():
		return fmt.Errorf("%w: username is invalid", ErrInvalidHopSpec)
	case in.Auth == nil || !in.Auth.IsValid() || !in.Auth.Kind().IsValid():
		return fmt.Errorf("%w: auth is invalid", ErrInvalidHopSpec)
	case !in.Transport.IsValid():
		return fmt.Errorf("%w: %w", ErrInvalidHopSpec, ErrInvalidTransportPolicy)
	}
	return validateFrozenCanonical(in.Origin, in.Endpoint, in.CanonicalHost, in.ResolvedEndpoint)
}

func validateFrozenCanonical(
	_ option.OriginKind,
	endpoint netaddr.Endpoint,
	canonicalHost algebraic.Option[netaddr.CanonicalHost],
	resolvedEndpoint algebraic.Option[netaddr.Endpoint],
) error {
	ch, hasCH := canonicalHost.Get()
	re, hasRE := resolvedEndpoint.Get()
	if !hasCH && !hasRE {
		return nil
	}
	if !endpoint.Host().IsDNS() {
		return fmt.Errorf("%w: canonical_host is invalid", ErrInvalidHopSpec)
	}
	if hasCH && (!ch.IsValid() || !ch.IsDNS()) {
		return fmt.Errorf("%w: canonical_host is invalid", ErrInvalidHopSpec)
	}
	if hasRE && (!hasCH || !re.IsValid() || !re.Host().IsIP() || re.Port() != endpoint.Port()) {
		return fmt.Errorf("%w: resolved_endpoint is invalid", ErrInvalidHopSpec)
	}
	return nil
}

func isValidFrozenCanonical(
	_ option.OriginKind,
	endpoint netaddr.Endpoint,
	canonicalHost algebraic.Option[netaddr.CanonicalHost],
	resolvedEndpoint algebraic.Option[netaddr.Endpoint],
) bool {
	ch, hasCH := canonicalHost.Get()
	re, hasRE := resolvedEndpoint.Get()
	if !hasCH && !hasRE {
		return true
	}
	if !endpoint.Host().IsDNS() {
		return false
	}
	if hasCH && (!ch.IsValid() || !ch.IsDNS()) {
		return false
	}
	return !hasRE || (hasCH && re.IsValid() && re.Host().IsIP() && re.Port() == endpoint.Port())
}

func (h HopSpec) IsValid() bool {
	return h.valid && h.nodeID != "" && h.origin.IsValid() && h.endpoint.IsValid() &&
		h.originalHost.IsValid() && isValidFrozenCanonical(h.origin, h.endpoint, h.canonicalHost, h.resolvedEndpoint) &&
		h.username.IsValid() && h.auth != nil && h.auth.IsValid() &&
		h.authKind.IsValid() && h.auth.Kind() == h.authKind && h.authDigest.IsValid() && h.transport.IsValid()
}
func (h HopSpec) IsZero() bool                          { return !h.IsValid() }
func (h HopSpec) HopIndex() uint32                      { return h.hopIndex }
func (h HopSpec) NodeID() string                        { return h.nodeID }
func (h HopSpec) Origin() option.OriginKind             { return h.origin }
func (h HopSpec) Endpoint() netaddr.Endpoint            { return h.endpoint }
func (h HopSpec) OriginalHost() option.OriginalHostSpec { return h.originalHost }
func (h HopSpec) CanonicalHost() algebraic.Option[netaddr.CanonicalHost] {
	return algebraic.OrZero(h.IsValid(), h.canonicalHost)
}
func (h HopSpec) ResolvedEndpoint() algebraic.Option[netaddr.Endpoint] {
	return algebraic.OrZero(h.IsValid(), h.resolvedEndpoint)
}

func (h HopSpec) EffectiveDialEndpoint() netaddr.Endpoint {
	if !h.IsValid() {
		var zero netaddr.Endpoint
		return zero
	}
	if re, ok := h.resolvedEndpoint.Get(); ok {
		return re
	}
	return h.endpoint
}
func (h HopSpec) Username() option.Username          { return h.username }
func (h HopSpec) Auth() inventory.AuthMethod         { return algebraic.OrZero(h.IsValid(), h.auth) }
func (h HopSpec) AuthKind() inventory.AuthMethodKind { return h.authKind }
func (h HopSpec) AuthDigest() security.Digest        { return h.authDigest }
func (h HopSpec) Transport() TransportPolicySpec     { return h.transport }

func (h HopSpec) Equal(o HopSpec) bool {
	chA, okCA := h.canonicalHost.Get()
	chB, okCB := o.canonicalHost.Get()
	reA, okRA := h.resolvedEndpoint.Get()
	reB, okRB := o.resolvedEndpoint.Get()
	return h.IsValid() && o.IsValid() && h.hopIndex == o.hopIndex && h.nodeID == o.nodeID &&
		h.origin == o.origin && h.endpoint.Equal(o.endpoint) && h.originalHost.Equal(o.originalHost) &&
		okCA == okCB && (!okCA || chA.Equal(chB)) && okRA == okRB && (!okRA || reA.Equal(reB)) &&
		h.username.Equal(o.username) && inventory.EqualAuthMethod(h.auth, o.auth) &&
		h.authKind == o.authKind && h.authDigest.Equal(o.authDigest) && h.transport.Equal(o.transport)
}

func (h HopSpec) WriteCanonical(w io.Writer) error {
	if w == nil {
		return ErrNilWriter
	}
	if !h.valid || !h.IsValid() {
		return ErrInvalidHopSpec
	}
	enc := &canonicalEncoder{w: w}
	enc.writeString(hopSpecDomainTag)
	enc.writeUint32(h.hopIndex)
	enc.writeString(h.nodeID)
	enc.writeUint8(uint8(h.origin))
	enc.writeString(h.endpoint.String())
	enc.writeString(h.originalHost.String())
	writeOptCanonicalHost(enc, h.canonicalHost)
	writeOptEndpoint(enc, h.resolvedEndpoint)
	enc.writeString(h.username.String())
	if enc.err == nil {
		enc.fail(inventory.WriteAuthMethodCanonical(w, h.auth))
	}
	enc.writeUint8(uint8(h.authKind))
	sum, ok := h.authDigest.Bytes()
	if !ok {
		return ErrInvalidHopSpec
	}
	enc.writeBytes(sum[:])
	if enc.err == nil {
		enc.fail(h.transport.WriteCanonical(w))
	}
	return enc.err
}

func writeOptCanonicalHost(enc *canonicalEncoder, opt algebraic.Option[netaddr.CanonicalHost]) {
	if h, ok := opt.Get(); ok {
		enc.writeUint8(1)
		enc.writeString(h.String())
	} else {
		enc.writeUint8(0)
	}
}

func writeOptEndpoint(enc *canonicalEncoder, opt algebraic.Option[netaddr.Endpoint]) {
	if ep, ok := opt.Get(); ok {
		enc.writeUint8(1)
		enc.writeString(ep.String())
	} else {
		enc.writeUint8(0)
	}
}

type authMethodWire struct{ auth inventory.AuthMethod }

func (a authMethodWire) MarshalJSONTo(enc *jsontext.Encoder) error {
	return inventory.MarshalAuthMethodTo(enc, a.auth)
}
func (a *authMethodWire) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	m, err := inventory.UnmarshalAuthMethodFrom(dec)
	if err != nil {
		a.auth = nil
		return err
	}
	a.auth = m
	return nil
}

type hopSpecWire struct {
	HopIndex         algebraic.Option[uint32]                   `json:"hop_index"`
	NodeID           algebraic.Option[string]                   `json:"node_id"`
	Origin           algebraic.Option[option.OriginKind]        `json:"origin"`
	Endpoint         algebraic.Option[netaddr.Endpoint]         `json:"endpoint"`
	OriginalHost     algebraic.Option[option.OriginalHostSpec]  `json:"original_host"`
	CanonicalHost    algebraic.Option[netaddr.CanonicalHost]    `json:"canonical_host,omitzero"`
	ResolvedEndpoint algebraic.Option[netaddr.Endpoint]         `json:"resolved_endpoint,omitzero"`
	Username         algebraic.Option[option.Username]          `json:"username"`
	Auth             algebraic.Option[authMethodWire]           `json:"auth"`
	AuthKind         algebraic.Option[inventory.AuthMethodKind] `json:"auth_kind"`
	AuthDigest       algebraic.Option[security.Digest]          `json:"auth_digest"`
	Transport        algebraic.Option[TransportPolicySpec]      `json:"transport"`
}

func (h HopSpec) MarshalJSONTo(enc *jsontext.Encoder) error {
	if !h.IsValid() {
		return ErrInvalidHopSpec
	}
	return jsonv2.MarshalEncode(enc, hopSpecWire{
		HopIndex: algebraic.Some(h.hopIndex), NodeID: algebraic.Some(h.nodeID),
		Origin: algebraic.Some(h.origin), Endpoint: algebraic.Some(h.endpoint),
		OriginalHost:  algebraic.Some(h.originalHost),
		CanonicalHost: h.canonicalHost, ResolvedEndpoint: h.resolvedEndpoint,
		Username: algebraic.Some(h.username),
		Auth:     algebraic.Some(authMethodWire{h.auth}),
		AuthKind: algebraic.Some(h.authKind), AuthDigest: algebraic.Some(h.authDigest),
		Transport: algebraic.Some(h.transport),
	})
}

func (h *HopSpec) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	return unmarshalJSONWithNullReject(h, dec, ErrInvalidHopSpec, func(w hopSpecWire) (HopSpec, error) {
		idx, okIdx := w.HopIndex.Get()
		nid, okN := w.NodeID.Get()
		ori, okO := w.Origin.Get()
		ep, okE := w.Endpoint.Get()
		origHost, okH := w.OriginalHost.Get()
		user, okU := w.Username.Get()
		aw, okA := w.Auth.Get()
		ak, okAK := w.AuthKind.Get()
		ad, okAD := w.AuthDigest.Get()
		tp, okT := w.Transport.Get()
		if !okIdx || !okN || !okO || !okE || !okH || !okU || !okA || !okAK || !okAD || !okT {
			return HopSpec{}, fmt.Errorf("%w: missing required field hop_spec", ErrInvalidHopSpec)
		}
		rebuilt, err := NewHopSpec(HopSpecInput{
			HopIndex: idx, NodeID: nid, Origin: ori, Endpoint: ep, OriginalHost: origHost,
			CanonicalHost: w.CanonicalHost, ResolvedEndpoint: w.ResolvedEndpoint,
			Username: user, Auth: aw.auth, Transport: tp,
		})
		if err != nil {
			return HopSpec{}, err
		}
		if rebuilt.authKind != ak || !rebuilt.authDigest.Equal(ad) {
			return HopSpec{}, fmt.Errorf("%w: auth_digest digest verification failed", ErrTamperedPlanDigest)
		}
		return rebuilt, nil
	})
}
