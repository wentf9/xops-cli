package plan

import (
	"crypto/sha256"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"fmt"
	"io"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
)

const (
	merkleHopDomainTag  = "xops.plan.merkle_hop.v1"
	sealedPlanDomainTag = "xops.plan.sealed_plan.v1"
	planCanonicalTag    = "xops.plan.sealed_plan_canonical.v1"
)

//xops:opaque
//xops:failclosed
//xops:canonicalhash
type SealedConnectionPlan struct {
	hops       algebraic.NonEmpty[HopSpec]
	hopDigests algebraic.NonEmpty[HopDigest]
	planDigest PlanDigest
	valid      bool
}

func SealConnectionPlan(hops ...HopSpec) (SealedConnectionPlan, error) {
	ne, err := algebraic.NonEmptyFromSlice(hops)
	if err != nil {
		return SealedConnectionPlan{}, fmt.Errorf("%w: hops must not be empty", ErrInvalidConnectionPlan)
	}
	return NewSealedConnectionPlan(ne)
}

func NewSealedConnectionPlan(hops algebraic.NonEmpty[HopSpec]) (SealedConnectionPlan, error) {
	if !hops.IsValid() {
		return SealedConnectionPlan{}, fmt.Errorf("%w: hops must not be empty", ErrInvalidConnectionPlan)
	}
	src := hops.Slice()
	if len(src) > maxPlanHops {
		return SealedConnectionPlan{}, fmt.Errorf("%w: hops count %d exceeds limit %d", ErrInvalidConnectionPlan, len(src), maxPlanHops)
	}
	normHops := make([]HopSpec, len(src))
	digests := make([]HopDigest, len(src))
	var prev HopDigest
	for i, hop := range src {
		if !hop.IsValid() {
			return SealedConnectionPlan{}, fmt.Errorf("%w: hops[%d] is invalid", ErrInvalidConnectionPlan, i)
		}
		if hop.hopIndex != uint32(i) {
			return SealedConnectionPlan{}, fmt.Errorf("%w: hops[%d].hop_index=%d is not contiguous", ErrInvalidConnectionPlan, i, uint64(hop.hopIndex))
		}
		if i < len(src)-1 {
			hop = hop.StripForIntermediateHop()
		}
		normHops[i] = hop
		hd, err := computeMerkleHopDigest(prev, hop)
		if err != nil {
			return SealedConnectionPlan{}, err
		}
		digests[i] = hd
		prev = hd
	}
	neHops, err := algebraic.NonEmptyFromSlice(normHops)
	if err != nil {
		return SealedConnectionPlan{}, fmt.Errorf("%w: %w", ErrInvalidConnectionPlan, err)
	}
	neDigests, err := algebraic.NonEmptyFromSlice(digests)
	if err != nil {
		return SealedConnectionPlan{}, fmt.Errorf("%w: %w", ErrInvalidConnectionPlan, err)
	}
	pd, err := computePlanDigest(uint64(len(normHops)), prev)
	if err != nil {
		return SealedConnectionPlan{}, err
	}
	return SealedConnectionPlan{hops: neHops, hopDigests: neDigests, planDigest: pd, valid: true}, nil
}

func computeMerkleHopDigest(parent HopDigest, hop HopSpec) (HopDigest, error) {
	h := sha256.New()
	enc := &canonicalEncoder{w: h}
	enc.writeString(merkleHopDomainTag)
	if sum, ok := parent.Bytes(); ok {
		enc.writeUint8(1)
		enc.writeBytes(sum[:])
	} else {
		enc.writeUint8(0)
	}
	if enc.err != nil {
		return HopDigest{}, enc.err
	}
	if err := hop.WriteCanonical(h); err != nil {
		return HopDigest{}, err
	}
	var out [sha256.Size]byte
	h.Sum(out[:0])
	return HopDigestFromSHA256(out), nil
}

func computePlanDigest(hopCount uint64, leaf HopDigest) (PlanDigest, error) {
	sum, ok := leaf.Bytes()
	if !ok || hopCount == 0 {
		return PlanDigest{}, ErrInvalidConnectionPlan
	}
	h := sha256.New()
	enc := &canonicalEncoder{w: h}
	enc.writeString(sealedPlanDomainTag)
	enc.writeUint64(hopCount)
	enc.writeBytes(sum[:])
	if enc.err != nil {
		return PlanDigest{}, enc.err
	}
	var out [sha256.Size]byte
	h.Sum(out[:0])
	return PlanDigestFromSHA256(out), nil
}

func (p SealedConnectionPlan) IsValid() bool {
	return p.valid && p.hops.IsValid() && p.hopDigests.IsValid() && p.hops.Len() == p.hopDigests.Len() && p.planDigest.IsValid()
}
func (p SealedConnectionPlan) IsZero() bool { return !p.IsValid() }
func (p SealedConnectionPlan) Len() int {
	if p.IsValid() {
		return p.hops.Len()
	}
	return 0
}
func (p SealedConnectionPlan) Hops() algebraic.NonEmpty[HopSpec] { return p.hops }
func (p SealedConnectionPlan) HopSlice() []HopSpec {
	if p.IsValid() {
		return p.hops.Slice()
	}
	return nil
}
func (p SealedConnectionPlan) HopDigests() []HopDigest {
	if p.IsValid() {
		return p.hopDigests.Slice()
	}
	return nil
}
func (p SealedConnectionPlan) PlanDigest() PlanDigest {
	if p.IsValid() {
		return p.planDigest
	}
	return PlanDigest{}
}

func (p SealedConnectionPlan) HopAt(index int) (HopSpec, bool) {
	if !p.IsValid() {
		return HopSpec{}, false
	}
	return p.hops.At(index)
}

func (p SealedConnectionPlan) HopDigestAt(index int) (HopDigest, bool) {
	if !p.IsValid() {
		return HopDigest{}, false
	}
	return p.hopDigests.At(index)
}

func (p SealedConnectionPlan) Target() (HopSpec, bool) {
	if !p.IsValid() {
		return HopSpec{}, false
	}
	return p.hops.At(p.hops.Len() - 1)
}

func (p SealedConnectionPlan) Prefix(count int) (SealedConnectionPlan, error) {
	if !p.IsValid() || count < 1 || count > p.hops.Len() {
		return SealedConnectionPlan{}, fmt.Errorf("%w: prefix value %d is out of range [1, %d]", ErrInvalidConnectionPlan, count, p.hops.Len())
	}
	subHops, err := algebraic.NonEmptyFromSlice(p.hops.Slice()[:count])
	if err != nil {
		return SealedConnectionPlan{}, err
	}
	subDigests, err := algebraic.NonEmptyFromSlice(p.hopDigests.Slice()[:count])
	if err != nil {
		return SealedConnectionPlan{}, err
	}
	leaf, ok := subDigests.At(count - 1)
	if !ok {
		return SealedConnectionPlan{}, ErrInvalidConnectionPlan
	}
	pd, err := computePlanDigest(uint64(count), leaf)
	if err != nil {
		return SealedConnectionPlan{}, err
	}
	return SealedConnectionPlan{hops: subHops, hopDigests: subDigests, planDigest: pd, valid: true}, nil
}

// WithoutLeafControlPolicy disables leaf ControlPolicy only, keeping intermediate HopDigests bit-identical for shared bastion pool reuse on ControlMaster fallback.
func (p SealedConnectionPlan) WithoutLeafControlPolicy() (SealedConnectionPlan, error) {
	if !p.IsValid() {
		return SealedConnectionPlan{}, ErrInvalidConnectionPlan
	}
	hops := p.hops.Slice()
	digests := p.hopDigests.Slice()
	last := len(hops) - 1
	hops[last] = hops[last].withoutControlPolicy()
	var parent HopDigest
	if last > 0 {
		parent = digests[last-1]
	}
	leafDig, err := computeMerkleHopDigest(parent, hops[last])
	if err != nil {
		return SealedConnectionPlan{}, err
	}
	digests[last] = leafDig
	neHops, err := algebraic.NonEmptyFromSlice(hops)
	if err != nil {
		return SealedConnectionPlan{}, fmt.Errorf("%w: %w", ErrInvalidConnectionPlan, err)
	}
	neDigests, err := algebraic.NonEmptyFromSlice(digests)
	if err != nil {
		return SealedConnectionPlan{}, fmt.Errorf("%w: %w", ErrInvalidConnectionPlan, err)
	}
	pd, err := computePlanDigest(uint64(len(hops)), leafDig)
	if err != nil {
		return SealedConnectionPlan{}, err
	}
	return SealedConnectionPlan{hops: neHops, hopDigests: neDigests, planDigest: pd, valid: true}, nil
}

// WithoutForwardAgent disables ForwardAgent on all hops while preserving IdentityAgent, for deterministic Playbook/MCP plan trimming.
func (p SealedConnectionPlan) WithoutForwardAgent() (SealedConnectionPlan, error) {
	if !p.IsValid() {
		return SealedConnectionPlan{}, ErrInvalidConnectionPlan
	}
	hops := p.hops.Slice()
	for i := range hops {
		hops[i] = hops[i].withoutForwardAgent()
	}
	neHops, err := algebraic.NonEmptyFromSlice(hops)
	if err != nil {
		return SealedConnectionPlan{}, fmt.Errorf("%w: %w", ErrInvalidConnectionPlan, err)
	}
	return NewSealedConnectionPlan(neHops)
}

// WithoutForwardX11 disables ForwardX11 and ForwardX11Trusted on all hops, for deterministic Playbook/MCP plan trimming.
func (p SealedConnectionPlan) WithoutForwardX11() (SealedConnectionPlan, error) {
	if !p.IsValid() {
		return SealedConnectionPlan{}, ErrInvalidConnectionPlan
	}
	hops := p.hops.Slice()
	for i := range hops {
		hops[i] = hops[i].withoutForwardX11()
	}
	neHops, err := algebraic.NonEmptyFromSlice(hops)
	if err != nil {
		return SealedConnectionPlan{}, fmt.Errorf("%w: %w", ErrInvalidConnectionPlan, err)
	}
	return NewSealedConnectionPlan(neHops)
}

func (p SealedConnectionPlan) Equal(o SealedConnectionPlan) bool {
	return p.IsValid() && o.IsValid() &&
		p.planDigest.Equal(o.planDigest) &&
		slices.EqualFunc(p.hopDigests.Slice(), o.hopDigests.Slice(), HopDigest.Equal) &&
		slices.EqualFunc(p.hops.Slice(), o.hops.Slice(), HopSpec.Equal)
}

func (p SealedConnectionPlan) WriteCanonical(w io.Writer) error {
	if w == nil {
		return ErrNilWriter
	}
	if !p.valid || !p.IsValid() {
		return ErrInvalidConnectionPlan
	}
	enc := &canonicalEncoder{w: w}
	enc.writeString(planCanonicalTag)
	hops := p.hops.Slice()
	enc.writeUint64(uint64(len(hops)))
	for _, h := range hops {
		if enc.err == nil {
			enc.fail(h.WriteCanonical(w))
		}
	}
	digests := p.hopDigests.Slice()
	enc.writeUint64(uint64(len(digests)))
	for _, d := range digests {
		sum, ok := d.Bytes()
		if !ok {
			return ErrInvalidConnectionPlan
		}
		enc.writeBytes(sum[:])
	}
	planSum, ok := p.planDigest.Bytes()
	if !ok {
		return ErrInvalidConnectionPlan
	}
	enc.writeBytes(planSum[:])
	return enc.err
}

func (p SealedConnectionPlan) CanonicalJSON() ([]byte, error) {
	if !p.IsValid() {
		return nil, ErrInvalidConnectionPlan
	}
	return jsonv2.Marshal(p, jsonv2.Deterministic(true))
}

type sealedPlanWire struct {
	Hops       []HopSpec                    `json:"hops"`
	HopDigests []HopDigest                  `json:"hop_digests"`
	PlanDigest algebraic.Option[PlanDigest] `json:"plan_digest"`
}

func (p SealedConnectionPlan) MarshalJSONTo(enc *jsontext.Encoder) error {
	if !p.IsValid() {
		return ErrInvalidConnectionPlan
	}
	return jsonv2.MarshalEncode(enc, sealedPlanWire{
		Hops:       p.hops.Slice(),
		HopDigests: p.hopDigests.Slice(),
		PlanDigest: algebraic.Some(p.planDigest),
	})
}

func (p *SealedConnectionPlan) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	return unmarshalJSONWithNullReject(p, dec, ErrInvalidConnectionPlan, func(w sealedPlanWire) (SealedConnectionPlan, error) {
		neHops, err := algebraic.NonEmptyFromSlice(w.Hops)
		if err != nil {
			return SealedConnectionPlan{}, fmt.Errorf("%w: %w", ErrInvalidConnectionPlan, err)
		}
		pd, hasPD := w.PlanDigest.Get()
		if !hasPD || len(w.HopDigests) == 0 {
			return SealedConnectionPlan{}, fmt.Errorf("%w: missing required field hop_digests/plan_digest", ErrTamperedPlanDigest)
		}
		rebuilt, err := NewSealedConnectionPlan(neHops)
		if err != nil {
			return SealedConnectionPlan{}, err
		}
		if !slices.EqualFunc(w.Hops, rebuilt.hops.Slice(), HopSpec.Equal) {
			return SealedConnectionPlan{}, fmt.Errorf("%w: hops digest verification failed", ErrTamperedPlanDigest)
		}
		if !slices.EqualFunc(w.HopDigests, rebuilt.hopDigests.Slice(), HopDigest.Equal) {
			return SealedConnectionPlan{}, fmt.Errorf("%w: hop_digests digest verification failed", ErrTamperedPlanDigest)
		}
		if !pd.Equal(rebuilt.planDigest) {
			return SealedConnectionPlan{}, fmt.Errorf("%w: plan_digest digest verification failed", ErrTamperedPlanDigest)
		}
		return rebuilt, nil
	})
}
