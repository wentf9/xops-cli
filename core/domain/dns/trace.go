package dns

import (
	"net/netip"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

type TraceStepSpec struct {
	Tier      ResolutionTier
	MatchKind MatchKind
	Input     string
	Resolved  string
	Server    string
	Addrs     []netip.Addr
	Detail    string
}

//xops:opaque
//xops:failclosed
type TraceStep struct {
	tier      ResolutionTier
	matchKind MatchKind
	input     string
	resolved  string
	server    string
	addrs     []netip.Addr
	detail    string
	valid     bool
}

func NewTraceStep(spec TraceStepSpec) (TraceStep, error) {
	if !spec.Tier.IsValid() {
		return TraceStep{}, domi18n.EF(ErrInvalidTrace, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "tier"))
	}
	if !spec.MatchKind.IsValid() {
		return TraceStep{}, domi18n.EF(ErrInvalidTrace, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "match_kind"))
	}
	addrs := make([]netip.Addr, 0, len(spec.Addrs))
	for _, a := range spec.Addrs {
		if a.IsValid() {
			addrs = append(addrs, a)
		}
	}
	return TraceStep{
		tier:      spec.Tier,
		matchKind: spec.MatchKind,
		input:     strings.TrimSpace(spec.Input),
		resolved:  strings.TrimSpace(spec.Resolved),
		server:    strings.TrimSpace(spec.Server),
		addrs:     addrs,
		detail:    strings.TrimSpace(spec.Detail),
		valid:     true,
	}, nil
}

func (s TraceStep) IsValid() bool { return s.valid && s.tier.IsValid() && s.matchKind.IsValid() }
func (s TraceStep) IsZero() bool  { return !s.IsValid() }
func (s TraceStep) Tier() ResolutionTier {
	if !s.IsValid() {
		return TierInvalid
	}
	return s.tier
}
func (s TraceStep) MatchKind() MatchKind {
	if !s.IsValid() {
		return MatchInvalid
	}
	return s.matchKind
}
func (s TraceStep) Input() string    { return algebraic.OrZero(s.IsValid(), s.input) }
func (s TraceStep) Resolved() string { return algebraic.OrZero(s.IsValid(), s.resolved) }
func (s TraceStep) Server() string   { return algebraic.OrZero(s.IsValid(), s.server) }
func (s TraceStep) Addrs() []netip.Addr {
	if s.IsValid() {
		return slices.Clone(s.addrs)
	}
	return nil
}
func (s TraceStep) Detail() string { return algebraic.OrZero(s.IsValid(), s.detail) }

//xops:opaque
//xops:failclosed
type ResolutionTrace struct {
	steps      []TraceStep
	probeError string
	valid      bool
}

func NewResolutionTrace(steps []TraceStep, probeError string) (ResolutionTrace, error) {
	if len(steps) > MaxTraceSteps {
		return ResolutionTrace{}, domi18n.EF(ErrInvalidTrace, domi18n.KeyCommonCountLimit, domi18n.Str("field", "trace.steps"), domi18n.Int("count", len(steps)), domi18n.Int("limit", MaxTraceSteps))
	}
	copied := make([]TraceStep, 0, len(steps))
	for i, st := range steps {
		if !st.IsValid() {
			return ResolutionTrace{}, domi18n.EF(ErrInvalidTrace, domi18n.KeyCommonIndexInvalid, domi18n.Str("field", "trace.steps"), domi18n.Int("index", i))
		}
		copied = append(copied, st)
	}
	return ResolutionTrace{
		steps:      copied,
		probeError: strings.TrimSpace(probeError),
		valid:      true,
	}, nil
}

func EmptyResolutionTrace() ResolutionTrace {
	return ResolutionTrace{valid: true}
}

func (t ResolutionTrace) IsValid() bool { return t.valid }
func (t ResolutionTrace) IsZero() bool  { return !t.IsValid() }
func (t ResolutionTrace) Steps() []TraceStep {
	if t.IsValid() {
		return slices.Clone(t.steps)
	}
	return nil
}
func (t ResolutionTrace) ProbeError() string { return algebraic.OrZero(t.IsValid(), t.probeError) }

func (t ResolutionTrace) PrimaryTier() ResolutionTier {
	if !t.IsValid() || len(t.steps) == 0 {
		return TierInvalid
	}
	return t.steps[0].Tier()
}

func (t ResolutionTrace) FinalTier() ResolutionTier {
	if !t.IsValid() || len(t.steps) == 0 {
		return TierInvalid
	}
	return t.steps[len(t.steps)-1].Tier()
}

// Append returns a new trace with step appended, silently capping at MaxTraceSteps to avoid failing hot paths.
func (t ResolutionTrace) Append(step TraceStep) ResolutionTrace {
	if !step.IsValid() {
		return t
	}
	base := t
	if !base.IsValid() {
		base = EmptyResolutionTrace()
	}
	if len(base.steps) >= MaxTraceSteps {
		return base
	}
	next := make([]TraceStep, len(base.steps)+1)
	copy(next, base.steps)
	next[len(base.steps)] = step
	base.steps = next
	return base
}

func (t ResolutionTrace) WithProbeError(msg string) ResolutionTrace {
	base := t
	if !base.IsValid() {
		base = EmptyResolutionTrace()
	}
	base.probeError = strings.TrimSpace(msg)
	return base
}

type (
	//xops:dto
	TraceStepView struct {
		Tier      string   `json:"tier"`
		MatchKind string   `json:"match_kind"`
		Input     string   `json:"input,omitzero"`
		Resolved  string   `json:"resolved,omitzero"`
		Server    string   `json:"server,omitzero"`
		Addrs     []string `json:"addrs,omitzero"`
		Detail    string   `json:"detail,omitzero"`
	}
	//xops:dto
	ResolutionTraceView struct {
		PrimaryTier string          `json:"primary_tier,omitzero"`
		FinalTier   string          `json:"final_tier,omitzero"`
		Steps       []TraceStepView `json:"steps,omitzero"`
		ProbeError  string          `json:"probe_error,omitzero"`
	}
)

func (t ResolutionTrace) ToView() ResolutionTraceView {
	if !t.IsValid() {
		return ResolutionTraceView{}
	}
	steps := make([]TraceStepView, 0, len(t.steps))
	for _, st := range t.steps {
		addrs := make([]string, 0, len(st.addrs))
		for _, a := range st.addrs {
			addrs = append(addrs, a.String())
		}
		steps = append(steps, TraceStepView{
			Tier:      st.tier.String(),
			MatchKind: st.matchKind.String(),
			Input:     st.input,
			Resolved:  st.resolved,
			Server:    st.server,
			Addrs:     addrs,
			Detail:    st.detail,
		})
	}
	view := ResolutionTraceView{Steps: steps, ProbeError: t.probeError}
	if p := t.PrimaryTier(); p.IsValid() {
		view.PrimaryTier = p.String()
	}
	if f := t.FinalTier(); f.IsValid() {
		view.FinalTier = f.String()
	}
	return view
}
