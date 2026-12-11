package security

import (
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
)

//xops:opaque
//xops:failclosed
type ScopedPath struct {
	path           string
	recursive      bool
	protectedZones []string
	valid          bool
}

func NewScopedPath(path string, recursive bool, protectedZones ...string) (ScopedPath, error) {
	if path == "" || hasInvalidUTF8OrControl(path) {
		return ScopedPath{}, domi18n.EF(ErrInvalidScopeSnapshot, domi18n.KeyCommonInvalidTextChars, domi18n.Str("field", "path"))
	}
	zones, err := canonicalizeUniqueStrings(protectedZones, "protected_zones", ErrInvalidScopeSnapshot)
	if err != nil {
		return ScopedPath{}, err
	}
	return ScopedPath{path: path, recursive: recursive, protectedZones: zones, valid: true}, nil
}

func (p ScopedPath) IsValid() bool { return p.valid && p.path != "" }

func (p ScopedPath) IsZero() bool { return !p.IsValid() }

func (p ScopedPath) Path() string { return p.path }

func (p ScopedPath) IsRecursive() bool { return p.valid && p.recursive }

func (p ScopedPath) IsProtected() bool { return p.valid && len(p.protectedZones) > 0 }

func (p ScopedPath) ProtectedZones() []string { return slices.Clone(p.protectedZones) }

func (p ScopedPath) Equal(other ScopedPath) bool {
	return p.IsValid() && other.IsValid() && p.path == other.path &&
		p.recursive == other.recursive && slices.Equal(p.protectedZones, other.protectedZones)
}

func (p ScopedPath) JoinSamePath(other ScopedPath) ScopedPath {
	if !p.IsValid() || !other.IsValid() || p.path != other.path {
		return ScopedPath{}
	}
	return ScopedPath{
		path: p.path, recursive: p.recursive || other.recursive,
		protectedZones: mergeSortedUniqueStrings(p.protectedZones, other.protectedZones), valid: true,
	}
}

type ScopeSnapshotSpec struct {
	Capability CapabilityKind
	TargetNode string
	Endpoint   algebraic.Option[netaddr.Endpoint]
	Verdict    Verdict
	Risk       RiskLevel
	Decision   GuardrailDecision
	Paths      []ScopedPath
}

//xops:opaque
//xops:failclosed
type ScopeSnapshot struct {
	capability CapabilityKind
	targetNode string
	endpoint   algebraic.Option[netaddr.Endpoint]
	verdict    Verdict
	risk       RiskLevel
	decision   GuardrailDecision
	paths      []ScopedPath
	valid      bool
}

func NewScopeSnapshot(spec ScopeSnapshotSpec) (ScopeSnapshot, error) {
	if err := validateScopeSnapshotSpec(spec); err != nil {
		return ScopeSnapshot{}, err
	}
	paths, err := canonicalizeScopedPaths(spec.Paths)
	if err != nil {
		return ScopeSnapshot{}, err
	}
	return ScopeSnapshot{
		capability: spec.Capability, targetNode: spec.TargetNode, endpoint: spec.Endpoint,
		verdict: spec.Verdict, risk: spec.Risk, decision: NormalizeDecision(spec.Decision),
		paths: paths, valid: true,
	}, nil
}

func validateScopeSnapshotSpec(spec ScopeSnapshotSpec) error {
	switch {
	case !spec.Capability.IsValid():
		return domi18n.WrapSentinel(ErrInvalidScopeSnapshot, ErrInvalidCapability)
	case spec.TargetNode != "" && !IsValidNodeID(spec.TargetNode):
		return domi18n.EF(ErrInvalidScopeSnapshot, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "target_node"), domi18n.BoundStr("value", spec.TargetNode))
	case !spec.Verdict.IsValid() || !spec.Risk.IsValid() || spec.Decision == nil || !spec.Decision.IsValid():
		return domi18n.EF(ErrInvalidScopeSnapshot, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "verdict/risk/decision"))
	case optInvalid(spec.Endpoint):
		return domi18n.EF(ErrInvalidScopeSnapshot, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "endpoint"))
	}
	return nil
}

func canonicalizeScopedPaths(raw []ScopedPath) ([]ScopedPath, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	cloned := make([]ScopedPath, len(raw))
	for i, sp := range raw {
		if !sp.IsValid() {
			return nil, domi18n.EF(ErrInvalidScopeSnapshot, domi18n.KeyCommonIndexInvalid, domi18n.Str("field", "paths"), domi18n.Int("index", i))
		}
		cloned[i] = cloneScopedPath(sp)
	}
	return sortAndMergeByKey(cloned, ScopedPath.Path, ScopedPath.JoinSamePath), nil
}

func cloneScopedPath(sp ScopedPath) ScopedPath {
	return ScopedPath{path: sp.path, recursive: sp.recursive, protectedZones: slices.Clone(sp.protectedZones), valid: true}
}

func (s ScopeSnapshot) IsValid() bool {
	return s.valid && s.capability.IsValid() && s.verdict.IsValid() && s.risk.IsValid() &&
		s.decision != nil && s.decision.IsValid() && !slices.ContainsFunc(s.paths, ScopedPath.IsZero)
}

func (s ScopeSnapshot) IsZero() bool { return !s.IsValid() }

func (s ScopeSnapshot) Capability() CapabilityKind { return s.capability }

func (s ScopeSnapshot) TargetNode() string { return s.targetNode }

func (s ScopeSnapshot) Endpoint() algebraic.Option[netaddr.Endpoint] { return s.endpoint }

func (s ScopeSnapshot) Verdict() Verdict {
	if !s.IsValid() {
		return VerdictDeny
	}
	return s.verdict
}

func (s ScopeSnapshot) Risk() RiskLevel {
	if !s.IsValid() {
		return RiskUnknown
	}
	return s.risk
}

func (s ScopeSnapshot) Decision() GuardrailDecision {
	if s.IsValid() {
		return NormalizeDecision(s.decision)
	}
	return invalidDecisionDeny()
}

func (s ScopeSnapshot) Paths() []ScopedPath {
	if !s.IsValid() || len(s.paths) == 0 {
		return nil
	}
	out := make([]ScopedPath, len(s.paths))
	for i, p := range s.paths {
		out[i] = cloneScopedPath(p)
	}
	return out
}

func (s ScopeSnapshot) HasProtectedPath() bool {
	return s.IsValid() && slices.ContainsFunc(s.paths, ScopedPath.IsProtected)
}

func (s ScopeSnapshot) Equal(other ScopeSnapshot) bool {
	return s.IsValid() && other.IsValid() && s.capability == other.capability &&
		s.targetNode == other.targetNode && equalOpt(s.endpoint, other.endpoint) &&
		s.verdict == other.verdict && s.risk == other.risk && EqualDecision(s.decision, other.decision) &&
		slices.EqualFunc(s.paths, other.paths, ScopedPath.Equal)
}

func (s ScopeSnapshot) Join(other ScopeSnapshot) ScopeSnapshot {
	if !s.IsValid() || !other.IsValid() || s.capability != other.capability ||
		s.targetNode != other.targetNode || !equalOpt(s.endpoint, other.endpoint) {
		return ScopeSnapshot{}
	}
	return ScopeSnapshot{
		capability: s.capability, targetNode: s.targetNode, endpoint: s.endpoint,
		verdict: s.verdict.Meet(other.verdict), risk: s.risk.Join(other.risk),
		decision: JoinDecisions(s.decision, other.decision),
		paths:    sortAndMergeByKey(append(s.Paths(), other.Paths()...), ScopedPath.Path, ScopedPath.JoinSamePath), valid: true,
	}
}

func FoldScopeSnapshots(snaps ...ScopeSnapshot) ScopeSnapshot {
	if len(snaps) == 0 || !snaps[0].IsValid() {
		return ScopeSnapshot{}
	}
	acc := snaps[0]
	for _, item := range snaps[1:] {
		if acc = acc.Join(item); !acc.IsValid() {
			return ScopeSnapshot{}
		}
	}
	return acc
}
