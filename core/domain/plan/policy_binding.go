package plan

import (
	"fmt"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/security"
)

//xops:opaque
//xops:failclosed
type TargetPolicyBinding struct {
	slotID         string
	policySubjects []string
	origin         option.OriginKind
	valid          bool
}

func DeriveTargetPolicyBinding(slotID string, connPlan SealedConnectionPlan) (TargetPolicyBinding, error) {
	if !connPlan.IsValid() {
		return TargetPolicyBinding{}, ErrInvalidConnectionPlan
	}
	targetHop, ok := connPlan.Target()
	if !ok {
		return TargetPolicyBinding{}, ErrInvalidConnectionPlan
	}
	return DeriveTargetPolicyBindingFromHop(slotID, targetHop)
}

func DeriveTargetPolicyBindingFromHop(slotID string, hop HopSpec) (TargetPolicyBinding, error) {
	if !hop.IsValid() {
		return TargetPolicyBinding{}, ErrInvalidHopSpec
	}
	switch hop.Origin() {
	case option.OriginManaged:
		return deriveManagedPolicyBinding(slotID, hop)
	case option.OriginAdHoc:
		return deriveAdHocPolicyBinding(slotID, hop)
	default:
		return TargetPolicyBinding{}, fmt.Errorf("%w: origin is invalid", ErrInvalidHopSpec)
	}
}

func deriveManagedPolicyBinding(slotID string, hop HopSpec) (TargetPolicyBinding, error) {
	nodeID := hop.NodeID()
	if !security.IsValidNodeID(nodeID) {
		return TargetPolicyBinding{}, fmt.Errorf("%w: invalid node_id: %s", ErrInvalidHopSpec, nodeID)
	}
	if slotID != "" && slotID != nodeID {
		return TargetPolicyBinding{}, fmt.Errorf("%w: slot_id mismatch: expected %s, got %s", ErrInvalidHopSpec, nodeID, slotID)
	}
	return TargetPolicyBinding{
		slotID:         nodeID,
		policySubjects: []string{nodeID},
		origin:         option.OriginManaged,
		valid:          true,
	}, nil
}

func deriveAdHocPolicyBinding(slotID string, hop HopSpec) (TargetPolicyBinding, error) {
	slot := slotID
	if slot == "" {
		slot = hop.NodeID()
	}
	if !security.IsValidNodeID(slot) {
		return TargetPolicyBinding{}, fmt.Errorf("%w: invalid slot_id: %s", ErrInvalidHopSpec, slot)
	}
	subjects := collectAdHocPolicySubjects(slot, hop)
	if len(subjects) == 0 {
		return TargetPolicyBinding{}, fmt.Errorf("%w: policy_subjects must not be empty", ErrInvalidHopSpec)
	}
	return TargetPolicyBinding{
		slotID:         slot,
		policySubjects: subjects,
		origin:         option.OriginAdHoc,
		valid:          true,
	}, nil
}

func collectAdHocPolicySubjects(slot string, hop HopSpec) []string {
	seen := make(map[string]bool, 10)
	out := make([]string, 0, 10)
	add := func(cand string) {
		if cand == "" || seen[cand] || !security.IsValidNodeID(cand) {
			return
		}
		seen[cand] = true
		out = append(out, cand)
	}
	addWithLower := func(cand string) {
		add(cand)
		add(strings.ToLower(cand))
	}
	addWithLower(slot)
	addWithLower(hop.NodeID())
	addWithLower(hop.OriginalHost().String())
	addWithLower(hop.Endpoint().Host().String())
	if ch, ok := hop.CanonicalHost().Get(); ok {
		addWithLower(ch.String())
	}
	if rep, ok := hop.ResolvedEndpoint().Get(); ok {
		addWithLower(rep.Host().String())
	}
	slices.Sort(out)
	return out
}

func (b TargetPolicyBinding) IsValid() bool {
	return b.valid && b.origin.IsValid() && security.IsValidNodeID(b.slotID) &&
		len(b.policySubjects) > 0 && !slices.ContainsFunc(b.policySubjects, func(s string) bool { return !security.IsValidNodeID(s) })
}

func (b TargetPolicyBinding) IsZero() bool { return !b.IsValid() }

func (b TargetPolicyBinding) SlotID() string { return algebraic.OrZero(b.IsValid(), b.slotID) }

func (b TargetPolicyBinding) Origin() option.OriginKind {
	if !b.IsValid() {
		return option.OriginInvalid
	}
	return b.origin
}

func (b TargetPolicyBinding) PolicySubjects() []string {
	if !b.IsValid() {
		return nil
	}
	return slices.Clone(b.policySubjects)
}

func (b TargetPolicyBinding) Equal(other TargetPolicyBinding) bool {
	return b.IsValid() && other.IsValid() && b.slotID == other.slotID &&
		b.origin == other.origin && slices.Equal(b.policySubjects, other.policySubjects)
}

func (b TargetPolicyBinding) GateNodeIDs() []string {
	if !b.IsValid() {
		return nil
	}
	if len(b.policySubjects) == 1 && b.policySubjects[0] == b.slotID {
		return nil
	}
	return slices.Clone(b.policySubjects)
}

func BindPlanTarget(connPlan SealedConnectionPlan, slotID string, spec security.OperationBindingSpec) (security.OperationBindingSpec, error) {
	if !connPlan.IsValid() {
		return security.OperationBindingSpec{}, ErrInvalidConnectionPlan
	}
	targetHop, ok := connPlan.Target()
	if !ok {
		return security.OperationBindingSpec{}, ErrInvalidConnectionPlan
	}
	tb, err := DeriveTargetPolicyBindingFromHop(slotID, targetHop)
	if err != nil {
		return security.OperationBindingSpec{}, err
	}
	pd := connPlan.PlanDigest().SecurityDigest()
	if !pd.IsValid() {
		return security.OperationBindingSpec{}, ErrInvalidConnectionPlan
	}
	spec.NodeID = tb.SlotID()
	spec.NodeIDs = tb.GateNodeIDs()
	spec.Endpoint = algebraic.Some(targetHop.Endpoint())
	spec.PlanDigest = algebraic.Some(pd)
	return spec, nil
}

func MergePolicySubjects(bindings ...TargetPolicyBinding) ([]string, error) {
	if len(bindings) == 0 {
		return nil, fmt.Errorf("%w: policy_bindings must not be empty", ErrInvalidHopSpec)
	}
	seen := make(map[string]bool, len(bindings)*2)
	out := make([]string, 0, len(bindings)*2)
	for i, b := range bindings {
		if !b.IsValid() {
			return nil, fmt.Errorf("%w: policy_bindings[%d] is invalid", ErrInvalidHopSpec, i)
		}
		for _, subj := range b.policySubjects {
			if !seen[subj] {
				seen[subj] = true
				out = append(out, subj)
			}
		}
	}
	slices.Sort(out)
	return out, nil
}
