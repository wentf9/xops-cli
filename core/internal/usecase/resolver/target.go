package resolver

import (
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domdns "github.com/wentf9/xops-cli/core/domain/dns"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/secret"
)

type ResolveTargetRequest struct {
	Target          string
	CLIOptions      option.OptionLayer
	ExplicitOrigin  algebraic.Option[option.OriginKind]
	ExplicitAuth    inventory.AuthMethod
	AllowDNSResolve bool
	AllowAdHocRules bool
	ProbeDNSAddress bool
}

type ResolveStagedTargetRequest struct {
	Host         algebraic.Option[inventory.Host]
	Identity     algebraic.Option[inventory.Identity]
	Node         inventory.Node
	CLIOptions   option.OptionLayer
	ExplicitAuth inventory.AuthMethod
}

type ResolvedTargetSpec struct {
	NodeID                              string
	Origin                              inventory.NodeOrigin
	Aliases                             []inventory.Alias
	Tags                                []inventory.Tag
	ProfileTags                         []inventory.Tag
	HostID                              algebraic.Option[inventory.HostID]
	HostAliases                         []inventory.Alias
	HostTags                            []inventory.Tag
	MatchedAdHocProfile                 algebraic.Option[inventory.ProfileID]
	MatchedAdHocProfileProvidesIdentity bool
	NodeExecution                       algebraic.Option[execution.LaunchProfile]
	GlobalExecution                     algebraic.Option[execution.LaunchProfile]
	Privilege                           algebraic.Option[inventory.PrivilegePolicy]
	PrivilegePasswordRef                algebraic.Option[secret.Ref]
	Policy                              option.EffectivePolicy
	Plan                                plan.SealedConnectionPlan
	Trace                               domdns.ResolutionTrace
}

//xops:opaque
//xops:failclosed
type ResolvedTarget struct {
	nodeID                              string
	origin                              inventory.NodeOrigin
	aliases                             []inventory.Alias
	tags                                []inventory.Tag
	profileTags                         []inventory.Tag
	hostID                              algebraic.Option[inventory.HostID]
	hostAliases                         []inventory.Alias
	hostTags                            []inventory.Tag
	matchedAdHocProfile                 algebraic.Option[inventory.ProfileID]
	matchedAdHocProfileProvidesIdentity bool
	nodeExecution                       algebraic.Option[execution.LaunchProfile]
	globalExecution                     algebraic.Option[execution.LaunchProfile]
	privilege                           algebraic.Option[inventory.PrivilegePolicy]
	privilegePasswordRef                algebraic.Option[secret.Ref]
	policy                              option.EffectivePolicy
	plan                                plan.SealedConnectionPlan
	policyBinding                       plan.TargetPolicyBinding
	trace                               domdns.ResolutionTrace
	valid                               bool
}

func NewResolvedTarget(spec ResolvedTargetSpec) ResolvedTarget {
	if spec.NodeID == "" || spec.Origin == nil || !spec.Origin.IsValid() || !spec.Policy.IsValid() || !spec.Plan.IsValid() {
		return ResolvedTarget{}
	}
	if pid, ok := spec.MatchedAdHocProfile.Get(); ok && !pid.IsValid() {
		return ResolvedTarget{}
	}
	if spec.MatchedAdHocProfileProvidesIdentity && spec.MatchedAdHocProfile.IsNone() {
		return ResolvedTarget{}
	}
	tb, err := plan.DeriveTargetPolicyBinding(spec.NodeID, spec.Plan)
	if err != nil {
		return ResolvedTarget{}
	}
	return ResolvedTarget{
		nodeID:                              spec.NodeID,
		origin:                              spec.Origin,
		aliases:                             slices.Clone(spec.Aliases),
		tags:                                slices.Clone(spec.Tags),
		profileTags:                         slices.Clone(spec.ProfileTags),
		hostID:                              spec.HostID,
		hostAliases:                         slices.Clone(spec.HostAliases),
		hostTags:                            slices.Clone(spec.HostTags),
		matchedAdHocProfile:                 spec.MatchedAdHocProfile,
		matchedAdHocProfileProvidesIdentity: spec.MatchedAdHocProfileProvidesIdentity,
		nodeExecution:                       spec.NodeExecution,
		globalExecution:                     spec.GlobalExecution,
		privilege:                           spec.Privilege,
		privilegePasswordRef:                spec.PrivilegePasswordRef,
		policy:                              spec.Policy,
		plan:                                spec.Plan,
		policyBinding:                       tb,
		trace:                               spec.Trace,
		valid:                               true,
	}
}

func (r ResolvedTarget) IsValid() bool {
	if !r.valid || r.nodeID == "" || r.origin == nil || !r.origin.IsValid() || !r.policy.IsValid() || !r.plan.IsValid() || !r.policyBinding.IsValid() {
		return false
	}
	if pid, ok := r.matchedAdHocProfile.Get(); ok && !pid.IsValid() {
		return false
	}
	return !r.matchedAdHocProfileProvidesIdentity || r.matchedAdHocProfile.IsSome()
}
func (r ResolvedTarget) IsZero() bool                    { return !r.IsValid() }
func (r ResolvedTarget) NodeID() string                  { return r.nodeID }
func (r ResolvedTarget) Origin() inventory.NodeOrigin    { return r.origin }
func (r ResolvedTarget) Policy() option.EffectivePolicy  { return r.policy }
func (r ResolvedTarget) Plan() plan.SealedConnectionPlan { return r.plan }

func (r ResolvedTarget) PolicyBinding() plan.TargetPolicyBinding {
	return algebraic.OrZero(r.IsValid(), r.policyBinding)
}

func (r ResolvedTarget) PolicySubjects() []string {
	if !r.IsValid() {
		return nil
	}
	return r.policyBinding.PolicySubjects()
}
func (r ResolvedTarget) Aliases() []inventory.Alias {
	if r.IsValid() {
		return slices.Clone(r.aliases)
	}
	return nil
}
func (r ResolvedTarget) Tags() []inventory.Tag {
	if r.IsValid() {
		return slices.Clone(r.tags)
	}
	return nil
}
func (r ResolvedTarget) ProfileTags() []inventory.Tag {
	if r.IsValid() {
		return slices.Clone(r.profileTags)
	}
	return nil
}
func (r ResolvedTarget) HostTags() []inventory.Tag {
	if r.IsValid() {
		return slices.Clone(r.hostTags)
	}
	return nil
}
func (r ResolvedTarget) HostAliases() []inventory.Alias {
	if r.IsValid() {
		return slices.Clone(r.hostAliases)
	}
	return nil
}
func (r ResolvedTarget) EffectiveTags() []inventory.Tag {
	if r.IsValid() {
		return mergeSortedUniqueTagSlices(r.tags, r.profileTags, r.hostTags)
	}
	return nil
}
func (r ResolvedTarget) HostID() algebraic.Option[inventory.HostID] {
	return algebraic.OrZero(r.IsValid(), r.hostID)
}
func (r ResolvedTarget) MatchedAdHocProfile() algebraic.Option[inventory.ProfileID] {
	return algebraic.OrZero(r.IsValid(), r.matchedAdHocProfile)
}

func (r ResolvedTarget) MatchedAdHocProfileProvidesIdentity() bool {
	return r.IsValid() && r.matchedAdHocProfile.IsSome() && r.matchedAdHocProfileProvidesIdentity
}
func (r ResolvedTarget) NodeExecution() algebraic.Option[execution.LaunchProfile] {
	return algebraic.OrZero(r.IsValid(), r.nodeExecution)
}
func (r ResolvedTarget) DefaultProfile() algebraic.Option[execution.LaunchProfile] {
	if !r.IsValid() {
		return algebraic.None[execution.LaunchProfile]()
	}
	if r.nodeExecution.IsSome() {
		return r.nodeExecution
	}
	return r.globalExecution
}
func (r ResolvedTarget) EffectiveDefaultProfile() execution.LaunchProfile {
	if !r.IsValid() {
		var zero execution.LaunchProfile
		return zero
	}
	return r.DefaultProfile().OrElse(execution.DefaultServerLaunchProfile())
}
func (r ResolvedTarget) Privilege() algebraic.Option[inventory.PrivilegePolicy] {
	return algebraic.OrZero(r.IsValid(), r.privilege)
}
func (r ResolvedTarget) PrivilegePasswordRef() algebraic.Option[secret.Ref] {
	return algebraic.OrZero(r.IsValid(), r.privilegePasswordRef)
}
func (r ResolvedTarget) OriginKind() option.OriginKind {
	if !r.IsValid() {
		return option.OriginInvalid
	}
	return r.origin.Kind()
}
func (r ResolvedTarget) Trace() domdns.ResolutionTrace {
	if !r.IsValid() {
		var zero domdns.ResolutionTrace
		return zero
	}
	return r.trace
}

func (r ResolvedTarget) ToSelectionSummary(rawInput string) ResolvedTargetSummary {
	return ResolvedTargetSummary{
		RawInput: rawInput, NodeLabel: r.NodeID(), OriginKind: r.OriginKind(), Aliases: r.Aliases(),
		Tags: r.EffectiveTags(), HostID: r.HostID(), HostAliases: r.HostAliases(),
		Plan: r.Plan(), Policy: r.Policy(), Trace: r.Trace(), Payload: r,
	}
}
