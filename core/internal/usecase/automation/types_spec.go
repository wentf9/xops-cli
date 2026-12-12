// Package automation 实现批量并发执行、Playbook 编排与自动化用例服务。
package automation

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/usecase/automation/internal/autoplan"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	"github.com/wentf9/xops-cli/core/internal/usecase/resolver"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	defaultConcurrency           = 8
	maxConcurrency               = 64
	defaultMaxScriptBytes  int64 = 4 << 20
	maxAllowedScriptBytes  int64 = 16 << 20
	defaultMaxTemplateSize int64 = 4 << 20
	maxAllowedTemplateSize int64 = 16 << 20
	defaultMaxCopyBytes    int64 = 64 << 20
	maxAllowedCopyBytes    int64 = 64 << 20
	defaultOutDirPerm            = 0o700
	defaultOutFilePerm           = 0o600
)

var (
	ErrNilContext              = autoplan.ErrNilContext
	ErrInvalidConfig           = autoplan.ErrInvalidConfig
	ErrServiceNotInitialized   = autoplan.ErrServiceNotInitialized
	ErrInvalidRequest          = autoplan.ErrInvalidRequest
	ErrNoTargets               = autoplan.ErrNoTargets
	ErrOperatorReadUnavailable = autoplan.ErrOperatorReadUnavailable
	ErrScopedFSUnavailable     = autoplan.ErrScopedFSUnavailable
	ErrInventoryUnavailable    = autoplan.ErrInventoryUnavailable
	ErrTemplateRender          = autoplan.ErrTemplateRender
	ErrBatchFailed             = autoplan.ErrBatchFailed
	ErrPlaybookFailed          = autoplan.ErrPlaybookFailed
	ErrPlaybookAborted         = autoplan.ErrPlaybookAborted
	ErrUncertainOutcome        = autoplan.ErrUncertainOutcome
	ErrUncertainDurability     = autoplan.ErrUncertainDurability
	ErrUnsupportedAction       = autoplan.ErrUnsupportedAction
	ErrSymlinkPolicyDenied     = autoplan.ErrSymlinkPolicyDenied
)

type ServiceConfig struct {
	Gate                 gate.Authorizer
	Pool                 *pool.Pool
	Clock                ports.Clock
	Entropy              ports.Entropy
	Env                  ports.EnvPort
	ScopedFS             ports.ScopedRootFS
	OperatorReadFS       ports.OperatorReadFS
	Inventory            *ucinv.Service
	ShellProbe           ports.ShellProbePort
	Escalator            ports.PrivilegeEscalationPort
	Vault                ports.SecretVault
	Interaction          ports.InteractionPort
	EnsureStoresUnlocked func(ctx context.Context, stores []string, approver ports.ApprovalPort) error
	SystemBus            *events.SystemBus
	DiagnosticSink       ports.DiagnosticSink
	DisallowForwardAgent bool
	DisallowForwardX11   bool
	DefaultExecution     algebraic.Option[execution.LaunchProfile]
	DefaultConcurrency   int
	MaxScriptBytes       int64
	MaxTemplateBytes     int64
	MaxCopyBytes         int64
}

type NodeStreamFactory func(nodeID inventory.NodeID, traceID security.TraceID, opID security.OperationID) (*events.OperationStream, error)

type TargetNodeSpec struct {
	NodeID               inventory.NodeID
	DisplayTarget        string
	PolicySubjects       []string
	Aliases, HostAliases []inventory.Alias
	HostID               algebraic.Option[inventory.HostID]
	Plan                 plan.SealedConnectionPlan
	Tags                 []inventory.Tag
	DefaultProfile       algebraic.Option[execution.LaunchProfile]
	Privilege            algebraic.Option[inventory.PrivilegePolicy]
	PrivilegePasswordRef algebraic.Option[secret.Ref]
}

//xops:opaque
//xops:failclosed
type TargetNode struct {
	nodeID               inventory.NodeID
	displayTarget        string
	policySubjects       []string
	aliases, hostAliases []inventory.Alias
	hostID               algebraic.Option[inventory.HostID]
	plan                 plan.SealedConnectionPlan
	tags                 []inventory.Tag
	defaultProfile       algebraic.Option[execution.LaunchProfile]
	privilege            algebraic.Option[inventory.PrivilegePolicy]
	privilegePasswordRef algebraic.Option[secret.Ref]
	valid                bool
}

func NewTargetNode(spec TargetNodeSpec) (TargetNode, error) {
	if !spec.NodeID.IsValid() || !spec.Plan.IsValid() {
		return TargetNode{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "TargetNode.NodeID/Plan"))
	}
	if hid, ok := spec.HostID.Get(); ok && !hid.IsValid() {
		return TargetNode{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "TargetNode.HostID"))
	}
	if prof, ok := spec.DefaultProfile.Get(); ok && !prof.IsValid() {
		return TargetNode{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "TargetNode.DefaultProfile"))
	}
	if priv, ok := spec.Privilege.Get(); ok && !priv.IsValid() {
		return TargetNode{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "TargetNode.Privilege"))
	}
	if ref, ok := spec.PrivilegePasswordRef.Get(); ok && !ref.IsValid() {
		return TargetNode{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "TargetNode.PrivilegePasswordRef"))
	}
	tags, err := autoplan.CanonicalizeTags(spec.Tags)
	if err != nil {
		return TargetNode{}, err
	}
	tb, err := plan.DeriveTargetPolicyBinding(spec.NodeID.String(), spec.Plan)
	if err != nil {
		return TargetNode{}, domi18n.WrapSentinel(ErrInvalidRequest, err)
	}
	aliases := autoplan.CanonicalizeValidAliases(spec.Aliases)
	hostAliases := autoplan.CanonicalizeValidAliases(spec.HostAliases)
	mergedSubjects := make([]string, 0, len(tb.PolicySubjects())+len(spec.PolicySubjects))
	mergedSubjects = append(mergedSubjects, tb.PolicySubjects()...)
	mergedSubjects = append(mergedSubjects, spec.PolicySubjects...)
	subjects := autoplan.CanonicalizePolicySubjects(spec.NodeID, mergedSubjects)
	return TargetNode{
		nodeID: spec.NodeID, displayTarget: strings.TrimSpace(spec.DisplayTarget), policySubjects: subjects,
		aliases: aliases, hostID: spec.HostID, hostAliases: hostAliases, plan: spec.Plan, tags: tags,
		defaultProfile: spec.DefaultProfile, privilege: spec.Privilege, privilegePasswordRef: spec.PrivilegePasswordRef, valid: true,
	}, nil
}

func (t TargetNode) IsValid() bool            { return t.valid && t.nodeID.IsValid() && t.plan.IsValid() }
func (t TargetNode) IsZero() bool             { return !t.IsValid() }
func (t TargetNode) NodeID() inventory.NodeID { return t.nodeID }
func (t TargetNode) DisplayTarget() string    { return algebraic.OrZero(t.IsValid(), t.displayTarget) }
func (t TargetNode) DisplayLabel() string {
	if !t.IsValid() {
		return ""
	}
	if t.displayTarget != "" {
		return t.displayTarget
	}
	return t.nodeID.String()
}
func (t TargetNode) PolicySubjects() []string { return slices.Clone(t.policySubjects) }
func (t TargetNode) HostID() algebraic.Option[inventory.HostID] {
	return algebraic.OrZero(t.IsValid(), t.hostID)
}
func (t TargetNode) HostAliases() []inventory.Alias {
	if t.IsValid() {
		return slices.Clone(t.hostAliases)
	}
	return nil
}
func (t TargetNode) Plan() plan.SealedConnectionPlan { return t.plan }
func (t TargetNode) Tags() []inventory.Tag           { return slices.Clone(t.tags) }
func (t TargetNode) DefaultProfile() algebraic.Option[execution.LaunchProfile] {
	return algebraic.OrZero(t.IsValid(), t.defaultProfile)
}
func (t TargetNode) Privilege() algebraic.Option[inventory.PrivilegePolicy] {
	return algebraic.OrZero(t.IsValid(), t.privilege)
}
func (t TargetNode) PrivilegePasswordRef() algebraic.Option[secret.Ref] {
	return algebraic.OrZero(t.IsValid(), t.privilegePasswordRef)
}

type BatchExecRequest struct {
	Targets                  []TargetNode
	Selector                 algebraic.Option[playbook.TargetSelector]
	Selection                algebraic.Option[resolver.SelectionRequest]
	CLIOptions               option.OptionLayer
	AllowDNSResolve          bool
	AllowAdHocRules          bool
	ExcludeNodes             []inventory.NodeID
	ExcludeTags              []inventory.Tag
	Command                  execution.CommandPlan
	CommandIntent            algebraic.Option[execution.CommandIntent]
	ExecutionOverride        algebraic.Option[execution.LaunchProfile]
	Privilege                algebraic.Option[inventory.PrivilegePolicy]
	UseNodePrivilegeFallback bool
	PrivilegeTargetUser      algebraic.Option[option.Username]
	PrivilegePasswordRef     algebraic.Option[secret.Ref]
	PrivilegePromptMode      ports.PrivilegePromptMode
	Concurrency              int
	MaxOutputBytes           uint64
	OutputDir                algebraic.Option[pathalg.LocalDir]
	FailFast                 bool
	Risk                     algebraic.Option[security.RiskLevel]
	Approver                 ports.ApprovalPort
	OperationStream          *events.OperationStream
	NodeStreams              map[inventory.NodeID]*events.OperationStream
	NodeStreamFactory        NodeStreamFactory
	OutputTransform          func([]byte) []byte
	OnTargetsResolved        func(labels map[inventory.NodeID]string)
}

//xops:opaque
//xops:failclosed
type BatchNodeResult struct {
	nodeID                                             inventory.NodeID
	displayTarget, errMsg                              string
	outcome                                            execution.ExecutionOutcome
	stdout, stderr                                     []byte
	truncated, stdoutTruncated, stderrTruncated, valid bool
	duration                                           algebraic.Duration
	stdoutFile, stderrFile                             algebraic.Option[pathalg.LocalRootedDest]
	err                                                error
}

func (r BatchNodeResult) IsValid() bool {
	return r.valid && r.nodeID.IsValid() && r.outcome != nil && r.outcome.IsValid() && !r.duration.IsNegative()
}
func (r BatchNodeResult) IsZero() bool             { return !r.IsValid() }
func (r BatchNodeResult) NodeID() inventory.NodeID { return r.nodeID }
func (r BatchNodeResult) DisplayTarget() string {
	return algebraic.OrZero(r.IsValid(), r.displayTarget)
}
func (r BatchNodeResult) DisplayLabel() string {
	if !r.IsValid() {
		return ""
	}
	if r.displayTarget != "" {
		return r.displayTarget
	}
	return r.nodeID.String()
}
func (r BatchNodeResult) Outcome() execution.ExecutionOutcome { return r.outcome }
func (r BatchNodeResult) Stdout() []byte                      { return bytes.Clone(r.stdout) }
func (r BatchNodeResult) Stderr() []byte                      { return bytes.Clone(r.stderr) }
func (r BatchNodeResult) Truncated() bool                     { return r.IsValid() && r.truncated }
func (r BatchNodeResult) StdoutTruncated() bool               { return r.IsValid() && r.stdoutTruncated }
func (r BatchNodeResult) StderrTruncated() bool               { return r.IsValid() && r.stderrTruncated }
func (r BatchNodeResult) ExitCode() (int, bool) {
	return extractOutcomeExitCode(r.IsValid(), r.outcome)
}
func (r BatchNodeResult) ExitSignal() (string, bool) {
	return extractOutcomeExitSignal(r.IsValid(), r.outcome)
}
func (r BatchNodeResult) Duration() algebraic.Duration                          { return r.duration }
func (r BatchNodeResult) StdoutFile() algebraic.Option[pathalg.LocalRootedDest] { return r.stdoutFile }
func (r BatchNodeResult) StderrFile() algebraic.Option[pathalg.LocalRootedDest] { return r.stderrFile }
func (r BatchNodeResult) Err() error                                            { return r.err }
func (r BatchNodeResult) ErrorMessage() string                                  { return r.errMsg }
func (r BatchNodeResult) IsOutcomeUnknown() bool {
	return r.IsValid() && r.outcome.Kind() == execution.OutcomeKindUnknown
}
func (r BatchNodeResult) IsNotStarted() bool {
	return r.IsValid() && r.outcome.Kind() == execution.OutcomeKindNotStarted
}
func (r BatchNodeResult) Succeeded() bool {
	if !r.IsValid() || r.err != nil {
		return false
	}
	c, ok := r.outcome.(*execution.OutcomeCompleted)
	return ok && c.Succeeded()
}

func (r BatchNodeResult) MarshalJSONTo(enc *jsontext.Encoder) error {
	if !r.IsValid() {
		return ErrInvalidRequest
	}
	return marshalBatchNodeResultJSON(enc, batchNodeJSONSpec{
		NodeID: r.nodeID, DisplayTarget: r.displayTarget, Outcome: r.outcome, Succeeded: r.Succeeded(),
		Truncated: r.truncated, StdoutTruncated: r.stdoutTruncated, StderrTruncated: r.stderrTruncated,
		Duration: r.duration, Stdout: r.stdout, Stderr: r.stderr, StdoutFile: r.stdoutFile, StderrFile: r.stderrFile, ErrorMessage: r.errMsg,
	})
}

//xops:opaque
//xops:failclosed
type BatchExecReport struct {
	results                                                    []BatchNodeResult
	succeededCount, failedCount, unknownCount, notStartedCount int
	hasUnknownOutcome, valid                                   bool
	duration                                                   algebraic.Duration
}

func (r BatchExecReport) IsValid() bool {
	return r.valid && len(r.results) > 0 && !r.duration.IsNegative()
}
func (r BatchExecReport) IsZero() bool { return !r.IsValid() }
func (r BatchExecReport) Results() []BatchNodeResult {
	if !r.IsValid() {
		return nil
	}
	out := make([]BatchNodeResult, len(r.results))
	for i, item := range r.results {
		item.stdout, item.stderr = bytes.Clone(item.stdout), bytes.Clone(item.stderr)
		out[i] = item
	}
	return out
}
func (r BatchExecReport) SucceededCount() int          { return r.succeededCount }
func (r BatchExecReport) FailedCount() int             { return r.failedCount }
func (r BatchExecReport) UnknownCount() int            { return r.unknownCount }
func (r BatchExecReport) NotStartedCount() int         { return r.notStartedCount }
func (r BatchExecReport) HasUnknownOutcome() bool      { return r.IsValid() && r.hasUnknownOutcome }
func (r BatchExecReport) Duration() algebraic.Duration { return r.duration }

type batchExecReportWire struct {
	Results           []BatchNodeResult  `json:"results"`
	SucceededCount    int                `json:"succeeded_count"`
	FailedCount       int                `json:"failed_count"`
	UnknownCount      int                `json:"unknown_count"`
	NotStartedCount   int                `json:"not_started_count"`
	HasUnknownOutcome bool               `json:"has_unknown_outcome"`
	Duration          algebraic.Duration `json:"duration"`
}

func (r BatchExecReport) MarshalJSONTo(enc *jsontext.Encoder) error {
	if !r.IsValid() {
		return ErrInvalidRequest
	}
	return jsonv2.MarshalEncode(enc, batchExecReportWire{
		Results: r.results, SucceededCount: r.succeededCount, FailedCount: r.failedCount,
		UnknownCount: r.unknownCount, NotStartedCount: r.notStartedCount,
		HasUnknownOutcome: r.hasUnknownOutcome, Duration: r.duration,
	})
}

func (r BatchExecReport) CanonicalJSON() ([]byte, error) {
	if !r.IsValid() {
		return nil, ErrInvalidRequest
	}
	return jsonv2.Marshal(r, jsonv2.Deterministic(true))
}

type PlaybookRequest struct {
	Playbook                     playbook.Playbook
	Targets                      []TargetNode
	Selection                    algebraic.Option[resolver.SelectionRequest]
	CLIOptions                   option.OptionLayer
	AllowDNSResolve              bool
	AllowAdHocRules              bool
	DefaultProfile               algebraic.Option[execution.LaunchProfile]
	Privilege                    algebraic.Option[inventory.PrivilegePolicy]
	UseNodePrivilegeFallback     bool
	PrivilegePasswordRef         algebraic.Option[secret.Ref]
	PrivilegeTargetUser          algebraic.Option[option.Username]
	PrivilegePromptMode          ports.PrivilegePromptMode
	DisableNodePrivilegeFallback bool
	ScopedSourceRoot             algebraic.Option[pathalg.LocalDir]
	Concurrency                  int
	Timeout                      algebraic.Option[algebraic.Duration]
	ExtraVars                    map[string]string
	Risk                         algebraic.Option[security.RiskLevel]
	Approver                     ports.ApprovalPort
	OperationStream              *events.OperationStream
	NodeStreams                  map[inventory.NodeID]*events.OperationStream
	NodeStreamFactory            NodeStreamFactory
}

//xops:opaque
//xops:failclosed
type PlaybookRunResult struct {
	report            playbook.PlaybookReport
	aborted           bool
	hasUnknownOutcome bool
	duration          algebraic.Duration
	valid             bool
}

func (r PlaybookRunResult) IsValid() bool {
	return r.valid && r.report.IsValid() && !r.duration.IsNegative()
}
func (r PlaybookRunResult) IsZero() bool                    { return !r.IsValid() }
func (r PlaybookRunResult) Report() playbook.PlaybookReport { return r.report }
func (r PlaybookRunResult) Aborted() bool                   { return r.IsValid() && r.aborted }
func (r PlaybookRunResult) HasUnknownOutcome() bool         { return r.IsValid() && r.hasUnknownOutcome }
func (r PlaybookRunResult) Duration() algebraic.Duration    { return r.duration }

type playbookRunResultWire struct {
	Report            playbook.PlaybookReport `json:"report"`
	Aborted           bool                    `json:"aborted"`
	HasUnknownOutcome bool                    `json:"has_unknown_outcome"`
	Duration          algebraic.Duration      `json:"duration"`
}

func (r PlaybookRunResult) MarshalJSONTo(enc *jsontext.Encoder) error {
	if !r.IsValid() {
		return ErrInvalidRequest
	}
	return jsonv2.MarshalEncode(enc, playbookRunResultWire{
		Report:            r.report,
		Aborted:           r.aborted,
		HasUnknownOutcome: r.hasUnknownOutcome,
		Duration:          r.duration,
	})
}
