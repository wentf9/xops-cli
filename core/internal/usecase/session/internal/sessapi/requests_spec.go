package sessapi

import (
	"context"
	"io"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/ports"
)

type VerifiedPrivilegeHook interface {
	//xops:syncclosure
	//xops:borrowed
	OnVerifiedPrivilegeSecret(
		ctx context.Context,
		nodeID string,
		method ports.PrivilegeMethod,
		targetUser algebraic.Option[option.Username],
		//xops:borrowed
		secretBox *secret.SecretBox,
	) error
}

type ServiceConfig struct {
	Gate                        gate.Authorizer
	Pool                        *pool.Pool
	Clock                       ports.Clock
	DefaultExecution            algebraic.Option[execution.LaunchProfile]
	Env                         ports.EnvPort
	Process                     ports.ProcessPort
	Terminal                    ports.TerminalPort
	Escalator                   ports.PrivilegeEscalationPort
	Vault                       ports.SecretVault
	Interaction                 ports.InteractionPort
	ShellProbe                  ports.ShellProbePort
	Forwarder                   ports.ForwarderPort
	TUNDevice                   ports.TUNDevicePort
	MuxSocket                   ports.MuxSocketPort
	DiagnosticSink              ports.DiagnosticSink
	VerifiedPrivilegeHook       VerifiedPrivilegeHook
	DisallowForwardAgent        bool
	DisallowForwardX11          bool
	DisallowNativeMux           bool
	ForcedMuxForwardBindOptions algebraic.Option[ports.ForwardBindOptions]
}

type ExecRequest struct {
	Plan                 plan.SealedConnectionPlan
	Command              execution.CommandPlan
	CommandIntent        algebraic.Option[execution.CommandIntent]
	WorkDir              algebraic.Option[pathalg.RemotePath]
	NodeExecution        algebraic.Option[execution.LaunchProfile]
	ExecutionOverride    algebraic.Option[execution.LaunchProfile]
	NodeID, Term         string
	Stdin                io.Reader
	Stdout, Stderr       io.Writer
	RequestTTY           RequestTTYMode
	EscapeChar           algebraic.Option[option.EscapeCharSpec]
	EscapeHelpText       string
	ForwardAgent         algebraic.Option[option.ForwardAgentSpec]
	IdentityAgent        algebraic.Option[option.IdentityAgentSpec]
	ExplicitForwardAgent bool
	ForwardX11           algebraic.Option[bool]
	ForwardX11Trusted    algebraic.Option[bool]
	ForwardX11Timeout    algebraic.Option[algebraic.Duration]
	XAuthLocation        algebraic.Option[option.XAuthLocationSpec]
	ExplicitForwardX11   bool
	Risk                 algebraic.Option[security.RiskLevel]
	Approver             ports.ApprovalPort
	OperationStream      *events.OperationStream
}

type InteractiveRequest struct {
	Plan                 plan.SealedConnectionPlan
	NodeID, Term         string
	Stdin                io.Reader
	Stdout, Stderr       io.Writer
	RequestTTY           RequestTTYMode
	EscapeChar           algebraic.Option[option.EscapeCharSpec]
	EscapeHelpText       string
	ForwardAgent         algebraic.Option[option.ForwardAgentSpec]
	IdentityAgent        algebraic.Option[option.IdentityAgentSpec]
	ExplicitForwardAgent bool
	ForwardX11           algebraic.Option[bool]
	ForwardX11Trusted    algebraic.Option[bool]
	ForwardX11Timeout    algebraic.Option[algebraic.Duration]
	XAuthLocation        algebraic.Option[option.XAuthLocationSpec]
	ExplicitForwardX11   bool
	NodeExecution        algebraic.Option[execution.LaunchProfile]
	PrivilegePolicy      algebraic.Option[inventory.PrivilegePolicy]
	PrivilegeTargetUser  algebraic.Option[option.Username]
	PasswordRef          algebraic.Option[secret.Ref]
	PromptMode           ports.PrivilegePromptMode
	PrivilegeTimeout     algebraic.Option[algebraic.Duration]
	Risk                 algebraic.Option[security.RiskLevel]
	Approver             ports.ApprovalPort
	OperationStream      *events.OperationStream
}

type PrivilegeExecRequest struct {
	Plan                  plan.SealedConnectionPlan
	Privilege             ports.PrivilegeRequest
	Policy                algebraic.Option[inventory.PrivilegePolicy]
	Command               algebraic.Option[execution.CommandPlan]
	CommandIntent         algebraic.Option[execution.CommandIntent]
	WorkDir               algebraic.Option[pathalg.RemotePath]
	TargetUser            algebraic.Option[option.Username]
	Timeout               algebraic.Option[algebraic.Duration]
	NodeExecution         algebraic.Option[execution.LaunchProfile]
	ExecutionOverride     algebraic.Option[execution.LaunchProfile]
	NodeID, Term          string
	PasswordRef           algebraic.Option[secret.Ref]
	PromptMode            ports.PrivilegePromptMode
	Paths, RecursivePaths []string
	LexicalScope          algebraic.Option[security.ScopeSnapshot]
	Canonicalize          gate.CanonicalizeFunc
	Stdin                 io.Reader
	Stdout, Stderr        io.Writer
	ExtraEnv              map[string]string
	ForwardAgent          algebraic.Option[inventory.AgentSpec]
	ForwardX11            algebraic.Option[ports.X11ForwardSpec]
	OnStarted             func() error
	RequestTTY            RequestTTYMode
	EscapeChar            algebraic.Option[option.EscapeCharSpec]
	EscapeHelpText        string
	Risk                  algebraic.Option[security.RiskLevel]
	Approver              ports.ApprovalPort
	OperationStream       *events.OperationStream
}

type ProbeShellRequest struct {
	Plan            plan.SealedConnectionPlan
	NodeID          string
	Timeout         algebraic.Option[algebraic.Duration]
	Risk            algebraic.Option[security.RiskLevel]
	Approver        ports.ApprovalPort
	OperationStream *events.OperationStream
}

type OpenPTYRequest struct {
	Plan            plan.SealedConnectionPlan
	NodeID, Term    string
	Size            algebraic.Option[ports.TerminalSize]
	MaxBufferBytes  int
	Risk            algebraic.Option[security.RiskLevel]
	Approver        ports.ApprovalPort
	OperationStream *events.OperationStream
}

type PTYReadRequest struct {
	Handle   plan.ManagedHandle[plan.KindPTY]
	MaxBytes int
	Wait     bool
}

type StartForwardRequest struct {
	Plan            plan.SealedConnectionPlan
	Spec            ports.ForwardSpec
	BindOptions     algebraic.Option[ports.ForwardBindOptions]
	NodeID          string
	Risk            algebraic.Option[security.RiskLevel]
	Approver        ports.ApprovalPort
	OperationStream *events.OperationStream
}

type ControlMasterRequest struct {
	Plan                 plan.SealedConnectionPlan
	NodeID               string
	Policy               algebraic.Option[option.EffectivePolicy]
	ForwardAgent         algebraic.Option[option.ForwardAgentSpec]
	IdentityAgent        algebraic.Option[option.IdentityAgentSpec]
	ExplicitForwardAgent bool
	ForwardX11           algebraic.Option[bool]
	ForwardX11Trusted    algebraic.Option[bool]
	ExplicitForwardX11   bool
	ForwardBindOptions   algebraic.Option[ports.ForwardBindOptions]
	Risk                 algebraic.Option[security.RiskLevel]
	Approver             ports.ApprovalPort
	OperationStream      *events.OperationStream
}

type MuxRequest struct {
	Plan            plan.SealedConnectionPlan
	NodeID          string
	SocketPath      algebraic.Option[pathalg.LocalSourcePath]
	ForwardAgent    algebraic.Option[inventory.AgentSpec]
	ForwardX11      algebraic.Option[ports.X11ForwardSpec]
	Risk            algebraic.Option[security.RiskLevel]
	Approver        ports.ApprovalPort
	OperationStream *events.OperationStream
}

type MuxControlRequest struct {
	Target               MuxRequest
	Action               ports.MuxControlAction
	Forward              algebraic.Option[ports.ForwardSpec]
	Forwards             []ports.ForwardSpec
	ExitOnForwardFailure bool
}

type ActivateSSHForwardsRequest struct {
	ExplicitCLI bool
	Plan        plan.SealedConnectionPlan
	Policy      option.EffectivePolicy
	NodeID      string
	Risk        algebraic.Option[security.RiskLevel]
	Approver    ports.ApprovalPort
}

type ExplicitSSHSessionRequest struct {
	ExplicitCLI                 bool
	Plan                        plan.SealedConnectionPlan
	Policy                      option.EffectivePolicy
	ExplicitCommand             algebraic.Option[execution.CommandPlan]
	Subsystem                   string
	NodeExecution               algebraic.Option[execution.LaunchProfile]
	ExecutionOverride           algebraic.Option[execution.LaunchProfile]
	NodeID, Term                string
	Stdin                       io.Reader
	Stdout, Stderr              io.Writer
	RequestTTY                  RequestTTYMode
	EscapeHelpText              string
	ExplicitForwardAgent        bool
	ExplicitForwardX11          bool
	ExecutePostAuthLocalCommand bool
	OnStarted                   func() error
	PrivilegePolicy             algebraic.Option[inventory.PrivilegePolicy]
	PrivilegeTargetUser         algebraic.Option[option.Username]
	PasswordRef                 algebraic.Option[secret.Ref]
	PromptMode                  ports.PrivilegePromptMode
	PrivilegeTimeout            algebraic.Option[algebraic.Duration]
	Risk                        algebraic.Option[security.RiskLevel]
	Approver                    ports.ApprovalPort
	OperationStream             *events.OperationStream
}

type StdioForwardRequest struct {
	Plan            plan.SealedConnectionPlan
	TargetTemplate  string
	NodeID          string
	Stdin           io.Reader
	Stdout          io.Writer
	Risk            algebraic.Option[security.RiskLevel]
	Approver        ports.ApprovalPort
	OperationStream *events.OperationStream
}

type SubsystemRequest struct {
	Plan                 plan.SealedConnectionPlan
	Subsystem            string
	NodeID, Term         string
	ExtraEnv             map[string]string
	Stdin                io.Reader
	Stdout, Stderr       io.Writer
	RequestTTY           RequestTTYMode
	EscapeChar           algebraic.Option[option.EscapeCharSpec]
	EscapeHelpText       string
	ForwardAgent         algebraic.Option[option.ForwardAgentSpec]
	IdentityAgent        algebraic.Option[option.IdentityAgentSpec]
	ExplicitForwardAgent bool
	Risk                 algebraic.Option[security.RiskLevel]
	Approver             ports.ApprovalPort
	OperationStream      *events.OperationStream
}

type LocalCommandRequest struct {
	ExplicitCLI     bool
	Plan            plan.SealedConnectionPlan
	Policy          option.EffectivePolicy
	NodeID          string
	TunnelDevice    string
	OnAuthorized    func(authCtx context.Context) (string, error)
	ResolveExecPath func(name string) (string, error)
	Timeout         algebraic.Option[algebraic.Duration]
	MaxOutputBytes  algebraic.Option[uint64]
	Risk            algebraic.Option[security.RiskLevel]
	Approver        ports.ApprovalPort
	OperationStream *events.OperationStream
}

type LocalShellCommandRequest struct {
	ExplicitCLI     bool
	Command         string
	WorkDir         algebraic.Option[pathalg.LocalDir]
	NodeID          string
	ResolveExecPath func(name string) (string, error)
	Timeout         algebraic.Option[algebraic.Duration]
	MaxOutputBytes  algebraic.Option[uint64]
	Risk            algebraic.Option[security.RiskLevel]
	Approver        ports.ApprovalPort
	OperationStream *events.OperationStream
}

type InteractiveLocalShellCommandRequest struct {
	ExplicitCLI     bool
	ScopedLocalOnly bool
	Command         string
	WorkDir         algebraic.Option[pathalg.LocalDir]
	Interactive     bool
	ShellBinary     string
	ShellArgs       []string
	ResolveExecPath func(name string) (string, error)
	NodeID          string
	Stdin           io.Reader
	Stdout, Stderr  io.Writer
	Timeout         algebraic.Option[algebraic.Duration]
	Risk            algebraic.Option[security.RiskLevel]
	Approver        ports.ApprovalPort
	OperationStream *events.OperationStream
}

type InteractiveLocalShellRequest struct {
	ExplicitCLI     bool
	ScopedLocalOnly bool
	ShellOverride   string
	ResolveExecPath func(name string) (string, error)
	WorkDir         algebraic.Option[pathalg.LocalDir]
	NodeID          string
	Stdin           io.Reader
	Stdout, Stderr  io.Writer
	Risk            algebraic.Option[security.RiskLevel]
	Approver        ports.ApprovalPort
	OperationStream *events.OperationStream
}

type RemoteSpillSpec struct {
	Enabled        bool
	MaxInlineBytes uint64
	MaxSpillBytes  uint64
	ArtifactID     string
}

type RemoteSpillResult struct {
	ArtifactID string
	SpillPath  algebraic.Option[pathalg.RemotePath]
	Spilled    bool
	SpillBytes uint64
	SpillError error
}

type ExecSpillResult struct {
	Outcome execution.ExecutionOutcome
	Spill   RemoteSpillResult
}
