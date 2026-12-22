package engineutil

import (
	"context"
	"io"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	"github.com/wentf9/xops-cli/core/ports"
)

type (
	RemoteCall struct {
		TargetInput
		CallOptions
	}
	TargetInput struct {
		Target          ucinv.ResolvedTarget
		TargetSpec      string
		CLIOptions      option.OptionLayer
		AllowDNSResolve bool
		AllowAdHocRules bool
	}
	CallOptions struct {
		Risk                        algebraic.Option[security.RiskLevel]
		Approver                    ports.ApprovalPort
		OperationStream             *events.OperationStream
		RememberMode                algebraic.Option[inventory.RememberPromptedMode]
		RememberAllowNonInteractive bool
		RememberAlias               string
	}
	DeleteAssetRequest struct {
		CallOptions
		ID, ScopeSummary                                string
		ExpectedRevision                                algebraic.Option[ports.Revision]
		DeleteUnusedSecrets, RequireSecretsUnreferenced bool
		PruneOrphanedEntities                           bool
		ExtraPending                                    []inventory.PendingSecretRef
	}
	BatchDeleteNodesRequest struct {
		CallOptions
		IDs                                             []string
		ScopeSummary                                    string
		ExpectedRevision                                algebraic.Option[ports.Revision]
		DeleteUnusedSecrets, RequireSecretsUnreferenced bool
		PruneOrphanedEntities                           bool
		ExtraPending                                    []inventory.PendingSecretRef
	}
	ImportRequest struct {
		CallOptions
		Format, SourceName, ScopeSummary string
		Reader                           io.Reader
		FilePath                         algebraic.Option[pathalg.LocalSourcePath]
		FollowIncludes                   bool
		SymlinkPolicy                    pathalg.SymlinkPolicy
		SyncMode                         inventory.ImportSyncMode
		SyncScope                        algebraic.Option[inventory.SyncScope]
		MergePolicy                      algebraic.Option[inventory.ImportMergePolicy]
		Bundle                           algebraic.Option[inventory.ImportBundle]
		IgnoreUnknownColumns             bool
		ColumnMap                        map[string]string
		DefaultProfiles                  []inventory.ProfileID
		DefaultIdentity                  algebraic.Option[inventory.IdentityID]
		DefaultAuthKind                  string
		DefaultUser                      algebraic.Option[option.Username]
		Sheet                            string
		ExpectedRevision                 algebraic.Option[ports.Revision]
		DryRun                           bool
	}
	ProbePendingEnrollmentRequest struct {
		CallOptions
		CLIOptions option.OptionLayer
	}
	PrivilegeExecRequest struct {
		RemoteCall
		Privilege               ports.PrivilegeRequest
		Policy                  algebraic.Option[inventory.PrivilegePolicy]
		UseNodePrivilegeDefault bool
		Command                 algebraic.Option[execution.CommandPlan]
		CommandIntent           algebraic.Option[execution.CommandIntent]
		WorkDir                 algebraic.Option[pathalg.RemotePath]
		TargetUser              algebraic.Option[option.Username]
		Timeout                 algebraic.Option[algebraic.Duration]
		NodeExecution           algebraic.Option[execution.LaunchProfile]
		ExecutionOverride       algebraic.Option[execution.LaunchProfile]
		PasswordRef             algebraic.Option[secret.Ref]
		PromptMode              ports.PrivilegePromptMode
		Paths, RecursivePaths   []string
		Stdin                   io.Reader
		Stdout, Stderr          io.Writer
		RequestTTY              RequestTTYMode
		Term                    string
		EscapeChar              algebraic.Option[option.EscapeCharSpec]
		EscapeHelpText          string
	}
	ActivateSSHForwardsRequest struct {
		RemoteCall
		ExplicitCLI bool
		Policy      algebraic.Option[option.EffectivePolicy]
	}
	ProbeShellRequest struct {
		RemoteCall
		Timeout algebraic.Option[algebraic.Duration]
	}
	OpenPTYRequest struct {
		RemoteCall
		Term           string
		Size           algebraic.Option[ports.TerminalSize]
		MaxBufferBytes int
	}
	StartForwardRequest struct {
		RemoteCall
		Spec        ports.ForwardSpec
		BindOptions algebraic.Option[ports.ForwardBindOptions]
	}
	ControlMasterRequest struct {
		RemoteCall
		Policy               algebraic.Option[option.EffectivePolicy]
		ForwardAgent         algebraic.Option[option.ForwardAgentSpec]
		IdentityAgent        algebraic.Option[option.IdentityAgentSpec]
		ExplicitForwardAgent bool
		ForwardX11           algebraic.Option[bool]
		ForwardX11Trusted    algebraic.Option[bool]
		ExplicitForwardX11   bool
		ForwardBindOptions   algebraic.Option[ports.ForwardBindOptions]
	}
	MuxControlRequest struct {
		RemoteCall
		SocketPath           algebraic.Option[pathalg.LocalSourcePath]
		Action               ports.MuxControlAction
		Forward              algebraic.Option[ports.ForwardSpec]
		Forwards             []ports.ForwardSpec
		ExitOnForwardFailure bool
	}
	StdioForwardRequest struct {
		RemoteCall
		TargetTemplate string
		Stdin          io.Reader
		Stdout         io.Writer
	}
	SubsystemRequest struct {
		RemoteCall
		Subsystem            string
		Term                 string
		ExtraEnv             map[string]string
		Stdin                io.Reader
		Stdout, Stderr       io.Writer
		RequestTTY           RequestTTYMode
		EscapeChar           algebraic.Option[option.EscapeCharSpec]
		EscapeHelpText       string
		ForwardAgent         algebraic.Option[option.ForwardAgentSpec]
		IdentityAgent        algebraic.Option[option.IdentityAgentSpec]
		ExplicitForwardAgent bool
	}
	LocalCommandRequest struct {
		RemoteCall
		ExplicitCLI     bool
		Policy          algebraic.Option[option.EffectivePolicy]
		TunnelDevice    string
		OnAuthorized    func(authCtx context.Context) (string, error)
		ResolveExecPath func(name string) (string, error)
		Timeout         algebraic.Option[algebraic.Duration]
		MaxOutputBytes  algebraic.Option[uint64]
	}
)

type (
	ExecRequest struct {
		Target                      ucinv.ResolvedTarget
		TargetSpec, Command, Term   string
		CLIOptions                  option.OptionLayer
		AllowDNSResolve             bool
		AllowAdHocRules             bool
		ExplicitOrigin              algebraic.Option[option.OriginKind]
		ExplicitAuth                inventory.AuthMethod
		CommandPlan                 algebraic.Option[execution.CommandPlan]
		CommandIntent               algebraic.Option[execution.CommandIntent]
		WorkDir                     algebraic.Option[pathalg.RemotePath]
		CommandArgs                 []string
		CommandTimeout              algebraic.Option[algebraic.Duration]
		NodeExecution               algebraic.Option[execution.LaunchProfile]
		ExecutionOverride           algebraic.Option[execution.LaunchProfile]
		Stdin                       io.Reader
		Stdout, Stderr              io.Writer
		RequestTTY                  RequestTTYMode
		EscapeChar                  algebraic.Option[option.EscapeCharSpec]
		EscapeHelpText              string
		ForwardAgent                algebraic.Option[option.ForwardAgentSpec]
		IdentityAgent               algebraic.Option[option.IdentityAgentSpec]
		ExplicitForwardAgent        bool
		ForwardX11                  algebraic.Option[bool]
		ForwardX11Trusted           algebraic.Option[bool]
		ForwardX11Timeout           algebraic.Option[algebraic.Duration]
		XAuthLocation               algebraic.Option[option.XAuthLocationSpec]
		ExplicitForwardX11          bool
		Risk                        algebraic.Option[security.RiskLevel]
		Approver                    ports.ApprovalPort
		OperationStream             *events.OperationStream
		RememberMode                algebraic.Option[inventory.RememberPromptedMode]
		RememberAllowNonInteractive bool
		RememberAlias               string
	}
	InteractiveSSHRequest struct {
		Target                      ucinv.ResolvedTarget
		TargetSpec, Term            string
		CLIOptions                  option.OptionLayer
		AllowDNSResolve             bool
		AllowAdHocRules             bool
		ExplicitOrigin              algebraic.Option[option.OriginKind]
		ExplicitAuth                inventory.AuthMethod
		Stdin                       io.Reader
		Stdout, Stderr              io.Writer
		RequestTTY                  RequestTTYMode
		EscapeChar                  algebraic.Option[option.EscapeCharSpec]
		EscapeHelpText              string
		ForwardAgent                algebraic.Option[option.ForwardAgentSpec]
		IdentityAgent               algebraic.Option[option.IdentityAgentSpec]
		ExplicitForwardAgent        bool
		ForwardX11                  algebraic.Option[bool]
		ForwardX11Trusted           algebraic.Option[bool]
		ForwardX11Timeout           algebraic.Option[algebraic.Duration]
		XAuthLocation               algebraic.Option[option.XAuthLocationSpec]
		ExplicitForwardX11          bool
		PrivilegePolicy             algebraic.Option[inventory.PrivilegePolicy]
		UseNodePrivilegeDefault     bool
		PrivilegeTargetUser         algebraic.Option[option.Username]
		PasswordRef                 algebraic.Option[secret.Ref]
		PromptMode                  ports.PrivilegePromptMode
		PrivilegeTimeout            algebraic.Option[algebraic.Duration]
		Risk                        algebraic.Option[security.RiskLevel]
		Approver                    ports.ApprovalPort
		OperationStream             *events.OperationStream
		RememberMode                algebraic.Option[inventory.RememberPromptedMode]
		RememberAllowNonInteractive bool
		RememberAlias               string
	}
	ExplicitSSHSessionRequest struct {
		ExplicitCLI                 bool
		Target                      ucinv.ResolvedTarget
		TargetSpec, Command, Term   string
		Subsystem                   string
		CLIOptions                  option.OptionLayer
		AllowDNSResolve             bool
		AllowAdHocRules             bool
		ExplicitOrigin              algebraic.Option[option.OriginKind]
		ExplicitAuth                inventory.AuthMethod
		Policy                      algebraic.Option[option.EffectivePolicy]
		ExplicitCommand             algebraic.Option[execution.CommandPlan]
		CommandArgs                 []string
		CommandTimeout              algebraic.Option[algebraic.Duration]
		NodeExecution               algebraic.Option[execution.LaunchProfile]
		ExecutionOverride           algebraic.Option[execution.LaunchProfile]
		Stdin                       io.Reader
		Stdout, Stderr              io.Writer
		RequestTTY                  RequestTTYMode
		EscapeHelpText              string
		ExplicitForwardAgent        bool
		ExplicitForwardX11          bool
		ExecutePostAuthLocalCommand bool
		OnStarted                   func() error
		PrivilegePolicy             algebraic.Option[inventory.PrivilegePolicy]
		UseNodePrivilegeDefault     bool
		PrivilegeTargetUser         algebraic.Option[option.Username]
		PasswordRef                 algebraic.Option[secret.Ref]
		PromptMode                  ports.PrivilegePromptMode
		PrivilegeTimeout            algebraic.Option[algebraic.Duration]
		Risk                        algebraic.Option[security.RiskLevel]
		Approver                    ports.ApprovalPort
		OperationStream             *events.OperationStream
		RememberMode                algebraic.Option[inventory.RememberPromptedMode]
		RememberAllowNonInteractive bool
		RememberAlias               string
	}
)
