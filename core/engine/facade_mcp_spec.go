package engine

import (
	"context"
	"io"
	"io/fs"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime"
)

// MCP 运行时公开报告别名及面向跨用例门面扩展的公开请求 DTO（零明文、零裸 time.Duration）。
type (
	TransferRecSummary = mcpruntime.TransferRecoverySummary
	MCPStartupReport   = mcpruntime.StartupReport

	RemoteCall struct {
		TargetInput
		CallOptions
	}
	TargetInput struct {
		Target              ResolvedTarget
		TargetSpec          string
		CLIOptions          option.OptionLayer
		AllowDNSResolve     bool // 可选：允许经 CanonicalResolverPort 执行主机名规范化（零值 false，ADR-019 E1）
		AllowFullAdHocTier4 bool // 可选：允许非 IP AdHoc 受 OpenSSH 全量 Tier-4 升级（零值 false，ADR-019 E2）
	}
	CallOptions struct {
		Risk            algebraic.Option[security.RiskLevel]
		Approval        algebraic.Option[ApprovalSubmission]
		OperationStream *events.OperationStream
	}
	DeleteAssetRequest struct {
		CallOptions
		ID, ScopeSummary                                string
		ExpectedRevision                                algebraic.Option[Revision]
		DeleteUnusedSecrets, RequireSecretsUnreferenced bool
		ExtraPending                                    []inventory.PendingSecretRef
	}
	ImportRequest struct {
		CallOptions
		Format, SourceName, ScopeSummary string
		Reader                           io.Reader
		Bundle                           algebraic.Option[inventory.ImportBundle]
		ExpectedRevision                 algebraic.Option[Revision]
		DryRun                           bool
	}
	ProbePendingEnrollmentRequest struct {
		CallOptions
		CLIOptions option.OptionLayer
	}
	PrivilegeExecRequest struct {
		RemoteCall
		Privilege             PrivilegeRequest
		Policy                algebraic.Option[inventory.PrivilegePolicy]
		Command               algebraic.Option[execution.CommandPlan]
		TargetUser            algebraic.Option[option.Username]
		Timeout               algebraic.Option[algebraic.Duration]
		NodeExecution         algebraic.Option[execution.LaunchProfile]
		ExecutionOverride     algebraic.Option[execution.LaunchProfile]
		PasswordRef           algebraic.Option[secret.Ref]
		PromptPassword        bool
		Paths, RecursivePaths []string
		Stdin                 io.Reader
		Stdout, Stderr        io.Writer
		RequestTTY            RequestTTYMode
		Term                  string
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
		Size           algebraic.Option[TerminalSize]
		MaxBufferBytes int
	}
	StartForwardRequest struct {
		RemoteCall
		Spec        ForwardSpec
		BindOptions algebraic.Option[ForwardBindOptions]
	}
	ControlMasterRequest struct {
		RemoteCall
		Policy               algebraic.Option[option.EffectivePolicy]
		ForwardAgent         algebraic.Option[option.ForwardAgentSpec]
		IdentityAgent        algebraic.Option[option.IdentityAgentSpec]
		ExplicitForwardAgent bool
		ForwardBindOptions   algebraic.Option[ForwardBindOptions]
	}
	MuxControlRequest struct {
		RemoteCall
		SocketPath           algebraic.Option[pathalg.LocalSourcePath]
		Action               MuxControlAction
		Forward              algebraic.Option[ForwardSpec]
		Forwards             []ForwardSpec
		ExitOnForwardFailure bool
	}
	// StdioForwardRequest 描述 `-W host:port` 标准输入输出转发请求（ADR-019 A3）。
	StdioForwardRequest struct {
		RemoteCall
		TargetTemplate string
		Stdin          io.Reader
		Stdout         io.Writer
	}
	// SubsystemRequest 描述 `-s subsystem` 远端 SSH 子系统请求（ADR-019 C1）。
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
	// LocalCommandRequest 描述显式 CLI ssh 受控零 Shell 执行 LocalCommand 请求（ADR-019 C2）。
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
	SCPUploadRequest struct {
		RemoteCall
		Source                                                                   LocalUploadSource
		RemoteDest                                                               pathalg.RemotePath
		Recursive, ExpandIntoDir, NoClobber, Resume, PreserveMode, PreserveTimes bool
		SymlinkPolicy                                                            pathalg.SymlinkPolicy
		Perm                                                                     algebraic.Option[fs.FileMode]
		ModTime                                                                  algebraic.Option[time.Time]
		ChunkSize                                                                int64
		Concurrency, MaxFiles                                                    int
		MaxTotalBytes                                                            uint64
		ExpectedDigest                                                           algebraic.Option[security.Digest]
	}
	SCPDownloadRequest struct {
		RemoteCall
		RemoteSource                                pathalg.RemotePath
		LocalRoot                                   pathalg.LocalDir
		LocalDest                                   pathalg.LocalRootedDest
		Recursive, NoClobber, Resume, PreserveTimes bool
		SymlinkPolicy                               pathalg.SymlinkPolicy
		ChunkSize                                   int64
		Concurrency, MaxFiles                       int
		MaxTotalBytes                               uint64
		ExpectedDigest                              algebraic.Option[security.Digest]
	}
	RemoteFileReadRequest struct {
		RemoteCall
		Path     pathalg.RemotePath
		MaxBytes int64
	}
	RemoteFileWriteRequest struct {
		RemoteCall
		Path                     pathalg.RemotePath
		Content                  []byte
		Perm                     algebraic.Option[fs.FileMode]
		NoClobber, CreateParents bool
		ExpectedAnchor           algebraic.Option[RemoteFileAnchor]
	}
	RemoteFilePatchRequest struct {
		RemoteCall
		Path           pathalg.RemotePath
		Edits          []TextEdit
		ExpectedAnchor algebraic.Option[RemoteFileAnchor]
		ExpectedDigest algebraic.Option[security.Digest]
		MaxBytes       int64
	}
	RemoteStatRequest struct {
		RemoteCall
		Path           pathalg.RemotePath
		FollowSymlinks bool
	}
	RemoteRenameRequest struct {
		RemoteCall
		OldPath, NewPath pathalg.RemotePath
		NoClobber        bool
		ExpectedAnchor   algebraic.Option[RemoteFileAnchor]
	}
	RemotePathOpRequest struct {
		RemoteCall
		Path         pathalg.RemotePath
		Perm         algebraic.Option[fs.FileMode]
		Atime, Mtime time.Time
	}
	StartTransferRequest struct {
		RemoteCall
		TransferSessionOptions
		TransferID     algebraic.Option[security.OperationID]
		Dest           fsm.TransferDest
		TotalBytes     uint64
		ExpectedDigest algebraic.Option[security.Digest]
	}
	WriteTransferChunkRequest struct {
		RemoteCall
		Handle plan.ManagedHandle[plan.KindTransfer]
		Offset uint64
		Data   []byte
	}
	PullTransferChunkRequest struct {
		RemoteCall
		Handle        plan.ManagedHandle[plan.KindTransfer]
		MaxChunkBytes uint64
	}
	TransferHandleOpRequest struct {
		RemoteCall
		Handle plan.ManagedHandle[plan.KindTransfer]
		Reason string
	}
	ResumeTransferRequest struct {
		RemoteCall
		TransferSessionOptions
		TransferID   security.OperationID
		StartNextGen bool
	}
	RecoverTransferRequest struct {
		RemoteCall
		TransferID        security.OperationID
		PruneSuperseded   bool
		LocalRootForClean algebraic.Option[pathalg.LocalDir]
	}
	InspectTransferRequest struct {
		RemoteCall
		TransferID security.OperationID
		Handle     algebraic.Option[plan.ManagedHandle[plan.KindTransfer]]
	}
	BatchExecRequest struct {
		CallOptions
		Targets             []ResolvedTarget
		Selector            algebraic.Option[playbook.TargetSelector]
		CLIOptions          option.OptionLayer
		AllowDNSResolve     bool // 可选：允许经 CanonicalResolverPort 执行主机名规范化（零值 false）
		AllowFullAdHocTier4 bool // 可选：允许非 IP AdHoc 受 OpenSSH 全量 Tier-4 升级（零值 false）
		ExcludeNodes        []inventory.NodeID
		ExcludeTags         []inventory.Tag
		Command             execution.CommandPlan
		ExecutionOverride   algebraic.Option[execution.LaunchProfile]
		Concurrency         int
		MaxOutputBytes      uint64
		OutputDir           algebraic.Option[pathalg.LocalDir]
		FailFast            bool
		NodeStreams         map[inventory.NodeID]*events.OperationStream
		NodeStreamFactory   NodeStreamFactory
	}
	PlaybookRequest struct {
		CallOptions
		Playbook                playbook.Playbook
		Targets                 []ResolvedTarget
		CLIOptions              option.OptionLayer
		AllowDNSResolve         bool // 可选：允许经 CanonicalResolverPort 执行主机名规范化（零值 false）
		AllowFullAdHocTier4     bool // 可选：允许非 IP AdHoc 受 OpenSSH 全量 Tier-4 升级（零值 false）
		DefaultProfile          algebraic.Option[execution.LaunchProfile]
		Privilege               algebraic.Option[inventory.PrivilegePolicy]
		PrivilegePasswordRef    algebraic.Option[secret.Ref]
		PrivilegeTargetUser     algebraic.Option[option.Username]
		PromptPrivilegePassword bool
		ScopedSourceRoot        algebraic.Option[pathalg.LocalDir]
		Concurrency             int
		Timeout                 algebraic.Option[algebraic.Duration]
		ExtraVars               map[string]string
		NodeStreams             map[inventory.NodeID]*events.OperationStream
		NodeStreamFactory       NodeStreamFactory
	}
	MetricsStreamRequest struct {
		RemoteCall
		Profile                  algebraic.Option[execution.LaunchProfile]
		Interval, Timeout        algebraic.Option[algebraic.Duration]
		MaxSamples, TopProcesses int
		SortBy                   algebraic.Option[ProcessSortBy]
		OnFrame                  func(HostMetricsFrame)
	}
	LogStreamRequest struct {
		RemoteCall
		Profile   algebraic.Option[execution.LaunchProfile]
		Target    LogTarget
		TailLines int
		Follow    bool
		MaxBytes  uint64
		Timeout   algebraic.Option[algebraic.Duration]
		Output    io.Writer
	}
	GUIExecRequest struct {
		RemoteCall
		Profile  algebraic.Option[execution.LaunchProfile]
		Spec     GUIActionSpec
		Artifact algebraic.Option[GUIArtifactDest]
		Timeout  algebraic.Option[algebraic.Duration]
	}
	OpenGUISessionRequest struct {
		RemoteCall
		Spec GUISessionSpec
	}
	// MCPConfig 定义从 Engine 派生 MCPServer 时的安全传输与沙箱参数（物理零 OperatorReadFS）。
	MCPConfig struct {
		ServerName, ServerVersion, Instructions                                                      string
		TransferRoot, ArtifactRoot                                                                   algebraic.Option[pathalg.LocalDir]
		MaxMessageBytes, HTTPChunkSize                                                               int64
		MaxTrackedHandles, MaxHTTPSessions, MaxAuthConcurrency                                       int
		AllowNonLoopbackHTTP, PruneSupersededJournals, FailOnCorruptJournal, AllowOptionalReconciler bool
		PublicURL                                                                                    string
		TokenVerifier                                                                                func(ctx context.Context, token []byte) (bool, error)
		HTTPAllowedOrigins, HTTPAllowedHosts                                                         []string
		HTTPReadHeaderTimeout, HTTPShutdownTimeout                                                   algebraic.Option[algebraic.Duration]
	}
)
