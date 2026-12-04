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
	"github.com/wentf9/xops-cli/core/internal/gate"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	"github.com/wentf9/xops-cli/core/ports"
)

// 面向 SSH 会话、跨用例门面扩展与资产变更的公开请求 DTO（零明文、零裸 time.Duration），
// 由父包 core/engine 以类型别名零拷贝重导出；字段语义与零值约束与 core/engine 公开文档一致。
type (
	// RemoteCall 组合远端目标输入与通用调用选项，供远端操作请求嵌入。
	RemoteCall struct {
		TargetInput
		CallOptions
	}
	// TargetInput 描述远端目标（预解析 Target 与 TargetSpec 须二选一）及目标解析选项。
	TargetInput struct {
		Target          ucinv.ResolvedTarget
		TargetSpec      string
		CLIOptions      option.OptionLayer
		AllowDNSResolve bool // 可选：允许经 ports.DNSResolverPort 执行网络 DNS 解析（零值 false）
		AllowAdHocRules bool // 可选：正向失败关闭开关，允许 CLI 末跳 AdHoc 命中顶层只读 adhoc_rules（零值 false，ADR-021 R-B4）
	}
	// CallOptions 描述风险声明、审批提交与单次操作事件流等通用调用选项。
	CallOptions struct {
		Risk            algebraic.Option[security.RiskLevel]
		Approval        algebraic.Option[gate.ApprovalSubmission]
		OperationStream *events.OperationStream
	}
	// DeleteAssetRequest 描述资产删除请求（含引用凭据清理与额外 Pending 占用声明）。
	DeleteAssetRequest struct {
		CallOptions
		ID, ScopeSummary                                string
		ExpectedRevision                                algebraic.Option[ports.Revision]
		DeleteUnusedSecrets, RequireSecretsUnreferenced bool
		ExtraPending                                    []inventory.PendingSecretRef
	}
	// ImportRequest 描述外部格式资产离线导入与声明式幂等同步请求（Reader / FilePath / Bundle 三选一，ADR-021）。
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
		ExpectedRevision                 algebraic.Option[ports.Revision]
		DryRun                           bool
	}
	// ProbePendingEnrollmentRequest 描述首连暂存目标真实握手探测请求。
	ProbePendingEnrollmentRequest struct {
		CallOptions
		CLIOptions option.OptionLayer
	}
	// PrivilegeExecRequest 描述远端提权命令执行请求。
	PrivilegeExecRequest struct {
		RemoteCall
		Privilege             ports.PrivilegeRequest
		Policy                algebraic.Option[inventory.PrivilegePolicy]
		Command               algebraic.Option[execution.CommandPlan]
		TargetUser            algebraic.Option[option.Username]
		Timeout               algebraic.Option[algebraic.Duration]
		NodeExecution         algebraic.Option[execution.LaunchProfile]
		ExecutionOverride     algebraic.Option[execution.LaunchProfile]
		PasswordRef           algebraic.Option[secret.Ref]
		PromptMode            ports.PrivilegePromptMode
		Paths, RecursivePaths []string
		Stdin                 io.Reader
		Stdout, Stderr        io.Writer
		RequestTTY            RequestTTYMode
		Term                  string
		EscapeChar            algebraic.Option[option.EscapeCharSpec]
		EscapeHelpText        string
	}
	// ActivateSSHForwardsRequest 描述显式 CLI ssh 边界持久化转发与 TUN 激活请求。
	ActivateSSHForwardsRequest struct {
		RemoteCall
		ExplicitCLI bool
		Policy      algebraic.Option[option.EffectivePolicy]
	}
	// ProbeShellRequest 描述远端 Shell / 提权工具探测请求。
	ProbeShellRequest struct {
		RemoteCall
		Timeout algebraic.Option[algebraic.Duration]
	}
	// OpenPTYRequest 描述远端托管 PTY 会话打开请求。
	OpenPTYRequest struct {
		RemoteCall
		Term           string
		Size           algebraic.Option[ports.TerminalSize]
		MaxBufferBytes int
	}
	// StartForwardRequest 描述单条端口转发启动请求。
	StartForwardRequest struct {
		RemoteCall
		Spec        ports.ForwardSpec
		BindOptions algebraic.Option[ports.ForwardBindOptions]
	}
	// ControlMasterRequest 描述 ControlMaster 复用主连接启动请求。
	ControlMasterRequest struct {
		RemoteCall
		Policy               algebraic.Option[option.EffectivePolicy]
		ForwardAgent         algebraic.Option[option.ForwardAgentSpec]
		IdentityAgent        algebraic.Option[option.IdentityAgentSpec]
		ExplicitForwardAgent bool
		ForwardBindOptions   algebraic.Option[ports.ForwardBindOptions]
	}
	// MuxControlRequest 描述 ControlMaster 控制面（-O）请求。
	MuxControlRequest struct {
		RemoteCall
		SocketPath           algebraic.Option[pathalg.LocalSourcePath]
		Action               ports.MuxControlAction
		Forward              algebraic.Option[ports.ForwardSpec]
		Forwards             []ports.ForwardSpec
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
)

// ExecRequest / InteractiveSSHRequest / ExplicitSSHSessionRequest 描述 SSH 命令执行、交互会话与显式 CLI 策略会话请求。
// Target 与 TargetSpec 须二选一；ExecRequest 的 CommandPlan / Command / CommandArgs 须三选一互斥。
type (
	// ExecRequest 描述单条远端 SSH 命令执行请求（父包 RunSSHRequest 与其同构零拷贝）。
	ExecRequest struct {
		Target                    ucinv.ResolvedTarget
		TargetSpec, Command, Term string
		CLIOptions                option.OptionLayer
		AllowDNSResolve           bool // 可选：允许经 ports.DNSResolverPort 执行网络 DNS 解析（零值 false）
		AllowAdHocRules           bool // 可选：正向失败关闭开关，允许 CLI 末跳 AdHoc 命中顶层只读 adhoc_rules（零值 false，ADR-021 R-B4）
		ExplicitOrigin            algebraic.Option[option.OriginKind]
		ExplicitAuth              inventory.AuthMethod
		CommandPlan               algebraic.Option[execution.CommandPlan]
		CommandArgs               []string
		CommandTimeout            algebraic.Option[algebraic.Duration]
		NodeExecution             algebraic.Option[execution.LaunchProfile]
		ExecutionOverride         algebraic.Option[execution.LaunchProfile]
		Stdin                     io.Reader
		Stdout, Stderr            io.Writer
		RequestTTY                RequestTTYMode
		ForwardAgent              algebraic.Option[option.ForwardAgentSpec]
		IdentityAgent             algebraic.Option[option.IdentityAgentSpec]
		ExplicitForwardAgent      bool
		Risk                      algebraic.Option[security.RiskLevel]
		Approval                  algebraic.Option[gate.ApprovalSubmission]
		OperationStream           *events.OperationStream
	}
	// InteractiveSSHRequest 描述交互式远端 SSH Shell 会话请求。
	InteractiveSSHRequest struct {
		Target               ucinv.ResolvedTarget
		TargetSpec, Term     string
		CLIOptions           option.OptionLayer
		AllowDNSResolve      bool // 可选：允许经 ports.DNSResolverPort 执行网络 DNS 解析（零值 false）
		AllowAdHocRules      bool // 可选：正向失败关闭开关，允许 CLI 末跳 AdHoc 命中顶层只读 adhoc_rules（零值 false，ADR-021 R-B4）
		ExplicitOrigin       algebraic.Option[option.OriginKind]
		ExplicitAuth         inventory.AuthMethod
		Stdin                io.Reader
		Stdout, Stderr       io.Writer
		RequestTTY           RequestTTYMode
		EscapeChar           algebraic.Option[option.EscapeCharSpec]
		EscapeHelpText       string
		ForwardAgent         algebraic.Option[option.ForwardAgentSpec]
		IdentityAgent        algebraic.Option[option.IdentityAgentSpec]
		ExplicitForwardAgent bool
		PrivilegePolicy      algebraic.Option[inventory.PrivilegePolicy]
		PrivilegeTargetUser  algebraic.Option[option.Username]
		PasswordRef          algebraic.Option[secret.Ref]
		PromptMode           ports.PrivilegePromptMode
		PrivilegeTimeout     algebraic.Option[algebraic.Duration]
		Risk                 algebraic.Option[security.RiskLevel]
		Approval             algebraic.Option[gate.ApprovalSubmission]
		OperationStream      *events.OperationStream
	}
	// ExplicitSSHSessionRequest 描述显式 CLI ssh 边界下结合 EffectivePolicy 执行命令、子系统（-s）、持久化 remote_command 或交互式 Shell 的请求。
	// 必须显式设置 ExplicitCLI=true（零值严格失败关闭），确保非 CLI 路径绝不隐式触发持久化 remote_command。
	ExplicitSSHSessionRequest struct {
		ExplicitCLI                 bool
		Target                      ucinv.ResolvedTarget
		TargetSpec, Command, Term   string
		Subsystem                   string
		CLIOptions                  option.OptionLayer
		AllowDNSResolve             bool // 可选：允许经 ports.DNSResolverPort 执行网络 DNS 解析（零值 false）
		AllowAdHocRules             bool // 可选：正向失败关闭开关，允许 CLI 末跳 AdHoc 命中顶层只读 adhoc_rules（零值 false，ADR-021 R-B4）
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
		ExecutePostAuthLocalCommand bool         // 可选：在 SSH 认证与建连成功后、打开会话通道/OnStarted 前受控执行 LocalCommand
		OnStarted                   func() error // 可选：远端通道与命令启动成功后、阻塞等待退出前回调（用于跨进程后台脱离等时序编排）
		PrivilegePolicy             algebraic.Option[inventory.PrivilegePolicy]
		PrivilegeTargetUser         algebraic.Option[option.Username]
		PasswordRef                 algebraic.Option[secret.Ref]
		PromptMode                  ports.PrivilegePromptMode
		PrivilegeTimeout            algebraic.Option[algebraic.Duration]
		Risk                        algebraic.Option[security.RiskLevel]
		Approval                    algebraic.Option[gate.ApprovalSubmission]
		OperationStream             *events.OperationStream
	}
)
