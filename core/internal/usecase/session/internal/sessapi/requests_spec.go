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

// ServiceConfig 定义会话执行用例服务 Service 的显式出站依赖配置。
type ServiceConfig struct {
	Gate                        gate.Authorizer                            // 必填：能力门控授权器（ADR-008：严禁 nil）
	Pool                        *pool.Pool                                 // 必填：双通道纯内存 Actor 连接池（ADR-009）
	Clock                       ports.Clock                                // 必填：时钟端口（事件时间戳、ControlPersist 与耗时统计）
	DefaultExecution            algebraic.Option[execution.LaunchProfile]  // 可选：全局默认执行启动配置（6 级执行继承链 Global 层）
	Env                         ports.EnvPort                              // 可选：只读环境变量与本机身份端口
	Process                     ports.ProcessPort                          // 可选：本机零 Shell 受控子进程端口（ADR-019 C2 LocalCommand）
	Terminal                    ports.TerminalPort                         // 可选：本机原始终端端口
	Escalator                   ports.PrivilegeEscalationPort              // 可选：远端提权（sudo/su/doas）端口
	Vault                       ports.SecretVault                          // 可选：全作用域凭据库端口
	Interaction                 ports.InteractionPort                      // 可选：人工交互端口
	ShellProbe                  ports.ShellProbePort                       // 可选：2 阶段远端 Shell 探测端口
	Forwarder                   ports.ForwarderPort                        // 可选：-L/-R/-D/StreamLocal/TUN 唯一受管转发端口（ADR-019 A1）
	TUNDevice                   ports.TUNDevicePort                        // 渐进兼容保留字段：所有 TUN 隧道已统一经 Forwarder 路由（零直通旁路）
	MuxSocket                   ports.MuxSocketPort                        // 可选：ControlMaster AF_UNIX 控制面端口
	DiagnosticSink              ports.DiagnosticSink                       // 可选：面向 -v/-vv/-vvv 的轻量脱敏诊断通道（严禁持锁调用）
	DisallowForwardAgent        bool                                       // 可选：物理禁止 SSH Agent 转发（零值 false；MCP/受限视图置 true）
	DisallowNativeMux           bool                                       // 可选：禁止经本 Service 启动的 ControlMaster 受理入站原生 OpenSSH Mux 请求（MCP 视图置 true）
	ForcedMuxForwardBindOptions algebraic.Option[ports.ForwardBindOptions] // 可选：强制覆写单实例 ControlMaster 的 ForwardBindOptions 上限（MCP 视图锁 GatewayPortsNo + StreamLocalBindUnlink=false）
}

// ExecRequest 描述单次远端命令执行用例的强类型输入。
type ExecRequest struct {
	Plan                 plan.SealedConnectionPlan
	Command              execution.CommandPlan
	NodeExecution        algebraic.Option[execution.LaunchProfile] // 可选节点默认启动配置（6 级执行继承链 Node 层）
	ExecutionOverride    algebraic.Option[execution.LaunchProfile] // 可选显式 CLI/步骤启动配置覆盖（6 级执行继承链最高层）
	NodeID, Term         string
	Stdin                io.Reader
	Stdout, Stderr       io.Writer
	RequestTTY           RequestTTYMode
	ForwardAgent         algebraic.Option[option.ForwardAgentSpec]
	IdentityAgent        algebraic.Option[option.IdentityAgentSpec]
	ExplicitForwardAgent bool
	Risk                 algebraic.Option[security.RiskLevel]
	Approval             algebraic.Option[gate.ApprovalSubmission]
	OperationStream      *events.OperationStream
}

// InteractiveRequest 描述交互式远端 Shell 会话用例的强类型输入。
// 可选提权字段保持零值向后兼容：未设置 PrivilegePolicy（或为 PrivilegePolicyNone）时走非提权路径。
type InteractiveRequest struct {
	Plan                 plan.SealedConnectionPlan
	NodeID, Term         string
	Stdin                io.Reader
	Stdout, Stderr       io.Writer
	RequestTTY           RequestTTYMode
	EscapeChar           algebraic.Option[option.EscapeCharSpec]
	EscapeHelpText       string // 可选：CLI 边界预渲染的本地化 ~? 帮助文本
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

// PrivilegeExecRequest 描述远端提权执行（sudo/su/doas 及节点持久化 PrivilegePolicy）用例的强类型输入
// （ADR-008 / ADR-011 / ADR-018 / M1-T4）。
// 支持两种入口：
//   - 直接传入具体三态 PrivilegeRequest（优先生效）；
//   - Privilege 留零值并传入 Policy（Node.privilege，支持 none/sudo/su/doas/auto + NonInteractive + su/doas PromptPattern）与 Command。
//
// 提权口令严禁以明文字节传递，仅允许经 Vault PasswordRef 或交互 PromptMode 在同步闭包内借用传递。
type PrivilegeExecRequest struct {
	Plan                  plan.SealedConnectionPlan
	Privilege             ports.PrivilegeRequest
	Policy                algebraic.Option[inventory.PrivilegePolicy]
	Command               algebraic.Option[execution.CommandPlan]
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
	OnStarted             func() error
	RequestTTY            RequestTTYMode
	EscapeChar            algebraic.Option[option.EscapeCharSpec] // 可选：Raw-TTY 提权单命令转义字符策略（None 时默认 ~）
	EscapeHelpText        string                                  // 可选：CLI 边界经 internal/i18n 预渲染的本地化 ~? 帮助文本
	Risk                  algebraic.Option[security.RiskLevel]
	Approval              algebraic.Option[gate.ApprovalSubmission]
	OperationStream       *events.OperationStream
}

// ProbeShellRequest 描述远端 2 阶段默认 Shell 方言与解释器探测用例的强类型输入（P3-T2）。
type ProbeShellRequest struct {
	Plan            plan.SealedConnectionPlan
	NodeID          string
	Timeout         algebraic.Option[algebraic.Duration]
	Risk            algebraic.Option[security.RiskLevel]
	Approval        algebraic.Option[gate.ApprovalSubmission]
	OperationStream *events.OperationStream
}

// OpenPTYRequest 描述在连接池世代 SlotMap 上创建跨请求持久 PTY 会话的强类型输入（ADR-009 / P3-T2）。
type OpenPTYRequest struct {
	Plan            plan.SealedConnectionPlan
	NodeID, Term    string
	Size            algebraic.Option[ports.TerminalSize]
	MaxBufferBytes  int
	Risk            algebraic.Option[security.RiskLevel]
	Approval        algebraic.Option[gate.ApprovalSubmission]
	OperationStream *events.OperationStream
}

// PTYReadRequest 描述从指定世代 PTY 句柄读取缓冲输出的请求参数。
type PTYReadRequest struct {
	Handle   plan.ManagedHandle[plan.KindPTY]
	MaxBytes int  // 0 默认 64 KiB
	Wait     bool // true 时事件驱动等待新输出、EOF 或取消/吊销
}

// StartForwardRequest 描述启动 SSH 端口转发（-L/-R/-D）、StreamLocal（TCP↔Unix 双向/混合）或 TUN 隧道的强类型输入（P3-T2）。
type StartForwardRequest struct {
	Plan            plan.SealedConnectionPlan
	Spec            ports.ForwardSpec
	BindOptions     algebraic.Option[ports.ForwardBindOptions]
	NodeID          string
	Risk            algebraic.Option[security.RiskLevel]
	Approval        algebraic.Option[gate.ApprovalSubmission]
	OperationStream *events.OperationStream
}

// ControlMasterRequest 描述启动或附着 ControlMaster（-M / ControlPersist）的强类型输入（P3-T2 / ADR-019 v2.2 S3-Q1）。
// 所有多路复用门控严格从 Plan 末跳的 ControlPolicy.EffectiveMaster() / EffectivePersist() 与单实例策略投影求值。
type ControlMasterRequest struct {
	Plan                 plan.SealedConnectionPlan
	NodeID               string
	Policy               algebraic.Option[option.EffectivePolicy]
	ForwardAgent         algebraic.Option[option.ForwardAgentSpec]
	IdentityAgent        algebraic.Option[option.IdentityAgentSpec]
	ExplicitForwardAgent bool
	ForwardBindOptions   algebraic.Option[ports.ForwardBindOptions]
	Risk                 algebraic.Option[security.RiskLevel]
	Approval             algebraic.Option[gate.ApprovalSubmission]
	OperationStream      *events.OperationStream
}

// MuxRequest 描述面向 ControlMaster 套接字执行探测（ProbeMux）、只读观测（QueryMuxConnInfo/QueryMuxChannels）、
// stdio 透传（WithMuxProxy/RunMuxProxy）或共享连接复用（WithMuxConn）的通用强类型输入。
type MuxRequest struct {
	Plan            plan.SealedConnectionPlan
	NodeID          string
	SocketPath      algebraic.Option[pathalg.LocalSourcePath]
	ForwardAgent    algebraic.Option[inventory.AgentSpec] // 可选：WithMuxConn 复用兼容性核验所请求的 Agent 转发目标
	Risk            algebraic.Option[security.RiskLevel]
	Approval        algebraic.Option[gate.ApprovalSubmission]
	OperationStream *events.OperationStream
}

// MuxControlRequest 描述向 ControlMaster 发送 `-O` 控制动作（check/forward/cancel/exit/stop/conninfo/channels）的强类型输入。
// 渐进兼容：单条转发可经 Forward 传入，批量多条转发经 Forwards 传入（二者互斥，不可同时非空）。
type MuxControlRequest struct {
	Target               MuxRequest
	Action               ports.MuxControlAction
	Forward              algebraic.Option[ports.ForwardSpec]
	Forwards             []ports.ForwardSpec
	ExitOnForwardFailure bool
}

// ActivateSSHForwardsRequest 描述显式 CLI ssh 路径下按 EffectivePolicy 门控激活持久化转发与 TUN 的输入。
// 必须显式设置 ExplicitCLI=true（零值严格失败关闭），确保 ProbeShell/MCP/SFTP 等非 CLI 路径绝不隐式触发。
type ActivateSSHForwardsRequest struct {
	ExplicitCLI bool
	Plan        plan.SealedConnectionPlan
	Policy      option.EffectivePolicy
	NodeID      string
	Risk        algebraic.Option[security.RiskLevel]
	Approval    algebraic.Option[gate.ApprovalSubmission]
}

// ExplicitSSHSessionRequest 描述显式 CLI ssh 路径下结合 EffectivePolicy 执行远端会话、子系统（-s）或持久化 remote_command 的输入。
// 必须显式设置 ExplicitCLI=true（零值严格失败关闭），确保 ProbeShell/MCP/SFTP 等非 CLI 路径绝不隐式触发 remote_command。
type ExplicitSSHSessionRequest struct {
	ExplicitCLI                 bool
	Plan                        plan.SealedConnectionPlan
	Policy                      option.EffectivePolicy
	ExplicitCommand             algebraic.Option[execution.CommandPlan]
	Subsystem                   string // 可选：SessionType=subsystem 时的显式子系统名称（为空时回退提取命令参数或 RemoteCommand）
	NodeExecution               algebraic.Option[execution.LaunchProfile]
	ExecutionOverride           algebraic.Option[execution.LaunchProfile]
	NodeID, Term                string
	Stdin                       io.Reader
	Stdout, Stderr              io.Writer
	RequestTTY                  RequestTTYMode
	EscapeHelpText              string       // 可选：CLI 边界经 internal/i18n 预渲染的本地化 ~? 帮助文本
	ExplicitForwardAgent        bool         // 可选：调用方是否在 CLI 显式请求开启 ForwardAgent（区分配置继承与显式请求）
	ExecutePostAuthLocalCommand bool         // 可选：在 SSH 认证与建连成功后、打开会话通道/OnStarted 前受控执行 LocalCommand
	OnStarted                   func() error // 可选：远端通道与命令启动成功后、阻塞等待退出前回调（用于脱离时序编排）
	PrivilegePolicy             algebraic.Option[inventory.PrivilegePolicy]
	PrivilegeTargetUser         algebraic.Option[option.Username]
	PasswordRef                 algebraic.Option[secret.Ref]
	PromptMode                  ports.PrivilegePromptMode
	PrivilegeTimeout            algebraic.Option[algebraic.Duration]
	Risk                        algebraic.Option[security.RiskLevel]
	Approval                    algebraic.Option[gate.ApprovalSubmission]
	OperationStream             *events.OperationStream
}

// StdioForwardRequest 描述 OpenSSH `-W host:port` 标准输入输出隧道转发用例的强类型输入（ADR-019 A3）。
// TargetTemplate 在目标解析完成后按目标跳板展开 %h/%p 并经 netaddr.ParseHostPort 强校验。
type StdioForwardRequest struct {
	Plan            plan.SealedConnectionPlan
	TargetTemplate  string
	NodeID          string
	Stdin           io.Reader
	Stdout          io.Writer
	Risk            algebraic.Option[security.RiskLevel]
	Approval        algebraic.Option[gate.ApprovalSubmission]
	OperationStream *events.OperationStream
}

// SubsystemRequest 描述经 RFC 4254 subsystem 请求启动远端 SSH 子系统（-s / SessionType=subsystem）的强类型输入（ADR-019 C1）。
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
	Approval             algebraic.Option[gate.ApprovalSubmission]
	OperationStream      *events.OperationStream
}

// LocalCommandRequest 描述显式 CLI ssh 路径下受控零 Shell 执行 LocalCommand 的强类型输入（ADR-019 C2）：
// 必须显式设置 ExplicitCLI=true（零值失败关闭），并满足 Policy.PermitLocalCommand()==true 且 Policy.LocalCommand().IsSome()。
type LocalCommandRequest struct {
	ExplicitCLI     bool
	Plan            plan.SealedConnectionPlan
	Policy          option.EffectivePolicy
	NodeID          string
	TunnelDevice    string                                        // 可选：已建立的本地 TUN 网卡名；无 TUN 时为空或 "NONE"
	OnAuthorized    func(authCtx context.Context) (string, error) // 可选：在 outer gate 获批后、阶段 2 展开前执行的连建/TUN 回调（如 pool.WithLease），返回实得 TUN 设备名
	ResolveExecPath func(name string) (string, error)             // 可选：当 argv[0] 非绝对路径时用于阶段 1 冻结绝对可执行路径（防 PATH TOCTOU）
	Timeout         algebraic.Option[algebraic.Duration]          // 可选：本机子进程超时
	MaxOutputBytes  algebraic.Option[uint64]                      // 可选：本机子进程输出截断上限（默认 1 MiB）
	Risk            algebraic.Option[security.RiskLevel]
	Approval        algebraic.Option[gate.ApprovalSubmission]
	OperationStream *events.OperationStream
}

// LocalShellCommandRequest 描述显式 CLI/sftpshell 边界下受门控本机零 Shell 命令执行（!/lexec）的强类型输入（ADR-020）。
// 必须显式设置 ExplicitCLI=true（零值严格失败关闭），且要求 ServiceConfig.Process != nil（MCP 物理置 nil 阻断）。
type LocalShellCommandRequest struct {
	ExplicitCLI     bool
	Command         string                               // 原始命令行（经词法分词并拒绝未加引号 Shell 元字符）
	WorkDir         algebraic.Option[pathalg.LocalDir]   // 可选：工作目录（如 sftpshell 当前 lpwd）
	NodeID          string                               // 可选：审计关联标识（空时默认 "local"）
	ResolveExecPath func(name string) (string, error)    // 可选：将非绝对 argv[0] 冻结为绝对可执行路径（防 PATH TOCTOU）
	Timeout         algebraic.Option[algebraic.Duration] // 可选：本机子进程超时
	MaxOutputBytes  algebraic.Option[uint64]             // 可选：本机子进程输出截断上限（默认 1 MiB）
	Risk            algebraic.Option[security.RiskLevel] // 可选：附加风险等级（恒经 RiskDangerous.Join 抬升）
	Approval        algebraic.Option[gate.ApprovalSubmission]
	OperationStream *events.OperationStream
}

// RemoteSpillSpec 描述命令输出超阈值时的同租约远端原子落盘规格（ADR-020 v1.2）；
// 零值或 Enabled==false 表示不启用远端落盘。
type RemoteSpillSpec struct {
	Enabled        bool   // 是否启用远端 ~/.cache/xops-mcp 原子落盘
	MaxInlineBytes uint64 // 内联阈值（输出超过该字节数时触发后置落盘；0 默认 16 KiB）
	MaxSpillBytes  uint64 // 单次远端落盘字节硬上限（0 默认 10 MiB，上限 10 MiB）
	ArtifactID     string // 可选：调用方显式指定的确定性制品标识（空时确定性派生，严禁门控前抽熵）
}

// RemoteSpillResult 描述同租约远端落盘结果；任何后置落盘 I/O 失败均记录于非致命 SpillError，绝不丢弃 ExecutionOutcome。
type RemoteSpillResult struct {
	ArtifactID string
	SpillPath  algebraic.Option[pathalg.RemotePath]
	Spilled    bool
	SpillBytes uint64
	SpillError error
}

// ExecSpillResult 聚合单次远端命令（含提权）的执行结果与同租约远端落盘结果。
type ExecSpillResult struct {
	Outcome execution.ExecutionOutcome
	Spill   RemoteSpillResult
}
