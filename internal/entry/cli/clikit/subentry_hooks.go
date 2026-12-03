package clikit

import (
	"context"
	"io"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/mcpcmd"
)

// TUIStartRequest 描述通过回调启动 Bubble Tea v2 终端工作台的强类型参数。
type TUIStartRequest struct {
	InitOptions     EngineInitOptions
	Locale          domi18n.Locale
	InitialNode     string
	RefreshInterval algebraic.Option[algebraic.Duration]
	NoAltScreen     bool
	Stdin           io.Reader
	Stdout          io.Writer
	Stderr          io.Writer
}

// TUIRunner 为由组合根注入的交互式 TUI 子入口启动回调。
type TUIRunner func(ctx context.Context, req TUIStartRequest) error

// SFTPShellStartRequest 描述通过回调启动交互式 SFTP Shell 的强类型参数。
type SFTPShellStartRequest struct {
	InitOptions    EngineInitOptions
	Locale         domi18n.Locale
	TargetSpec     string
	CLIOptions     option.OptionLayer
	InitialDir     string
	Privilege      engine.TransferPrivilegeOptions
	SFTPServerPath algebraic.Option[pathalg.RemotePath]
	NoHistory      bool
	NoProgress     bool
	Stdin          io.Reader
	Stdout         io.Writer
	Stderr         io.Writer
}

// SFTPShellRunner 为由组合根注入的交互式 SFTP Shell 子入口启动回调。
type SFTPShellRunner func(ctx context.Context, req SFTPShellStartRequest) error

// MCPStartRequest 描述通过回调启动 MCP 服务器（stdio / Streamable HTTP）的强类型参数。
// Overrides 仅记录用户在命令行显式传入的覆盖项，供组合根按「CLI > config.yaml mcp > 默认值」
// 经 mcpcmd.ResolveLaunchOptions 无损合并；其余标量字段保留向后兼容的便捷默认值视图。
type MCPStartRequest struct {
	InitOptions          EngineInitOptions
	Locale               domi18n.Locale
	Transport            string // "stdio" | "http"（便捷默认视图；权威合并请用 Overrides）
	ListenAddr           string
	PublicURL            string
	TokenRef             algebraic.Option[secret.Ref]
	TokenFile            string
	TokenEnv             string
	TransferRoot         algebraic.Option[pathalg.LocalDir]
	ArtifactRoot         algebraic.Option[pathalg.LocalDir]
	AllowNonLoopbackHTTP bool
	HTTPAllowedOrigins   []string
	HTTPAllowedHosts     []string
	// Overrides 仅承载命令行显式指定的 MCP 参数（未指定维度为 None/Set=false），供组合根与 config.yaml 精确合并。
	Overrides mcpcmd.LaunchOptions
	Stdin     io.Reader
	Stdout    io.Writer
	Stderr    io.Writer
}

// MCPRunner 为由组合根注入的 MCP 服务子入口启动回调。
type MCPRunner func(ctx context.Context, req MCPStartRequest) error

// MuxDaemonStartRequest 描述通过回调启动 ControlMaster/ControlPersist 后台守护进程的强类型参数。
type MuxDaemonStartRequest struct {
	InitOptions EngineInitOptions
	Locale      domi18n.Locale
	TargetSpec  string
	CLIOptions  option.OptionLayer
	Forwards    []engine.ForwardSpec
	SocketPath  algebraic.Option[pathalg.LocalSourcePath]
	Stdout      io.Writer
	Stderr      io.Writer

	// 以下为 ADR-019 D1 渐进新增可选字段（零值兼容既有 cmd/xops 接线）：
	// Stdin 为交互脱离模式下透传给子进程引擎的真实终端标准输入（可为 nil）。
	Stdin io.Reader
	// DetachedHandshakeSocket 为 `xops mux daemon --detached-handshake <sock>` 传入的一次性 AF_UNIX 握手套接字路径。
	DetachedHandshakeSocket string
	// CommandArgs 为 `xops ssh -f host cmd` 指定的后台远端命令参数切片。
	CommandArgs []string
	// Subsystem 为 `xops ssh -f -s host subsystem` 指定的后台远端子系统名称。
	Subsystem string
	// NoCommand 表示 `-N` 无命令常驻转发/主控模式。
	NoCommand bool
	// ExplicitForwardAgent 表示 CLI 显式请求开启 ForwardAgent（如 -A 或 -o ForwardAgent=...）。
	ExplicitForwardAgent bool
}

// MuxDaemonRunner 为由组合根注入的多路复用守护进程子入口启动回调。
type MuxDaemonRunner func(ctx context.Context, req MuxDaemonStartRequest) error

// DetachedMuxSpawnRequest 描述 CLI 父进程经一次性 0600 AF_UNIX 握手套接字派生脱离后台 muxdaemon 的纯非机密请求（ADR-019 D1）。
// 严禁包含任何明文凭据或 Bearer Token。
type DetachedMuxSpawnRequest struct {
	InitOptions          EngineInitOptions
	Locale               domi18n.Locale
	TargetSpec           string
	CLIOptions           option.OptionLayer
	Forwards             []engine.ForwardSpec
	SocketPath           algebraic.Option[pathalg.LocalSourcePath]
	CommandArgs          []string
	Subsystem            string
	NoCommand            bool
	MasterOnly           bool // true 表示仅限显式 CLI ssh 的 ControlMaster=auto+ControlPersist 自动后台拉起
	ExplicitForwardAgent bool
	BatchMode            bool  // 来自 CLI/策略的 BatchMode 提示；组合根在离线 Vault 锁态下强制走交互脱离
	VerboseLevel         uint8 // -v/-vv/-vvv 诊断详细度（0..3，0 表示未开启）
	Stdin                io.Reader
	Stdout               io.Writer
	Stderr               io.Writer
}

// DetachedMuxForwardResult 描述后台 muxdaemon 就绪回执中单条受管转发的绑定摘要。
type DetachedMuxForwardResult struct {
	Direction  engine.ForwardDirection
	BindAddr   string
	TargetAddr string
}

// DetachedMuxSpawnResult 描述后台 muxdaemon 完成认证、监听、LocalCommand 与脱离后回传的只读就绪回执。
type DetachedMuxSpawnResult struct {
	PID            uint32
	SocketPath     string
	ReusedExisting bool
	Forwards       []DetachedMuxForwardResult
}

// DetachedMuxSpawner 为由组合根注入的跨进程后台 muxdaemon 派生回调（底层经 internal/host/sys 实现）。
type DetachedMuxSpawner func(ctx context.Context, req DetachedMuxSpawnRequest) (DetachedMuxSpawnResult, error)

// AuditQueryRequest 描述向宿主只读审计查询钩子发起过滤检索的强类型请求。
type AuditQueryRequest struct {
	Limit       int
	Tail        bool
	Phase       string
	Outcome     string
	OperationID algebraic.Option[security.OperationID]
	TraceID     algebraic.Option[security.TraceID]
	NodeID      string
}

// AuditRecordView 描述单条脱敏审计日志记录的规范 JSON/v2 只读视图（零裸 time.Duration、零 SecretBox）。
type AuditRecordView struct {
	ProcessID   string                               `json:"process_id"`
	TraceID     security.TraceID                     `json:"trace_id"`
	OperationID security.OperationID                 `json:"operation_id"`
	Phase       string                               `json:"phase"`
	Outcome     string                               `json:"outcome"`
	Risk        security.RiskLevel                   `json:"risk"`
	Decision    security.DecisionKind                `json:"decision"`
	Capability  security.CapabilityKind              `json:"capability"`
	Tool        string                               `json:"tool"`
	Action      string                               `json:"action"`
	NodeID      string                               `json:"node_id,omitzero"`
	Timestamp   time.Time                            `json:"timestamp"`
	Duration    algebraic.Option[algebraic.Duration] `json:"duration,omitzero"`
	ErrorCode   string                               `json:"error_code,omitzero"`
	Reason      string                               `json:"reason,omitzero"`
}

// AuditQueryResult 封装宿主审计日志只读查询钩子的分页与截断统计结果。
type AuditQueryResult struct {
	TotalMatched int               `json:"total_matched"`
	Truncated    bool              `json:"truncated,omitzero"`
	Entries      []AuditRecordView `json:"entries"`
}

// AuditLogReader 为由组合根注入的本地审计日志只读查询钩子（底层经 ScopedRootFS 读取 audit.jsonl）。
type AuditLogReader func(ctx context.Context, req AuditQueryRequest) (AuditQueryResult, error)

// OperatorFileReader 为由组合根注入的受控操作员只读文件钩子（底层经 OperatorReadFS 读取并限流）。
type OperatorFileReader func(ctx context.Context, path pathalg.LocalSourcePath, policy pathalg.SymlinkPolicy, maxBytes int64) ([]byte, error)

// WorkDirResolver 为由组合根注入的当前工作目录解析钩子，避免入口层直接调用 os.Getwd。
type WorkDirResolver func() (pathalg.LocalDir, error)

// HomeDirResolver 为由组合根注入的用户主目录解析钩子（经受控 EnvPort 解析），避免入口层直接调用 os.UserHomeDir。
type HomeDirResolver func() (pathalg.LocalDir, error)

// SubEntryHooks 汇总由组合根显式注入的可选子入口启动器与宿主只读钩子（nil 一律失败关闭）。
type SubEntryHooks struct {
	RunTUI           TUIRunner
	RunSFTPShell     SFTPShellRunner
	RunMCP           MCPRunner
	RunMuxDaemon     MuxDaemonRunner
	SpawnDetachedMux DetachedMuxSpawner
	ReadAuditLog     AuditLogReader
	ReadOperatorFile OperatorFileReader
	ResolveWorkDir   WorkDirResolver
	ResolveHomeDir   HomeDirResolver
	StdinIsTTY       func() bool
	StderrIsTTY      func() bool
}
