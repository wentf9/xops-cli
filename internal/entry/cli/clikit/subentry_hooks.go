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
	InitOptions EngineInitOptions
	Locale      domi18n.Locale
	TargetSpec  string
	CLIOptions  option.OptionLayer
	InitialDir  string
	Stdin       io.Reader
	Stdout      io.Writer
	Stderr      io.Writer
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
}

// MuxDaemonRunner 为由组合根注入的多路复用守护进程子入口启动回调。
type MuxDaemonRunner func(ctx context.Context, req MuxDaemonStartRequest) error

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

// SubEntryHooks 汇总由组合根显式注入的可选子入口启动器与宿主只读钩子（nil 一律失败关闭）。
type SubEntryHooks struct {
	RunTUI           TUIRunner
	RunSFTPShell     SFTPShellRunner
	RunMCP           MCPRunner
	RunMuxDaemon     MuxDaemonRunner
	ReadAuditLog     AuditLogReader
	ReadOperatorFile OperatorFileReader
	ResolveWorkDir   WorkDirResolver
}
