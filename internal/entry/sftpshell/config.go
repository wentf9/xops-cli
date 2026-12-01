package sftpshell

import (
	"context"
	"io"
	"io/fs"
	"strings"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const (
	defaultPrompt       = "sftp> "
	defaultStreamBuffer = 64
	defaultMaxReadBytes = 4 << 20
	maxLineBytes        = 1 << 20
)

// 本包导出的不可变结构化哨兵错误，供组合根 cmd/xops、entry/cli 与测试通过 errors.Is 精确区分故障类别。
var (
	ErrNilContext      = i18n.Sentinel(i18n.KeySFTPNilContext)
	ErrInvalidConfig   = i18n.Sentinel(i18n.KeySFTPInvalidConfig)
	ErrNotInitialized  = i18n.Sentinel(i18n.KeySFTPNotInitialized)
	ErrCommandCanceled = i18n.Sentinel(i18n.KeySFTPCommandCanceled)
	ErrSyntax          = i18n.Sentinel(i18n.KeySFTPSyntax)
)

// TransferClient 定义交互式 SFTP Shell 消费 core/engine 门面所需的最小强类型契约（由 *engine.Engine 原生实现）。
type TransferClient interface {
	ResolveTarget(ctx context.Context, req engine.ResolveTargetRequest) (engine.ResolvedTarget, error)
	NewOperationStream(ctx context.Context, buffer int) (*events.OperationStream, error)
	SCPUpload(ctx context.Context, req engine.SCPUploadRequest) (engine.SCPUploadResult, error)
	SCPDownload(ctx context.Context, req engine.SCPDownloadRequest) (engine.SCPDownloadResult, error)
	ReadRemoteFile(ctx context.Context, req engine.RemoteFileReadRequest) (engine.ReadFileResult, error)
	WriteRemoteFile(ctx context.Context, req engine.RemoteFileWriteRequest) (engine.WriteFileResult, error)
	StatRemoteFile(ctx context.Context, req engine.RemoteStatRequest) (engine.RemoteFileStat, error)
	RenameRemoteFile(ctx context.Context, req engine.RemoteRenameRequest) error
	ListRemoteDir(ctx context.Context, req engine.RemotePathOpRequest) (engine.ListDirResult, error)
	MkdirRemoteAll(ctx context.Context, req engine.RemotePathOpRequest) error
	RemoveRemoteFile(ctx context.Context, req engine.RemotePathOpRequest) error
	RemoveRemoteDir(ctx context.Context, req engine.RemotePathOpRequest) error
	ChmodRemote(ctx context.Context, req engine.RemotePathOpRequest) error
	ChtimesRemote(ctx context.Context, req engine.RemotePathOpRequest) error
	RealPathRemote(ctx context.Context, req engine.RemotePathOpRequest) (pathalg.RemotePath, error)
	ReadLinkRemote(ctx context.Context, req engine.RemotePathOpRequest) (string, error)
}

// ExtendedShellClient 为交互式 SFTP Shell 提供可选扩展引擎能力（远端 cp、受门控本地写、本机零 Shell 命令与远端 shell/exec）；
// 通过具名可选接口保持既有 TransferClient 测试桩零破坏，由 *engine.Engine 原生实现。
type ExtendedShellClient interface {
	CopyRemoteFile(ctx context.Context, req engine.CopyRemoteFileRequest) (engine.CopyRemoteFileResult, error)
	LocalFsOp(ctx context.Context, req engine.LocalFsOpRequest) (engine.LocalFsOpResult, error)
	ExecLocalCommandInShell(ctx context.Context, req engine.LocalShellCommandRequest) (engine.ProcessResult, error)
	InteractiveSSH(ctx context.Context, req engine.InteractiveSSHRequest) (execution.ExecutionOutcome, error)
	Exec(ctx context.Context, req engine.ExecRequest) (execution.ExecutionOutcome, error)
	ExecPrivileged(ctx context.Context, req engine.PrivilegeExecRequest) (execution.ExecutionOutcome, error)
}

// 编译期契约断言：确保 *engine.Engine 同时满足基础 TransferClient 与扩展 ExtendedShellClient。
var (
	_ TransferClient      = (*engine.Engine)(nil)
	_ ExtendedShellClient = (*engine.Engine)(nil)
)

// RawTermHandle 为单次交互式行编辑提供作用域内裸终端读写与窗口尺寸查询；
// 退出 WithRaw 作用域后立即失效，严禁跨行缓存或逃逸至并发协程。
type RawTermHandle interface {
	io.Reader
	io.Writer
	Size() (cols, rows int, ok bool)
	ResizeEvents() <-chan struct{}
}

// RawTerminal 由组合根 cmd/xops 包装 ports.TerminalPort.WithRawTerminal 注入。
// 严格契约：WithRaw 每次仅包裹单行 lineedit.ReadLine，必须在派发任意命令前退出 raw 模式恢复 cooked 终端！
type RawTerminal interface {
	IsTTY() bool
	//xops:syncclosure
	//xops:borrowed
	WithRaw(ctx context.Context, fn func(term RawTermHandle) error) error
}

// HistoryStore 由组合根基于 ScopedRootFS + 旁路锁 + 0600 AtomicReplace 注入，用于 500 行命令历史持久化。
type HistoryStore interface {
	Load(ctx context.Context) ([]string, error)
	Save(ctx context.Context, lines []string) error
}

// OverwriteConfirmFunc 为覆写目标前提供可选确认回调（nil 时交互 TTY 走 cooked 提示确认，非交互模式失败关闭）。
type OverwriteConfirmFunc func(ctx context.Context, target string) (bool, error)

// LocalDirEntry 描述本机目录列举条目，供 lls 与本地补全/glob 格式化输出（0 core/osfs 与 0 core/ports 依赖）。
type LocalDirEntry struct {
	Name    string
	IsDir   bool
	Size    int64
	Mode    fs.FileMode
	ModTime time.Time
}

// LocalFS 为 sftpshell 提供可选的本机目录只读探测与列举回调（由组合根注入安全适配器）。
// 当 LocalFS 为 nil 时，lpwd/lcd 仍基于纯 pathalg.LocalDir 代数正常工作，lls 返回明确的不支持提示。
type LocalFS interface {
	ReadDir(ctx context.Context, dir pathalg.LocalDir) ([]LocalDirEntry, error)
	IsDir(ctx context.Context, dir pathalg.LocalDir) (bool, error)
}

// Config 定义交互式 SFTP Shell 入口 Run 的全显式依赖注入配置（零全局状态、零隐式 OS 调用）。
type Config struct {
	// Engine 为核心引擎门面（必填，通常直接传入 *engine.Engine）。
	Engine TransferClient

	// Target 与 TargetSpec 必须二选一指定远端目标；指定 TargetSpec 时可附带 CLIOptions 覆写。
	Target     engine.ResolvedTarget
	TargetSpec string
	CLIOptions option.OptionLayer

	// Privilege 与 SFTPServerPath 透传至全部远端 SFTP 操作以及 shell/exec 子命令。
	Privilege      engine.TransferPrivilegeOptions
	SFTPServerPath algebraic.Option[pathalg.RemotePath]

	// Stdin、Stdout、Stderr 分别为交互命令输入、正常输出与错误输出流（Stdout 与 Stderr 必填）。
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer

	// RawTerminal 为可选裸终端作用域接口；当 RawTerminal != nil && RawTerminal.IsTTY() 时启用纯 Go 行编辑器。
	RawTerminal RawTerminal
	// StderrIsTTY 显式指示 Stderr 是否连接至交互终端（控制 progressui ANSI 进度条输出）。
	StderrIsTTY bool
	// HistoryStore 为可选持久化命令历史存储（500 行）；当 NoHistory 为 true 时跳过加载与保存。
	HistoryStore HistoryStore
	// NoHistory 为 true 时彻底禁用命令历史磁盘加载与落盘（对应 CLI --no-history）。
	NoHistory bool
	// BatchStopOnError 为 true 时，非 TTY 批量模式遇任意命令错误立即中止并返回错误（RawTerminal != nil && !IsTTY() 时自动启用）。
	BatchStopOnError bool
	// ConfirmOverwrite 为可选覆写确认钩子（用于自定义交互或单元测试）。
	ConfirmOverwrite OverwriteConfirmFunc

	// Prompt 指定固定交互提示符文本（空串默认使用动态清洗提示符 "sftp:<cwd>> "）。
	Prompt string
	// InitialRemoteDir 可选指定初始远端工作目录（None 时自动探测远端 RealPath(".")）。
	InitialRemoteDir algebraic.Option[pathalg.RemotePath]
	// InitialLocalDir 可选指定初始本机工作目录（None 时默认为 "."）。
	InitialLocalDir algebraic.Option[pathalg.LocalDir]
	// LocalFS 为可选本机目录查询回调（用于 lls、lcd 目录校验、本地补全与本地 glob/覆写检查）。
	LocalFS LocalFS

	// ScopedLocalOnly 为 true 时，将 InitialLocalDir（默认 "."）锁定为不可越出的本地沙箱根目录：
	// lcd/lls/put/get/lmkdir/lrm/lcp/lmv 均拒绝绝对本地路径与向上穿越 ".."，且始终锚定于该沙箱根目录。
	ScopedLocalOnly bool
	// SymlinkPolicy 控制传输软链策略（零值 pathalg.SymlinkReject 严格失败关闭）。
	SymlinkPolicy pathalg.SymlinkPolicy

	// InterruptCh 为可选单命令取消信号通道：收到信号时仅取消当前在途命令并恢复提示符，不退出整个 Shell。
	InterruptCh <-chan struct{}
	// CommandTimeout 可选为每条交互命令施加单次超时上限。
	CommandTimeout algebraic.Option[algebraic.Duration]
	// StreamBuffer 指定为 put/get 创建 OperationStream 时的缓冲容量（0 默认 64）。
	StreamBuffer int
	// ShowProgress 控制是否将传输进度输出到 Stderr（TTY 下走 progressui 单行 ANSI 进度条）。
	ShowProgress bool
	// Localizer 为可选双语延迟渲染器（nil 时由 NewShell 自动经纯内存 embed.FS 回退默认英文 Localizer）。
	Localizer *i18n.Localizer
}

// Run 校验配置并启动交互式 SFTP Shell 命令循环，直至用户执行 exit/quit、输入 EOF 或会话上下文取消。
func Run(ctx context.Context, cfg Config) error {
	if ctx == nil {
		return ErrNilContext
	}
	sh, err := NewShell(cfg)
	if err != nil {
		return err
	}
	return sh.Run(ctx)
}

func validateConfig(cfg Config) error {
	if cfg.Engine == nil {
		return i18n.EF(ErrInvalidConfig, i18n.KeySFTPConfigNilEngine)
	}
	if cfg.Stdout == nil || cfg.Stderr == nil {
		return i18n.EF(ErrInvalidConfig, i18n.KeySFTPConfigNilStdStreams)
	}
	hasTarget, hasSpec := !cfg.Target.IsZero(), strings.TrimSpace(cfg.TargetSpec) != ""
	if hasTarget == hasSpec {
		return i18n.EF(ErrInvalidConfig, i18n.KeySFTPConfigTargetXOR)
	}
	if hasTarget && (!cfg.Target.IsValid() || !cfg.CLIOptions.IsUnset()) {
		return i18n.EF(ErrInvalidConfig, i18n.KeySFTPConfigTargetConflict)
	}
	if err := cfg.CLIOptions.Validate(); err != nil {
		return i18n.WrapS(ErrInvalidConfig, err, i18n.KeySFTPConfigInvalidField, i18n.Str("field", "CLIOptions"))
	}
	return validateOptionalConfig(cfg)
}

func validateOptionalConfig(cfg Config) error {
	if r, ok := cfg.InitialRemoteDir.Get(); ok && !r.IsValid() {
		return i18n.EF(ErrInvalidConfig, i18n.KeySFTPConfigInvalidField, i18n.Str("field", "InitialRemoteDir"))
	}
	if l, ok := cfg.InitialLocalDir.Get(); ok && !l.IsValid() {
		return i18n.EF(ErrInvalidConfig, i18n.KeySFTPConfigInvalidField, i18n.Str("field", "InitialLocalDir"))
	}
	if sp, ok := cfg.SFTPServerPath.Get(); ok && !sp.IsValid() {
		return i18n.EF(ErrInvalidConfig, i18n.KeySFTPConfigInvalidField, i18n.Str("field", "SFTPServerPath"))
	}
	if !cfg.SymlinkPolicy.IsValid() {
		return i18n.EF(ErrInvalidConfig, i18n.KeySFTPConfigInvalidField, i18n.Str("field", "SymlinkPolicy"))
	}
	if cfg.ScopedLocalOnly && cfg.SymlinkPolicy == pathalg.SymlinkFollowOperatorSource {
		return i18n.EF(ErrInvalidConfig, i18n.KeySFTPConfigScopedSymlink)
	}
	if d, ok := cfg.CommandTimeout.Get(); ok && !d.IsPositive() {
		return i18n.EF(ErrInvalidConfig, i18n.KeySFTPConfigTimeoutPositive)
	}
	if cfg.StreamBuffer < 0 {
		return i18n.EF(ErrInvalidConfig, i18n.KeySFTPConfigStreamBufNeg)
	}
	if cfg.Localizer != nil && !cfg.Localizer.IsValid() {
		return i18n.EF(ErrInvalidConfig, i18n.KeySFTPConfigInvalidField, i18n.Str("field", "Localizer"))
	}
	return nil
}

// zeroVal 返回类型 T 的零值，用于在错误返回路径替代对跨包 //xops:opaque 类型的空复合字面量构造。
func zeroVal[T any]() (z T) { return z }
