package sftpshell

import (
	"context"
	"io"
	"io/fs"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/internal/entry/internal/xferpolicy"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/sftpparse"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

type DefaultOverwriteMode = xferpolicy.DefaultOverwriteMode

const (
	DefaultOverwriteAsk       = xferpolicy.DefaultOverwriteAsk
	DefaultOverwriteForce     = xferpolicy.DefaultOverwriteForce
	DefaultOverwriteNoClobber = xferpolicy.DefaultOverwriteNoClobber
)

const (
	defaultPrompt       = "sftp> "
	defaultStreamBuffer = 64
	defaultMaxReadBytes = 4 << 20
	maxLineBytes        = 1 << 20
)

var (
	ErrNilContext      = i18n.Sentinel(i18n.KeySFTPNilContext)
	ErrInvalidConfig   = i18n.Sentinel(i18n.KeySFTPInvalidConfig)
	ErrNotInitialized  = i18n.Sentinel(i18n.KeySFTPNotInitialized)
	ErrCommandCanceled = i18n.Sentinel(i18n.KeySFTPCommandCanceled)
	ErrSyntax          = i18n.Sentinel(i18n.KeySFTPSyntax)
	ErrDisconnected    = i18n.Sentinel(i18n.KeySFTPSessionDisconnected)
)

type SessionBackend interface {
	Close(ctx context.Context) error
	Disconnected() <-chan struct{}
	DisconnectErr() error
	NodeID() string
	Target() engine.ResolvedTarget
	TargetSummary() engine.SFTPSessionSummary
	IsPrivileged() bool
	NewOperationStream(ctx context.Context, buffer int) (*events.OperationStream, error)

	RealPath(ctx context.Context, path pathalg.RemotePath) (pathalg.RemotePath, error)
	Stat(ctx context.Context, path pathalg.RemotePath, followSymlinks bool) (engine.RemoteFileStat, error)
	StatVFS(ctx context.Context, path pathalg.RemotePath) (engine.RemoteStatVFS, error)
	ListDir(ctx context.Context, path pathalg.RemotePath) (engine.ListDirResult, error)
	ReadLink(ctx context.Context, path pathalg.RemotePath) (string, error)
	ReadFile(ctx context.Context, path pathalg.RemotePath, maxBytes int64) (engine.ReadFileResult, error)
	WriteFile(ctx context.Context, req engine.SFTPWriteFileRequest) (engine.WriteFileResult, error)
	MkdirAll(ctx context.Context, path pathalg.RemotePath, perm algebraic.Option[fs.FileMode]) error
	Remove(ctx context.Context, path pathalg.RemotePath) error
	RemoveDir(ctx context.Context, path pathalg.RemotePath) error
	RemoveTree(ctx context.Context, req engine.SFTPRemoveTreeRequest) (engine.RemoveTreeResult, error)
	RenameWithOptions(
		ctx context.Context,
		oldPath, newPath pathalg.RemotePath,
		noClobber bool,
		overwritePolicy engine.OverwritePolicy,
		overwritePrompt engine.OverwritePromptFunc,
	) (engine.RenameFileResult, error)
	CopyFile(ctx context.Context, req engine.SFTPCopyFileRequest) (engine.CopyRemoteFileResult, error)
	CopyTree(ctx context.Context, req engine.SFTPCopyTreeRequest) (engine.CopyTreeResult, error)
	Chmod(ctx context.Context, path pathalg.RemotePath, perm fs.FileMode) error
	Chtimes(ctx context.Context, path pathalg.RemotePath, atime, mtime time.Time) error
	Upload(ctx context.Context, req engine.SFTPUploadRequest) (engine.SCPUploadResult, error)
	Download(ctx context.Context, req engine.SFTPDownloadRequest) (engine.SCPDownloadResult, error)

	Exec(ctx context.Context, req engine.SFTPExecRequest) (execution.ExecutionOutcome, error)
	OpenShell(ctx context.Context, req engine.SFTPOpenShellRequest) (execution.ExecutionOutcome, error)

	LocalFsOp(ctx context.Context, req engine.LocalFsOpRequest) (engine.LocalFsOpResult, error)
	RunLocalShellCommand(ctx context.Context, req engine.InteractiveLocalShellCommandRequest) (execution.ExitStatus, error)
	RunInteractiveLocalShell(ctx context.Context, req engine.InteractiveLocalShellRequest) (execution.ExitStatus, error)
}

var _ SessionBackend = (*engine.SFTPSession)(nil)

type SessionOpener func(ctx context.Context, req engine.OpenSFTPSessionRequest) (SessionBackend, error)

type RawTermHandle interface {
	ReadContext(ctx context.Context, p []byte) (int, error)
	io.Writer
	Size() (cols, rows int, ok bool)
	ResizeEvents() <-chan struct{}
}

type RawTerminal interface {
	IsTTY() bool
	//xops:syncclosure
	//xops:borrowed
	WithRaw(ctx context.Context, fn func(term RawTermHandle) error) error
}

type rawTerminalSizer interface {
	Size() (cols, rows int, ok bool)
}

type HistoryStore interface {
	Load(ctx context.Context) ([]string, error)
	AppendAndMerge(ctx context.Context, pending []string) ([]string, error)
}

type OverwriteConfirmFunc func(ctx context.Context, target string) (bool, error)

type LocalDirEntry struct {
	Name    string
	IsDir   bool
	Size    int64
	Mode    fs.FileMode
	ModTime time.Time
}

type LocalFS interface {
	ReadDir(ctx context.Context, dir pathalg.LocalDir) ([]LocalDirEntry, error)
	IsDir(ctx context.Context, dir pathalg.LocalDir) (bool, error)
	Stat(ctx context.Context, path pathalg.LocalDir) (LocalDirEntry, bool, error)
	Lstat(ctx context.Context, target pathalg.LocalDir) (LocalDirEntry, bool, error)
}

type ScopedLocalFS interface {
	ReadDirInRoot(ctx context.Context, root pathalg.LocalDir, rel algebraic.Option[pathalg.LocalRootedDest]) ([]LocalDirEntry, error)
	StatInRoot(ctx context.Context, root pathalg.LocalDir, rel algebraic.Option[pathalg.LocalRootedDest]) (LocalDirEntry, bool, error)
}

type Config struct {
	Engine      *engine.Engine
	OpenSession SessionOpener
	Session     SessionBackend

	Target     engine.ResolvedTarget
	TargetSpec string
	CLIOptions option.OptionLayer

	Privilege                   engine.TransferPrivilegeOptions
	SFTPServerPath              algebraic.Option[pathalg.RemotePath]
	RememberMode                algebraic.Option[engine.RememberPromptedMode]
	RememberAllowNonInteractive bool
	RememberAlias               string

	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer

	RawTerminal        RawTerminal
	StdoutIsTTY        bool
	StderrIsTTY        bool
	StdoutStyle        termstyle.Styler
	StderrStyle        termstyle.Styler
	TermDumb           bool
	SuppressEditOutput bool
	BindPromptPause    func(onStart, onEnd func()) (unregister func())
	StderrColsFunc     func() int
	HistoryStore       HistoryStore
	NoHistory          bool
	BatchStopOnError   bool
	ConfirmOverwrite   OverwriteConfirmFunc

	Prompt           string
	InitialRemoteDir algebraic.Option[pathalg.RemotePath]
	InitialLocalDir  algebraic.Option[pathalg.LocalDir]
	LocalFS          LocalFS
	LocalShell       string

	ScopedLocalOnly bool
	SymlinkPolicy   pathalg.SymlinkPolicy

	DefaultOverwrite   DefaultOverwriteMode
	DefaultConcurrency int
	DefaultChunkSize   int64
	DefaultPreserve    bool
	DefaultResume      bool
	DefaultRecursive   bool

	InterruptCh    <-chan struct{}
	DisconnectCh   <-chan struct{}
	CommandTimeout algebraic.Option[algebraic.Duration]
	StreamBuffer   int
	ShowProgress   bool
	Localizer      *i18n.Localizer
}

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
	backends := 0
	if cfg.Engine != nil {
		backends++
	}
	if cfg.OpenSession != nil {
		backends++
	}
	if cfg.Session != nil {
		backends++
	}
	_, hasScopedLocalFS := cfg.LocalFS.(ScopedLocalFS)
	return sftpparse.ValidateShellConfig(sftpparse.ShellConfigSpec{
		BackendCount:       backends,
		HasSession:         cfg.Session != nil,
		HasStdStreams:      cfg.Stdout != nil && cfg.Stderr != nil,
		HasLocalFS:         cfg.LocalFS != nil,
		HasScopedLocalFS:   hasScopedLocalFS,
		Target:             cfg.Target,
		TargetSpec:         cfg.TargetSpec,
		CLIOptions:         cfg.CLIOptions,
		InitialRemoteDir:   cfg.InitialRemoteDir,
		InitialLocalDir:    cfg.InitialLocalDir,
		SFTPServerPath:     cfg.SFTPServerPath,
		SymlinkPolicy:      cfg.SymlinkPolicy,
		ScopedLocalOnly:    cfg.ScopedLocalOnly,
		CommandTimeout:     cfg.CommandTimeout,
		StreamBuffer:       cfg.StreamBuffer,
		DefaultOverwrite:   cfg.DefaultOverwrite,
		DefaultConcurrency: cfg.DefaultConcurrency,
		DefaultChunkSize:   cfg.DefaultChunkSize,
		Localizer:          cfg.Localizer,
	}, ErrInvalidConfig)
}

func ParseLine(line string) ([]string, error) {
	return sftpparse.ParseLine(line, ErrSyntax)
}
