package sftpsess

import (
	"context"
	"io"
	"io/fs"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine/internal/engineutil"
	"github.com/wentf9/xops-cli/core/events"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	ucsess "github.com/wentf9/xops-cli/core/internal/usecase/session"
	uctrans "github.com/wentf9/xops-cli/core/internal/usecase/transfer"
	"github.com/wentf9/xops-cli/core/ports"
)

type Deps struct {
	Transfer                 *uctrans.Service
	IsEngineClosed           func() bool
	RunOp                    func(ctx context.Context, fn func(context.Context) error) error
	NewOperationStream       func(ctx context.Context, buffer int) (*events.OperationStream, error)
	Exec                     func(ctx context.Context, req engineutil.ExecRequest) (execution.ExecutionOutcome, error)
	ExecPrivileged           func(ctx context.Context, req engineutil.PrivilegeExecRequest) (execution.ExecutionOutcome, error)
	InteractiveSSH           func(ctx context.Context, req engineutil.InteractiveSSHRequest) (execution.ExecutionOutcome, error)
	LocalFsOp                func(ctx context.Context, req uctrans.LocalFsOpRequest) (uctrans.LocalFsOpResult, error)
	RunLocalShellCommand     func(ctx context.Context, req ucsess.InteractiveLocalShellCommandRequest) (execution.ExitStatus, error)
	RunInteractiveLocalShell func(ctx context.Context, req ucsess.InteractiveLocalShellRequest) (execution.ExitStatus, error)
	Unregister               func(*Session)
}

type TargetSummary struct {
	NodeID        string
	DisplayName   string
	Endpoint      string
	Username      string
	Privileged    bool
	PrivilegeMode string
	TargetUser    string
	Target        ucinv.ResolvedTarget
}

type WriteFileRequest struct {
	engineutil.CallOptions
	Path                     pathalg.RemotePath
	Content                  []byte
	Perm                     algebraic.Option[fs.FileMode]
	NoClobber, CreateParents bool
	OverwritePolicy          uctrans.OverwritePolicy
	OverwritePrompt          uctrans.OverwritePromptFunc
	ExpectedAnchor           algebraic.Option[ports.RemoteFileAnchor]
}

type RemoveTreeRequest struct {
	engineutil.CallOptions
	Path       pathalg.RemotePath
	MaxEntries int
}

type CopyFileRequest struct {
	engineutil.CallOptions
	SrcPath         pathalg.RemotePath
	DstPath         pathalg.RemotePath
	NoClobber       bool
	OverwritePolicy uctrans.OverwritePolicy
	OverwritePrompt uctrans.OverwritePromptFunc
	PreserveMode    bool
	PreserveTimes   bool
	ChunkSize       int64
	ExpectedAnchor  algebraic.Option[ports.RemoteFileAnchor]
}

type CopyTreeRequest struct {
	engineutil.CallOptions
	SrcPath         pathalg.RemotePath
	DstPath         pathalg.RemotePath
	ExpandIntoDir   bool
	NoClobber       bool
	OverwritePolicy uctrans.OverwritePolicy
	OverwritePrompt uctrans.OverwritePromptFunc
	PreserveMode    bool
	PreserveTimes   bool
	SymlinkPolicy   pathalg.SymlinkPolicy
	ChunkSize       int64
	MaxFiles        int
	MaxTotalBytes   uint64
	ExpectedAnchor  algebraic.Option[ports.RemoteFileAnchor]
}

type UploadRequest struct {
	engineutil.CallOptions
	Source                                                                   uctrans.LocalUploadSource
	RemoteDest                                                               pathalg.RemotePath
	Recursive, ExpandIntoDir, NoClobber, Resume, PreserveMode, PreserveTimes bool
	OverwritePolicy                                                          uctrans.OverwritePolicy
	OverwritePrompt                                                          uctrans.OverwritePromptFunc
	SymlinkPolicy                                                            pathalg.SymlinkPolicy
	Perm                                                                     algebraic.Option[fs.FileMode]
	ModTime                                                                  algebraic.Option[time.Time]
	ChunkSize                                                                int64
	Concurrency, MaxFiles                                                    int
	MaxTotalBytes                                                            uint64
	ExpectedDigest                                                           algebraic.Option[security.Digest]
}

type DownloadRequest struct {
	engineutil.CallOptions
	RemoteSource                                pathalg.RemotePath
	LocalRoot                                   pathalg.LocalDir
	LocalDest                                   pathalg.LocalRootedDest
	Recursive, NoClobber, Resume, PreserveTimes bool
	OverwritePolicy                             uctrans.OverwritePolicy
	OverwritePrompt                             uctrans.OverwritePromptFunc
	SymlinkPolicy                               pathalg.SymlinkPolicy
	ChunkSize                                   int64
	Concurrency, MaxFiles                       int
	MaxTotalBytes                               uint64
	ExpectedDigest                              algebraic.Option[security.Digest]
}

type ExecRequest struct {
	engineutil.CallOptions
	Command           string
	CommandPlan       algebraic.Option[execution.CommandPlan]
	CommandIntent     algebraic.Option[execution.CommandIntent]
	CommandArgs       []string
	CommandTimeout    algebraic.Option[algebraic.Duration]
	WorkDir           algebraic.Option[pathalg.RemotePath]
	ExecutionOverride algebraic.Option[execution.LaunchProfile]
	Stdin             io.Reader
	Stdout, Stderr    io.Writer
	RequestTTY        engineutil.RequestTTYMode
	Term              string
	EscapeChar        algebraic.Option[option.EscapeCharSpec]
	EscapeHelpText    string
}

type OpenShellRequest struct {
	engineutil.CallOptions
	Stdin          io.Reader
	Stdout, Stderr io.Writer
	RequestTTY     engineutil.RequestTTYMode
	Term           string
	EscapeChar     algebraic.Option[option.EscapeCharSpec]
	EscapeHelpText string
}
