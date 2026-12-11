// Package transfer 实现文件上传下载、远端文件管理与流式传输用例服务。
package transfer

import (
	"io/fs"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/internal/xfrcore"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/internal/xfrsess"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/internal/xfrstream"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/internal/xfrtree"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	DefaultRemoveTreeMaxEntries = xfrcore.DefaultMaxRecursiveFiles
	MaxRemoveTreeEntries        = xfrcore.MaxRecursiveFilesLimit

	defaultChunkSize         int64       = 1 << 20
	minChunkSize             int64       = 4 << 10
	defaultConcurrency                   = 4
	maxConcurrency                       = 16
	defaultMaxReadBytes      int64       = 16 << 20
	maxAtomicReadBytes       int64       = 64 << 20
	defaultMaxRecursiveFiles             = xfrcore.DefaultMaxRecursiveFiles
	defaultRemoteFilePerm    fs.FileMode = 0o644
	defaultLocalStagePerm    fs.FileMode = xfrcore.DefaultLocalStagePerm
	defaultDirPerm           fs.FileMode = xfrcore.DefaultDirPerm
)

var (
	ErrNilContext              = xfrcore.ErrNilContext
	ErrInvalidConfig           = xfrcore.ErrInvalidConfig
	ErrServiceNotInitialized   = xfrcore.ErrServiceNotInitialized
	ErrInvalidRequest          = xfrcore.ErrInvalidRequest
	ErrOperatorReadUnavailable = xfrcore.ErrOperatorReadUnavailable
	ErrScopedFSUnavailable     = xfrcore.ErrScopedFSUnavailable
	ErrJournalStoreUnavailable = xfrcore.ErrJournalStoreUnavailable
	ErrPatchConflict           = xfrcore.ErrPatchConflict
	ErrPatchNoMatch            = xfrcore.ErrPatchNoMatch
	ErrPatchAmbiguous          = xfrcore.ErrPatchAmbiguous
	ErrUncertainCommit         = xfrcore.ErrUncertainCommit
	ErrCorruptJournal          = xfrcore.ErrCorruptJournal
	ErrTransferNotFound        = xfrcore.ErrTransferNotFound
	ErrTransferHandleMismatch  = xfrcore.ErrTransferHandleMismatch
	ErrSymlinkPolicyDenied     = xfrcore.ErrSymlinkPolicyDenied
	ErrRemoteObjectUnsupported = xfrcore.ErrRemoteObjectUnsupported
	ErrDigestMismatch          = xfrcore.ErrDigestMismatch
)

type ServiceConfig struct {
	Gate                                  gate.Authorizer
	Pool                                  *pool.Pool
	Clock                                 ports.Clock
	Entropy                               ports.Entropy
	ScopedFS                              ports.ScopedRootFS
	OperatorReadFS                        ports.OperatorReadFS
	Journals                              ports.JournalStore
	PrivilegedRemoteFS                    ports.PrivilegedRemoteFSPort
	ShellProbe                            ports.ShellProbePort
	Vault                                 ports.SecretVault
	Interaction                           ports.InteractionPort
	VerifiedPrivilegeHook                 VerifiedPrivilegeHook
	SystemBus                             *events.SystemBus
	DefaultChunkSize, DefaultMaxReadBytes int64
	DefaultConcurrency                    int
}

type (
	PrivilegeOptions      = xfrcore.PrivilegeOptions
	VerifiedPrivilegeHook = xfrcore.VerifiedPrivilegeHook
	SFTPSessionHandle     = plan.ManagedHandle[plan.KindSession]
	SFTPSessionObserver   = xfrsess.Observer
	SFTPSessionLease      = xfrsess.SessionLease
	OverwritePolicy       = xfrcore.OverwritePolicy
	OverwriteDecision     = xfrcore.OverwriteDecision
	OverwritePromptFunc   = xfrcore.OverwritePromptFunc
)

const (
	OverwriteUnset                = xfrcore.OverwriteUnset
	OverwriteAsk                  = xfrcore.OverwriteAsk
	OverwriteForce                = xfrcore.OverwriteForce
	OverwriteNoClobber            = xfrcore.OverwriteNoClobber
	OverwriteSkip                 = xfrcore.OverwriteSkip
	OverwriteDecisionInvalid      = xfrcore.OverwriteDecisionInvalid
	OverwriteDecisionOverwrite    = xfrcore.OverwriteDecisionOverwrite
	OverwriteDecisionSkip         = xfrcore.OverwriteDecisionSkip
	OverwriteDecisionOverwriteAll = xfrcore.OverwriteDecisionOverwriteAll
	OverwriteDecisionSkipAll      = xfrcore.OverwriteDecisionSkipAll
	OverwriteDecisionAbort        = xfrcore.OverwriteDecisionAbort
)

type CallBase struct {
	Plan            plan.SealedConnectionPlan
	NodeID          string
	Privilege       PrivilegeOptions
	SessionHandle   algebraic.Option[SFTPSessionHandle]
	Risk            algebraic.Option[security.RiskLevel]
	Approver        ports.ApprovalPort
	OperationStream *events.OperationStream
}

type OpenSFTPSessionRequest struct {
	CallBase
	ExplicitCLI       bool
	KeepAliveInterval time.Duration
	KeepAliveCountMax uint32
}

type (
	RemoveTreeResult     = xfrtree.RemoveTreeResult
	CopyRemoteTreeResult = xfrtree.CopyRemoteTreeResult
	RemoveTreeRequest    struct {
		CallBase
		Path       pathalg.RemotePath
		MaxEntries int
	}
	CopyRemoteTreeRequest struct {
		CallBase
		SrcPath         pathalg.RemotePath
		DstPath         pathalg.RemotePath
		ExpandIntoDir   bool
		NoClobber       bool
		OverwritePolicy OverwritePolicy
		OverwritePrompt OverwritePromptFunc
		PreserveMode    bool
		PreserveTimes   bool
		SymlinkPolicy   pathalg.SymlinkPolicy
		ChunkSize       int64
		MaxFiles        int
		MaxTotalBytes   uint64
		ExpectedAnchor  algebraic.Option[ports.RemoteFileAnchor]
	}
)

type (
	TransferSessionOptions   = xfrstream.SessionOptions
	WriteTransferChunkResult = xfrstream.WriteChunkResult
	PullTransferChunkResult  = xfrstream.PullChunkResult
	CommitTransferResult     = xfrstream.CommitResult
	TransferStatusSnapshot   = xfrstream.StatusSnapshot
)

//xops:opaque
//xops:failclosed
type LocalUploadSourceKind uint8

const (
	LocalUploadSourceInvalid LocalUploadSourceKind = iota
	LocalUploadSourceOperator
	LocalUploadSourceScoped
)

func (k LocalUploadSourceKind) IsValid() bool {
	return k == LocalUploadSourceOperator || k == LocalUploadSourceScoped
}
func (k LocalUploadSourceKind) String() string {
	if k == LocalUploadSourceOperator {
		return "operator"
	}
	if k == LocalUploadSourceScoped {
		return "scoped"
	}
	return "invalid"
}

//xops:opaque
//xops:failclosed
type LocalUploadSource struct {
	kind          LocalUploadSourceKind
	operatorPath  pathalg.LocalSourcePath
	symlinkPolicy pathalg.SymlinkPolicy
	scopedRoot    pathalg.LocalDir
	scopedPath    pathalg.LocalRootedDest
	valid         bool
}

func NewOperatorUploadSource(src pathalg.LocalSourcePath, policy pathalg.SymlinkPolicy) (LocalUploadSource, error) {
	ok := src.IsValid() && policy.AllowsOperatorRead()
	if ok {
		return LocalUploadSource{kind: LocalUploadSourceOperator, operatorPath: src, symlinkPolicy: policy, valid: true}, nil
	}
	return LocalUploadSource{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "OperatorUploadSource"))
}
func NewScopedUploadSource(rootDir pathalg.LocalDir, rel pathalg.LocalRootedDest) (LocalUploadSource, error) {
	ok := rootDir.IsValid() && rel.IsValid()
	if ok {
		return LocalUploadSource{kind: LocalUploadSourceScoped, scopedRoot: rootDir, scopedPath: rel, valid: true}, nil
	}
	return LocalUploadSource{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "ScopedUploadSource"))
}
func (s LocalUploadSource) IsValid() bool {
	if !s.valid {
		return false
	}
	if s.kind == LocalUploadSourceOperator {
		return s.operatorPath.IsValid() && s.symlinkPolicy.AllowsOperatorRead()
	}
	return s.kind == LocalUploadSourceScoped && s.scopedRoot.IsValid() && s.scopedPath.IsValid()
}
func (s LocalUploadSource) IsZero() bool { return !s.IsValid() }
func (s LocalUploadSource) Kind() LocalUploadSourceKind {
	if !s.IsValid() {
		return LocalUploadSourceInvalid
	}
	return s.kind
}
func (s LocalUploadSource) BaseName() string {
	if !s.IsValid() {
		return ""
	}
	if s.kind == LocalUploadSourceOperator {
		return s.operatorPath.Base()
	}
	return s.scopedPath.Base()
}

type (
	TextEdit        = xfrcore.TextEdit
	TextEditOptions = xfrcore.TextEditOptions
	StatTreeEntry   = xfrcore.StatTreeEntry
)

func NewTextEdit(oldText, newText string, replaceAll bool) (TextEdit, error) {
	return xfrcore.NewTextEdit(oldText, newText, replaceAll)
}

func NewTextEditWithOptions(oldText, newText string, opts TextEditOptions) (TextEdit, error) {
	return xfrcore.NewTextEditWithOptions(oldText, newText, opts)
}

type TransferRecoveryResult = xfrcore.TransferRecoveryResult

type (
	SCPUploadRequest struct {
		CallBase
		Source                                                                   LocalUploadSource
		RemoteDest                                                               pathalg.RemotePath
		Recursive, ExpandIntoDir, NoClobber, Resume, PreserveMode, PreserveTimes bool
		OverwritePolicy                                                          OverwritePolicy
		OverwritePrompt                                                          OverwritePromptFunc
		SymlinkPolicy                                                            pathalg.SymlinkPolicy
		Perm                                                                     algebraic.Option[fs.FileMode]
		ModTime                                                                  algebraic.Option[time.Time]
		ChunkSize                                                                int64
		Concurrency, MaxFiles                                                    int
		MaxTotalBytes                                                            uint64
		ExpectedDigest                                                           algebraic.Option[security.Digest]
	}
	SCPUploadResult struct {
		RemotePath                                                pathalg.RemotePath
		FilesUploaded, DirsCreated, SymlinksSkipped, FilesSkipped int
		BytesTransferred, ResumedBytes, ChunksTransferred         int64
		Digest                                                    security.Digest
		ModTimePreserved                                          bool
	}
	SCPDownloadRequest struct {
		CallBase
		RemoteSource                                pathalg.RemotePath
		LocalRoot                                   pathalg.LocalDir
		LocalDest                                   pathalg.LocalRootedDest
		Recursive, NoClobber, Resume, PreserveTimes bool
		OverwritePolicy                             OverwritePolicy
		OverwritePrompt                             OverwritePromptFunc
		SymlinkPolicy                               pathalg.SymlinkPolicy
		ChunkSize                                   int64
		Concurrency, MaxFiles                       int
		MaxTotalBytes                               uint64
		ExpectedDigest                              algebraic.Option[security.Digest]
	}
	SCPDownloadResult struct {
		LocalDest                                                                    pathalg.LocalRootedDest
		FilesDownloaded, DirsCreated, SymlinksCreated, SymlinksSkipped, FilesSkipped int
		BytesTransferred, ResumedBytes, ChunksTransferred                            int64
		Digest                                                                       algebraic.Option[security.Digest]
		ModTimePreserved                                                             bool
	}
)

type (
	RemotePathRequest struct {
		CallBase
		Path pathalg.RemotePath
	}
	ListDirRequest   = RemotePathRequest
	RealPathRequest  = RemotePathRequest
	ReadLinkRequest  = RemotePathRequest
	StatVFSRequest   = RemotePathRequest
	RemoveRequest    = RemotePathRequest
	RemoveDirRequest = RemotePathRequest
	ListDirResult    struct {
		Path    pathalg.RemotePath
		Entries []ports.RemoteDirEntry
	}
	StatRequest struct {
		CallBase
		Path           pathalg.RemotePath
		FollowSymlinks bool
	}
	MkdirAllRequest struct {
		CallBase
		Path pathalg.RemotePath
		Perm algebraic.Option[fs.FileMode]
	}
	ChmodRequest struct {
		CallBase
		Path pathalg.RemotePath
		Perm fs.FileMode
	}
	ChtimesRequest struct {
		CallBase
		Path         pathalg.RemotePath
		Atime, Mtime time.Time
	}
	ReadFileRequest struct {
		CallBase
		Path     pathalg.RemotePath
		MaxBytes int64
	}
	ReadFileResult struct {
		Stat    ports.RemoteFileStat
		Content []byte
		Digest  security.Digest
	}
	WriteFileRequest struct {
		CallBase
		Path                     pathalg.RemotePath
		Content                  []byte
		Perm                     algebraic.Option[fs.FileMode]
		NoClobber, CreateParents bool
		OverwritePolicy          OverwritePolicy
		OverwritePrompt          OverwritePromptFunc
		ExpectedAnchor           algebraic.Option[ports.RemoteFileAnchor]
	}
	WriteFileResult struct {
		Stat         ports.RemoteFileStat
		BytesWritten int64
		Digest       security.Digest
		Skipped      bool
	}
	PatchFileRequest struct {
		CallBase
		Path           pathalg.RemotePath
		Edits          []TextEdit
		ExpectedAnchor algebraic.Option[ports.RemoteFileAnchor]
		ExpectedDigest algebraic.Option[security.Digest]
		MaxBytes       int64
	}
	PatchFileResult struct {
		BeforeStat, AfterStat     ports.RemoteFileStat
		BeforeDigest, AfterDigest security.Digest
		Replacements              int
		BytesWritten              int64
		PatchedContent            []byte `json:"-"`
	}
	RenameFileRequest struct {
		CallBase
		OldPath, NewPath pathalg.RemotePath
		NoClobber        bool
		OverwritePolicy  OverwritePolicy
		OverwritePrompt  OverwritePromptFunc
		ExpectedAnchor   algebraic.Option[ports.RemoteFileAnchor]
	}
	RenameFileResult struct {
		Skipped bool
	}
	StartTransferRequest struct {
		CallBase
		TransferSessionOptions
		TransferID             algebraic.Option[security.OperationID]
		Dest                   fsm.TransferDest
		TotalBytes, Generation uint64
		ExpectedDigest         algebraic.Option[security.Digest]
		JournalVersion         fsm.JournalVersion
	}
	TransferHandleInfo struct {
		TransferID security.OperationID
		Handle     plan.ManagedHandle[plan.KindTransfer]
		Meta       fsm.TransferMeta
		State      fsm.TransferState
	}
	WriteTransferChunkRequest struct {
		CallBase
		Handle plan.ManagedHandle[plan.KindTransfer]
		Offset uint64
		Data   []byte
	}
	PullTransferChunkRequest struct {
		CallBase
		Handle        plan.ManagedHandle[plan.KindTransfer]
		MaxChunkBytes uint64
	}
	CommitTransferRequest struct {
		CallBase
		Handle plan.ManagedHandle[plan.KindTransfer]
	}
	AbortTransferRequest struct {
		CallBase
		Handle plan.ManagedHandle[plan.KindTransfer]
		Reason string
	}
	InspectTransferRequest struct {
		CallBase
		TransferID security.OperationID
		Handle     algebraic.Option[plan.ManagedHandle[plan.KindTransfer]]
	}
	RecoverTransferRequest struct {
		CallBase
		TransferID        security.OperationID
		PruneSuperseded   bool
		LocalRootForClean algebraic.Option[pathalg.LocalDir]
	}
	ResumeTransferRequest struct {
		CallBase
		TransferSessionOptions
		TransferID   security.OperationID
		StartNextGen bool
	}
	RecoverAllRequest           struct{ PruneSuperseded bool }
	RecoverAllAuthorizedRequest struct {
		PruneSuperseded bool
		Risk            algebraic.Option[security.RiskLevel]
		Approver        ports.ApprovalPort
		OperationStream *events.OperationStream
	}
	TransferRecoveryEntry struct {
		TransferID security.OperationID
		Result     TransferRecoveryResult
		Err        error
	}
	RecoverAllResult struct{ Entries []TransferRecoveryEntry }
)
