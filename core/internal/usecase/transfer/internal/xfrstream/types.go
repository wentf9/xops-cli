package xfrstream

import (
	"io/fs"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/remotecanon"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/internal/xfrcore"
	"github.com/wentf9/xops-cli/core/ports"
)

type SessionOptions struct {
	LocalRoot                algebraic.Option[pathalg.LocalDir]
	RemoteSource             algebraic.Option[pathalg.RemotePath]
	NoClobber, PreserveTimes bool
	OverwritePolicy          xfrcore.OverwritePolicy
	ExpectedAnchor           algebraic.Option[ports.RemoteFileAnchor]
	Perm                     algebraic.Option[fs.FileMode]
	ModTime                  algebraic.Option[time.Time]
}

type WriteChunkResult struct {
	TransferID             security.OperationID
	NextOffset, TotalBytes uint64
	ChunkDigest            security.Digest
	StateKind              fsm.TransferStateKind
}

type PullChunkResult struct {
	TransferID                                  security.OperationID
	Offset, BytesPulled, NextOffset, TotalBytes uint64
	ChunkDigest                                 security.Digest
	StateKind                                   fsm.TransferStateKind
}

type CommitResult struct {
	TransferID   security.OperationID
	State        fsm.TransferState
	ActualDigest algebraic.Option[security.Digest]
	Generation   uint64
}

type StatusSnapshot struct {
	TransferID             security.OperationID
	LiveHandle, IsTerminal bool
	Meta                   fsm.TransferMeta
	StateKind              fsm.TransferStateKind
	Offset, ChunkCount     uint64
}

type StartSpec struct {
	Opts           SessionOptions
	TransferID     security.OperationID
	Dest           fsm.TransferDest
	TotalBytes     uint64
	ExpectedDigest algebraic.Option[security.Digest]
	JournalVersion fsm.JournalVersion
	Generation     uint64
}

type Env struct {
	ScopedFS         ports.ScopedRootFS
	Journals         ports.JournalStore
	StrictPaths      bool
	DefaultChunkSize int64
	EmitDiag         func(opID algebraic.Option[security.OperationID], sev events.Severity, code, msg string, attrs map[string]string)
}

func canonSentinels() remotecanon.Sentinels {
	return remotecanon.Sentinels{Invalid: xfrcore.ErrInvalidRequest, Symlink: xfrcore.ErrSymlinkPolicyDenied}
}
