package xfrcore

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wentf9/xops-cli/core/domain/fsm"
	"github.com/wentf9/xops-cli/core/domain/security"
)

type DirProgress struct {
	TotalBytes uint64
	FilesTotal uint32

	dirBytes       atomic.Int64
	dirChunks      atomic.Int64
	filesCompleted atomic.Uint32
	emitMu         sync.Mutex
}

func NewDirProgress(totalBytes uint64, filesTotal uint32) *DirProgress {
	return &DirProgress{
		TotalBytes: totalBytes,
		FilesTotal: filesTotal,
	}
}

func (p *DirProgress) AddBytes(
	ctx context.Context,
	emitter *Emitter,
	transferID security.OperationID,
	dir fsm.TransferDirection,
	filePath string,
	deltaBytes int64,
	fileDone, fileTotal uint64,
	deltaChunks int64,
	startedAt time.Time,
	stage string,
) {
	if p == nil {
		return
	}
	if deltaBytes > 0 {
		p.dirBytes.Add(deltaBytes)
	}
	if deltaChunks > 0 {
		p.dirChunks.Add(deltaChunks)
	}
	p.emitSnapshot(ctx, emitter, transferID, dir, filePath, fileDone, fileTotal, startedAt, stage)
}

func (p *DirProgress) MarkFileCompleted(
	ctx context.Context,
	emitter *Emitter,
	transferID security.OperationID,
	dir fsm.TransferDirection,
	filePath string,
	fileTotal uint64,
	startedAt time.Time,
	stage string,
) {
	if p == nil {
		return
	}
	p.filesCompleted.Add(1)
	p.emitSnapshot(ctx, emitter, transferID, dir, filePath, fileTotal, fileTotal, startedAt, stage)
}

func (p *DirProgress) emitSnapshot(
	ctx context.Context,
	emitter *Emitter,
	transferID security.OperationID,
	dir fsm.TransferDirection,
	filePath string,
	fileDone, fileTotal uint64,
	startedAt time.Time,
	stage string,
) {
	if emitter == nil {
		return
	}
	p.emitMu.Lock()
	defer p.emitMu.Unlock()
	bytesDone := uint64(max(p.dirBytes.Load(), 0))
	chunksDone := uint64(max(p.dirChunks.Load(), 0))
	filesDone := p.filesCompleted.Load()
	emitter.EmitDirProgress(ctx, transferID, dir, DirProgressSnapshot{
		BytesTransferred:     bytesDone,
		TotalBytes:           p.TotalBytes,
		ChunksCompleted:      chunksDone,
		FilePath:             filePath,
		FileBytesTransferred: fileDone,
		FileTotalBytes:       fileTotal,
		FilesCompleted:       filesDone,
		FilesTotal:           p.FilesTotal,
	}, startedAt, stage)
}
