package xfrcore

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"io"
	"io/fs"
	"sync/atomic"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/remotecanon"
	"github.com/wentf9/xops-cli/core/ports"
)

type chunkBuf struct {
	offset int64
	data   []byte
}

type UploadChunkParams struct {
	StagePath   pathalg.RemotePath
	ChunkSize   int64
	Concurrency int
	TransferID  security.OperationID
	StartedAt   time.Time
	DirProgress *DirProgress
	FilePath    string
}

type DownloadChunkParams struct {
	RemoteSource pathalg.RemotePath
	RemotePerm   fs.FileMode
	ChunkSize    int64
	Concurrency  int
	TransferID   security.OperationID
	StartedAt    time.Time
	DirProgress  *DirProgress
	FilePath     string
}

func StreamUploadChunks(
	ctx context.Context,
	rfs ports.RemoteFSPort,
	emitter *Emitter,
	//xops:borrowed
	r ports.BoundedReadHandle,
	size, resumeOffset int64,
	p UploadChunkParams,
) (security.Digest, int64, int64, error) {
	if p.ChunkSize <= 0 || p.Concurrency <= 0 {
		return algebraic.Zero[security.Digest](), 0, 0, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldPositive, domi18n.Str("field", "ChunkSize/Concurrency"))
	}
	if size == 0 {
		_ = rfs.Remove(ctx, p.StagePath)
		return security.DigestBytes(nil), 0, 0, rfs.WriteChunk(ctx, p.StagePath, 0, bytes.NewReader(nil), 0)
	}
	hasher, jobsCh := sha256.New(), make(chan chunkBuf, p.Concurrency)
	var writtenBytes, chunksDone, verifiedResumed atomic.Int64
	runErr := conc.RunWait(ctx, func(wCtx context.Context, n *conc.Nursery) error {
		for range p.Concurrency {
			if err := n.Go(func(c context.Context) error {
				return runUploadWorker(c, rfs, emitter, jobsCh, size, p, &writtenBytes, &chunksDone)
			}); err != nil {
				close(jobsCh)
				return err
			}
		}
		err := produceUploadJobs(wCtx, rfs, emitter, r, hasher, size, resumeOffset, p, jobsCh, &writtenBytes, &verifiedResumed)
		close(jobsCh)
		return err
	})
	if runErr != nil {
		return algebraic.Zero[security.Digest](), verifiedResumed.Load(), chunksDone.Load(), runErr
	}
	return DigestFromHash(hasher), verifiedResumed.Load(), chunksDone.Load(), nil
}

func produceUploadJobs(
	ctx context.Context,
	rfs ports.RemoteFSPort,
	emitter *Emitter,
	r ports.BoundedReadHandle,
	hasher io.Writer,
	size, resumeOffset int64,
	p UploadChunkParams,
	jobsCh chan<- chunkBuf,
	writtenBytes, verifiedResumed *atomic.Int64,
) error {
	for offset := int64(0); offset < size; offset += p.ChunkSize {
		if err := ctx.Err(); err != nil {
			return err
		}
		buf := make([]byte, min(p.ChunkSize, size-offset))
		if _, err := io.ReadFull(r, buf); err != nil {
			return err
		}
		_, _ = hasher.Write(buf)
		if n := int64(len(buf)); offset < resumeOffset {
			if existing, err := remotecanon.ReadChunkExact(ctx, rfs, p.StagePath, offset, n); err == nil && bytes.Equal(existing, buf) {
				done := writtenBytes.Add(n)
				verifiedResumed.Add(n)
				p.DirProgress.AddBytes(ctx, emitter, p.TransferID, fsm.TransferDirectionUpload, p.FilePath, n, uint64(done), uint64(size), 0, p.StartedAt, "uploading")
				continue
			}
		}
		if err := sendOrDone(ctx, jobsCh, chunkBuf{offset: offset, data: buf}); err != nil {
			return err
		}
	}
	return nil
}
func runUploadWorker(ctx context.Context, rfs ports.RemoteFSPort, emitter *Emitter, jobsCh <-chan chunkBuf, totalSize int64, p UploadChunkParams, writtenBytes, chunksDone *atomic.Int64) error {
	for job := range jobsCh {
		if err := ctx.Err(); err != nil {
			return err
		}
		n := int64(len(job.data))
		if err := rfs.WriteChunk(ctx, p.StagePath, job.offset, bytes.NewReader(job.data), n); err != nil {
			return err
		}
		done, chunks := writtenBytes.Add(n), chunksDone.Add(1)
		if p.DirProgress != nil {
			p.DirProgress.AddBytes(ctx, emitter, p.TransferID, fsm.TransferDirectionUpload, p.FilePath, n, uint64(done), uint64(totalSize), 1, p.StartedAt, "uploading")
		} else {
			emitter.EmitProgress(ctx, p.TransferID, fsm.TransferDirectionUpload, uint64(done), uint64(totalSize), uint64(chunks), p.StartedAt, "uploading")
		}
	}
	return nil
}

func StreamDownloadChunks(
	ctx context.Context,
	rfs ports.RemoteFSPort,
	//xops:borrowed
	root ports.RootHandle,
	emitter *Emitter,
	stageDest pathalg.LocalRootedDest,
	fileSize, resumeOffset int64,
	p DownloadChunkParams,
) (int64, error) {
	if p.ChunkSize <= 0 || p.Concurrency <= 0 {
		return 0, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldPositive, domi18n.Str("field", "ChunkSize/Concurrency"))
	}
	stagePerm := SanitizeLocalDownloadPerm(p.RemotePerm)
	if fileSize <= resumeOffset {
		if fileSize == 0 {
			_ = root.Remove(stageDest)
			_, err := root.WriteChunk(stageDest, 0, bytes.NewReader(nil), 0, stagePerm)
			return 0, err
		}
		return 0, nil
	}
	rem := fileSize - resumeOffset
	totalChunks := rem/p.ChunkSize + min(rem%p.ChunkSize, 1)
	workers := int(min(int64(p.Concurrency), totalChunks))
	slots, jobsCh, resultsCh := make(chan struct{}, workers), make(chan int64), make(chan chunkBuf, workers)
	return totalChunks, conc.RunWait(ctx, func(wCtx context.Context, n *conc.Nursery) error {
		if err := n.Go(func(c context.Context) error { return dispatchDownloadJobs(c, totalChunks, slots, jobsCh) }); err != nil {
			return err
		}
		for range workers {
			if err := n.Go(func(c context.Context) error {
				return runDownloadWorker(c, rfs, p, resumeOffset, fileSize, jobsCh, resultsCh)
			}); err != nil {
				return err
			}
		}
		return consumeOrderedChunks(wCtx, root, emitter, stageDest, stagePerm, resumeOffset, fileSize, totalChunks, p, slots, resultsCh)
	})
}
func dispatchDownloadJobs(ctx context.Context, totalChunks int64, slots chan<- struct{}, jobsCh chan<- int64) error {
	defer close(jobsCh)
	for idx := range totalChunks {
		if err := sendOrDone(ctx, slots, struct{}{}); err != nil {
			return err
		}
		if err := sendOrDone(ctx, jobsCh, idx); err != nil {
			return err
		}
	}
	return nil
}
func runDownloadWorker(ctx context.Context, rfs ports.RemoteFSPort, p DownloadChunkParams, resumeOffset, fileSize int64, jobsCh <-chan int64, resultsCh chan<- chunkBuf) error {
	for idx := range jobsCh {
		offset := resumeOffset + idx*p.ChunkSize
		if err := ctx.Err(); err != nil {
			return err
		}
		data, err := remotecanon.ReadChunkExact(ctx, rfs, p.RemoteSource, offset, min(p.ChunkSize, fileSize-offset))
		if err != nil {
			return err
		}
		if err = sendOrDone(ctx, resultsCh, chunkBuf{offset: offset, data: data}); err != nil {
			return err
		}
	}
	return nil
}
func consumeOrderedChunks(
	ctx context.Context,
	root ports.RootHandle,
	emitter *Emitter,
	stageDest pathalg.LocalRootedDest,
	stagePerm fs.FileMode,
	resumeOffset, fileSize, totalChunks int64,
	p DownloadChunkParams,
	slots <-chan struct{},
	resultsCh <-chan chunkBuf,
) error {
	nextOffset, writtenChunks, pending := resumeOffset, int64(0), make(map[int64][]byte, cap(slots))
	for writtenChunks < totalChunks {
		select {
		case chunk := <-resultsCh:
			pending[chunk.offset] = chunk.data
			for data, ok := pending[nextOffset]; ok; data, ok = pending[nextOffset] {
				delete(pending, nextOffset)
				n, err := root.WriteChunk(stageDest, nextOffset, bytes.NewReader(data), int64(len(data)), stagePerm)
				if err != nil || n != int64(len(data)) {
					return cmp.Or(err, io.ErrShortWrite)
				}
				nextOffset, writtenChunks = nextOffset+n, writtenChunks+1
				<-slots
				emitDownloadChunkProgress(ctx, emitter, p, n, nextOffset, fileSize, writtenChunks)
			}
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

func emitDownloadChunkProgress(ctx context.Context, emitter *Emitter, p DownloadChunkParams, delta, nextOffset, fileSize, writtenChunks int64) {
	if p.DirProgress != nil {
		p.DirProgress.AddBytes(ctx, emitter, p.TransferID, fsm.TransferDirectionDownload, p.FilePath, delta, uint64(nextOffset), uint64(fileSize), 1, p.StartedAt, "downloading")
		return
	}
	emitter.EmitProgress(ctx, p.TransferID, fsm.TransferDirectionDownload, uint64(nextOffset), uint64(fileSize), uint64(writtenChunks), p.StartedAt, "downloading")
}
