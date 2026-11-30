package xfrcore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"io"
	"io/fs"
	"sync/atomic"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/remotecanon"
	"github.com/wentf9/xops-cli/core/ports"
)

type chunkBuf struct {
	offset int64
	data   []byte
}

// UploadChunkParams 聚合并行分片上传引擎所需的远端暂存路径、分片大小/并发度与进度事件标识。
type UploadChunkParams struct {
	StagePath   pathalg.RemotePath
	ChunkSize   int64
	Concurrency int
	TransferID  security.OperationID
	StartedAt   time.Time
}

// DownloadChunkParams 聚合并行分片下载引擎所需的远端源、远端权限位、分片大小/并发度与进度事件标识。
type DownloadChunkParams struct {
	RemoteSource pathalg.RemotePath
	RemotePerm   fs.FileMode
	ChunkSize    int64
	Concurrency  int
	TransferID   security.OperationID
	StartedAt    time.Time
}

// StreamUploadChunks 同步消费借用句柄 r 计算全量摘要，并经 conc.RunWait 扇出并发 WriteChunk（r 绝不逃逸至 n.Go），
// 返回摘要、续传已核验字节数与本次上传分片数。
func StreamUploadChunks(
	ctx context.Context,
	rfs ports.RemoteFSPort,
	emitter *Emitter,
	//xops:borrowed
	r ports.BoundedReadHandle,
	size, resumeOffset int64,
	p UploadChunkParams,
) (security.Digest, int64, int64, error) {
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
		err := produceUploadJobs(wCtx, rfs, r, hasher, size, resumeOffset, p, jobsCh, &writtenBytes, &verifiedResumed)
		close(jobsCh)
		return err
	})
	return PickIf(runErr == nil, DigestFromHash(hasher), ZeroVal[security.Digest]()), verifiedResumed.Load(), chunksDone.Load(), runErr
}

// produceUploadJobs 按序读取本地源并计算全量摘要；对 resumeOffset 以内分片逐片回读比对远端暂存内容，
// 发现稀疏零空洞或换源失配立即重传，彻底杜绝 Resume 静默数据损坏。
func produceUploadJobs(ctx context.Context, rfs ports.RemoteFSPort, r ports.BoundedReadHandle, hasher io.Writer, size, resumeOffset int64, p UploadChunkParams, jobsCh chan<- chunkBuf, writtenBytes, verifiedResumed *atomic.Int64) error {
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
				writtenBytes.Add(n)
				verifiedResumed.Add(n)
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
		if err := rfs.WriteChunk(ctx, p.StagePath, job.offset, bytes.NewReader(job.data), int64(len(job.data))); err != nil {
			return err
		}
		done, chunks := writtenBytes.Add(int64(len(job.data))), chunksDone.Add(1)
		emitter.EmitProgress(ctx, p.TransferID, fsm.TransferDirectionUpload, uint64(done), uint64(totalSize), uint64(chunks), p.StartedAt, "uploading")
	}
	return nil
}

// StreamDownloadChunks 以有界滑动窗口（在途 <= workers）并行拉取远端分片，由消费者严格按连续偏移落盘，杜绝稀疏空洞与内存膨胀。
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
	stagePerm := SanitizeLocalDownloadPerm(p.RemotePerm)
	if fileSize <= resumeOffset {
		if fileSize == 0 {
			_ = root.Remove(stageDest)
			_, err := root.WriteChunk(stageDest, 0, bytes.NewReader(nil), 0, stagePerm)
			return 0, err
		}
		return 0, nil
	}
	totalChunks := (fileSize - resumeOffset + p.ChunkSize - 1) / p.ChunkSize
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
func consumeOrderedChunks(ctx context.Context, root ports.RootHandle, emitter *Emitter, stageDest pathalg.LocalRootedDest, stagePerm fs.FileMode, resumeOffset, fileSize, totalChunks int64, p DownloadChunkParams, slots <-chan struct{}, resultsCh <-chan chunkBuf) error {
	nextOffset, writtenChunks, pending := resumeOffset, int64(0), make(map[int64][]byte, cap(slots))
	for writtenChunks < totalChunks {
		select {
		case chunk := <-resultsCh:
			pending[chunk.offset] = chunk.data
			for data, ok := pending[nextOffset]; ok; data, ok = pending[nextOffset] {
				delete(pending, nextOffset)
				n, err := root.WriteChunk(stageDest, nextOffset, bytes.NewReader(data), int64(len(data)), stagePerm)
				if err != nil || n != int64(len(data)) {
					return PickIf[error](err != nil, err, io.ErrShortWrite)
				}
				nextOffset, writtenChunks = nextOffset+n, writtenChunks+1
				<-slots
				emitter.EmitProgress(ctx, p.TransferID, fsm.TransferDirectionDownload, uint64(nextOffset), uint64(fileSize), uint64(writtenChunks), p.StartedAt, "downloading")
			}
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}
