package xfrtree

import (
	"cmp"
	"context"
	"io/fs"
	"strings"
	"sync/atomic"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/remotecanon"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/internal/xfrcore"
	"github.com/wentf9/xops-cli/core/ports"
)

type SingleUploadParams struct {
	FinalDest, StagePath pathalg.RemotePath
	RenameSpec           ports.RemoteRenameSpec
	Perm                 fs.FileMode
	ApplyPerm            bool
	Resume               bool
	PreserveTimes        bool
	ModTime              algebraic.Option[time.Time]
	ExpectedDigest       algebraic.Option[security.Digest]
	ChunkSize            int64
	Concurrency          int
	TransferID           security.OperationID
	StartedAt            time.Time
	DirProgress          *xfrcore.DirProgress
	FilePath             string
}

type UploadSummary struct {
	RemotePath                                                pathalg.RemotePath
	FilesUploaded, DirsCreated, SymlinksSkipped, FilesSkipped int
	BytesTransferred, ResumedBytes, ChunksTransferred         int64
	Digest                                                    security.Digest
	ModTimePreserved                                          bool
}

type DirUploadParams struct {
	ScopedRoot      pathalg.LocalDir
	ScopedPath      pathalg.LocalRootedDest
	SourceBase      string
	RemoteDest      pathalg.RemotePath
	ExpandIntoDir   bool
	NoClobber       bool
	OverwritePolicy xfrcore.OverwritePolicy
	Interaction     ports.InteractionPort
	OverwritePrompt xfrcore.OverwritePromptFunc
	Resume          bool
	PreserveMode    bool
	PreserveTimes   bool
	SymlinkPolicy   pathalg.SymlinkPolicy
	Perm            fs.FileMode
	HasExplicitPerm bool
	ApplyPerm       bool
	ChunkSize       int64
	Concurrency     int
	MaxFiles        int
	MaxBytes        uint64
	RenameSpec      ports.RemoteRenameSpec
	TransferID      security.OperationID
	StartedAt       time.Time
	StrictPaths     bool
	Binding         security.OperationBinding
	LocalFlavor     pathalg.LocalPathFlavor
	BuildStagePath  func(finalDest pathalg.RemotePath, resume bool) (pathalg.RemotePath, error)
}

func UploadFromBoundedReader(
	ctx context.Context,
	rfs ports.RemoteFSPort,
	emitter *xfrcore.Emitter,
	//xops:borrowed
	r ports.BoundedReadHandle,
	size int64,
	p SingleUploadParams,
) (UploadSummary, error) {
	if size < 0 || uint64(size) > fsm.MaxTransferBytes {
		return UploadSummary{}, domi18n.EF(
			fsm.ErrTransferSizeExceeded,
			domi18n.KeyCommonSizeLimit,
			domi18n.Str("kind", "local_file"),
			domi18n.Int64("size", size),
			domi18n.Uint64("limit", fsm.MaxTransferBytes),
		)
	}
	resumeOffset, err := xfrcore.CalcResumeOffset(size, p.ChunkSize, p.Resume, func() (int64, bool, error) {
		st, sErr := rfs.Lstat(ctx, p.StagePath)
		return st.Size(), st.IsRegular(), sErr
	}, func() error { return rfs.Remove(ctx, p.StagePath) })
	if err != nil {
		return UploadSummary{}, err
	}
	committed, dropStage := false, false
	defer func() {
		if (!committed && !p.Resume) || dropStage {
			_ = rfs.Remove(context.WithoutCancel(ctx), p.StagePath)
		}
	}()
	digest, verifiedResumed, chunksUploaded, err := xfrcore.StreamUploadChunks(ctx, rfs, emitter, r, size, resumeOffset, xfrcore.UploadChunkParams{
		StagePath: p.StagePath, ChunkSize: p.ChunkSize, Concurrency: p.Concurrency,
		TransferID: p.TransferID, StartedAt: p.StartedAt, DirProgress: p.DirProgress, FilePath: p.FilePath,
	})
	if err != nil {
		return UploadSummary{}, err
	}
	if expDig, ok := p.ExpectedDigest.Get(); ok && !expDig.Equal(digest) {
		dropStage = true
		return UploadSummary{}, domi18n.EF(
			xfrcore.ErrDigestMismatch,
			domi18n.KeyCommonMismatch,
			domi18n.Str("field", "sha256"),
			domi18n.Str("expected", expDig.String()),
			domi18n.Str("actual", digest.String()),
		)
	}
	preserved, err := commitUploadedStage(ctx, rfs, p)
	committed = err == nil
	if err != nil {
		return UploadSummary{}, err
	}
	return UploadSummary{
		RemotePath: p.FinalDest, FilesUploaded: 1, BytesTransferred: size,
		ResumedBytes: verifiedResumed, ChunksTransferred: chunksUploaded, Digest: digest, ModTimePreserved: preserved,
	}, nil
}

func commitUploadedStage(ctx context.Context, rfs ports.RemoteFSPort, p SingleUploadParams) (bool, error) {
	var err error
	if p.ApplyPerm {
		err = rfs.Chmod(ctx, p.StagePath, p.Perm)
	}
	if err == nil {
		err = rfs.RenameAtomic(ctx, p.StagePath, p.FinalDest, p.RenameSpec)
	}
	if err != nil {
		return false, err
	}
	if mt, ok := p.ModTime.Get(); p.PreserveTimes && ok {
		err = rfs.Chtimes(ctx, p.FinalDest, mt, mt)
		return err == nil, err
	}
	return false, nil
}

type PlanRecursiveUploadOutcome struct {
	IsRegular          bool
	SkippedRootSymlink bool
	RegularSize        int64
	RootRemote         pathalg.RemotePath
	Plan               *xfrcore.RecursiveUploadPlan
}

func PlanScopedRecursiveUpload(ctx context.Context, scopedFS ports.ScopedRootFS, rfs ports.RemoteFSPort, p DirUploadParams) (PlanRecursiveUploadOutcome, error) {
	var out PlanRecursiveUploadOutcome
	err := scopedFS.WithRoot(p.ScopedRoot, func(root ports.RootHandle) error {
		lstat, sErr := root.Lstat(p.ScopedPath)
		if sErr != nil {
			return sErr
		}
		switch {
		case lstat.IsSymlink():
			if p.SymlinkPolicy == pathalg.SymlinkSkip {
				out.SkippedRootSymlink = true
				return nil
			}
			return domi18n.WrapS(
				xfrcore.ErrSymlinkPolicyDenied,
				ports.ErrSymlinkRejected,
				domi18n.KeyUCTransferSymlinkPol,
				domi18n.Str("policy", p.SymlinkPolicy.String()),
				domi18n.BoundStr("path", p.ScopedPath.String()),
			)
		case lstat.IsRegular():
			out.IsRegular, out.RegularSize = true, lstat.Size()
			return nil
		case lstat.IsDir():
			return planUploadDirInRoot(ctx, rfs, root, lstat, p, &out)
		default:
			return domi18n.EF(
				ports.ErrNotRegularFile,
				domi18n.KeyCommonPathForbidden,
				domi18n.BoundStr("path", p.ScopedPath.String()),
				domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyUCTransferReasonNotRegular)),
			)
		}
	})
	return out, err
}

func planUploadDirInRoot(
	ctx context.Context,
	rfs ports.RemoteFSPort,
	//xops:borrowed
	root ports.RootHandle,
	rootStat ports.LocalFileInfo,
	p DirUploadParams,
	out *PlanRecursiveUploadOutcome,
) error {
	rootRemote, err := remotecanon.ResolveUploadTarget(ctx, rfs, p.RemoteDest, p.SourceBase, p.ExpandIntoDir, false, true, xfrcore.ErrInvalidRequest)
	if err == nil {
		err = remotecanon.VerifyPathAuthorized(ctx, p.StrictPaths, rfs, p.Binding, rootRemote, canonSentinels())
	}
	if err == nil && p.NoClobber {
		if exists, _, iErr := remotecanon.InspectUploadTarget(ctx, rfs, rootRemote); iErr != nil {
			err = iErr
		} else if exists {
			err = domi18n.EF(
				ports.ErrAlreadyExists,
				domi18n.KeyCommonPathForbidden,
				domi18n.BoundStr("path", rootRemote.String()),
				domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyUCTransferReasonNoClobber)),
			)
		}
	}
	pl := &xfrcore.RecursiveUploadPlan{MaxFiles: p.MaxFiles, MaxBytes: p.MaxBytes, SymlinkPolicy: p.SymlinkPolicy, Flavor: p.LocalFlavor}
	if err == nil {
		err = xfrcore.WalkLocalUploadTree(ctx, root, p.ScopedPath, rootStat, rootRemote, p.PreserveMode, pl)
	}
	if err != nil {
		return err
	}
	if cErr := pathalg.CheckPathCollisions(pl.AllLocal); cErr != nil {
		return domi18n.WrapSentinel(xfrcore.ErrSymlinkPolicyDenied, cErr)
	}
	out.RootRemote, out.Plan = rootRemote, pl
	return nil
}

type uploadFileJob struct {
	file      xfrcore.PlannedUploadFile
	stagePath pathalg.RemotePath
}

func ExecuteUploadDirectoryTree(
	ctx context.Context,
	scopedFS ports.ScopedRootFS,
	rfs ports.RemoteFSPort,
	emitter *xfrcore.Emitter,
	rootRemote pathalg.RemotePath,
	pl *xfrcore.RecursiveUploadPlan,
	p DirUploadParams,
) (UploadSummary, error) {
	if err := filterUploadOverwriteConflicts(ctx, rfs, pl, p); err != nil {
		return UploadSummary{}, err
	}
	out := UploadSummary{RemotePath: rootRemote, SymlinksSkipped: pl.SymlinksSkipped, FilesSkipped: pl.FilesSkipped}
	if err := createRemoteUploadDirs(ctx, rfs, pl.Dirs, p, &out); err != nil {
		return out, err
	}
	if len(pl.Files) > 0 {
		if err := uploadPlannedFilesConcurrent(ctx, scopedFS, rfs, emitter, pl, p, &out); err != nil {
			return out, err
		}
	}
	if p.PreserveTimes {
		if err := xfrcore.ApplyDirTimesOrdered(pl.Dirs, func(a, b xfrcore.PlannedUploadDir) int {
			return cmp.Or(cmp.Compare(strings.Count(b.Remote.String(), "/"), strings.Count(a.Remote.String(), "/")), a.Remote.Compare(b.Remote))
		}, func(d xfrcore.PlannedUploadDir) time.Time { return d.ModTime }, func(d xfrcore.PlannedUploadDir, mt time.Time) error {
			return rfs.Chtimes(ctx, d.Remote, mt, mt)
		}, &out.ModTimePreserved); err != nil {
			return out, err
		}
	}
	return out, nil
}

func createRemoteUploadDirs(ctx context.Context, rfs ports.RemoteFSPort, dirs []xfrcore.PlannedUploadDir, p DirUploadParams, out *UploadSummary) error {
	sent := canonSentinels()
	for _, d := range dirs {
		if err := remotecanon.VerifyPathAuthorized(ctx, p.StrictPaths, rfs, p.Binding, d.Remote, sent); err != nil {
			return err
		}
		if exists, isDir, err := remotecanon.InspectUploadTarget(ctx, rfs, d.Remote); err != nil || (exists && !isDir) {
			if err != nil {
				return err
			}
			return domi18n.EF(
				ports.ErrAlreadyExists,
				domi18n.KeyCommonPathForbidden,
				domi18n.BoundStr("path", d.Remote.String()),
				domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyUCTransferReasonExistsNonDir)),
			)
		}
		if err := rfs.MkdirAll(ctx, d.Remote, d.Perm); err != nil {
			return err
		}
		out.DirsCreated++
	}
	return nil
}

type uploadCounters struct {
	files, bytes, resumed, chunks atomic.Int64
	modPres                       atomic.Bool
}

func (c *uploadCounters) record(res UploadSummary) {
	c.files.Add(1)
	c.bytes.Add(res.BytesTransferred)
	c.resumed.Add(res.ResumedBytes)
	c.chunks.Add(res.ChunksTransferred)
	if res.ModTimePreserved {
		c.modPres.Store(true)
	}
}

func (c *uploadCounters) apply(out *UploadSummary) {
	out.FilesUploaded += int(c.files.Load())
	out.BytesTransferred += c.bytes.Load()
	out.ResumedBytes += c.resumed.Load()
	out.ChunksTransferred += c.chunks.Load()
	out.ModTimePreserved = out.ModTimePreserved || c.modPres.Load()
}

func buildUploadJobs(files []xfrcore.PlannedUploadFile, p DirUploadParams) ([]uploadFileJob, error) {
	jobs := make([]uploadFileJob, len(files))
	for i, f := range files {
		sp, err := p.BuildStagePath(f.Remote, p.Resume)
		if err != nil {
			return nil, err
		}
		jobs[i] = uploadFileJob{file: f, stagePath: sp}
	}
	return jobs, nil
}

func uploadPlannedFilesConcurrent(
	ctx context.Context,
	scopedFS ports.ScopedRootFS,
	rfs ports.RemoteFSPort,
	emitter *xfrcore.Emitter,
	pl *xfrcore.RecursiveUploadPlan,
	p DirUploadParams,
	out *UploadSummary,
) error {
	limits, err := ports.NewReadLimits(int64(fsm.MaxTransferBytes))
	if err != nil {
		return err
	}
	jobs, err := buildUploadJobs(pl.Files, p)
	if err != nil {
		return err
	}
	workers := min(max(p.Concurrency, 1), len(jobs))
	chunkConc := max(1, p.Concurrency/workers)
	dirProg := xfrcore.NewDirProgress(pl.TotalBytes, uint32(len(jobs)))
	var cnt uploadCounters
	jobsCh := make(chan uploadFileJob, workers)
	runErr := conc.RunWait(ctx, func(wCtx context.Context, n *conc.Nursery) error {
		for range workers {
			if gErr := n.Go(func(c context.Context) error {
				return runUploadFileLoop(c, scopedFS, rfs, emitter, jobsCh, limits, chunkConc, dirProg, p, &cnt)
			}); gErr != nil {
				close(jobsCh)
				return gErr
			}
		}
		return feedJobs(wCtx, jobsCh, jobs)
	})
	cnt.apply(out)
	return runErr
}

func runUploadFileLoop(
	ctx context.Context,
	scopedFS ports.ScopedRootFS,
	rfs ports.RemoteFSPort,
	emitter *xfrcore.Emitter,
	jobsCh <-chan uploadFileJob,
	limits ports.ReadLimits,
	chunkConc int,
	dirProg *xfrcore.DirProgress,
	p DirUploadParams,
	cnt *uploadCounters,
) error {
	for job := range jobsCh {
		if err := ctx.Err(); err != nil {
			return err
		}
		res, err := uploadOneFileWorker(ctx, scopedFS, rfs, emitter, job, limits, chunkConc, dirProg, p)
		if err != nil {
			return err
		}
		cnt.record(res)
	}
	return nil
}

func feedJobs[T any](ctx context.Context, ch chan<- T, jobs []T) error {
	defer close(ch)
	for _, job := range jobs {
		select {
		case ch <- job:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

func checkUploadTargetAvailable(ctx context.Context, rfs ports.RemoteFSPort, remote pathalg.RemotePath, noClobber bool) error {
	exists, isDir, err := remotecanon.InspectUploadTarget(ctx, rfs, remote)
	if err != nil {
		return err
	}
	if !exists {
		return nil
	}
	if isDir {
		return domi18n.EF(
			ports.ErrRemoteIsDir,
			domi18n.KeyCommonPathForbidden,
			domi18n.BoundStr("path", remote.String()),
			domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyUCTransferReasonTargetIsDir)),
		)
	}
	if noClobber {
		return domi18n.EF(
			ports.ErrAlreadyExists,
			domi18n.KeyCommonPathForbidden,
			domi18n.BoundStr("path", remote.String()),
			domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyUCTransferReasonAlreadyExist)),
		)
	}
	return nil
}

func uploadOneFileWorker(
	ctx context.Context,
	scopedFS ports.ScopedRootFS,
	rfs ports.RemoteFSPort,
	emitter *xfrcore.Emitter,
	job uploadFileJob,
	limits ports.ReadLimits,
	chunkConc int,
	dirProg *xfrcore.DirProgress,
	p DirUploadParams,
) (UploadSummary, error) {
	f := job.file
	if err := checkUploadTargetAvailable(ctx, rfs, f.Remote, p.NoClobber); err != nil {
		return UploadSummary{}, err
	}
	if err := remotecanon.VerifyPathAuthorized(ctx, p.StrictPaths, rfs, p.Binding, f.Remote, canonSentinels()); err != nil {
		return UploadSummary{}, err
	}
	perm := p.Perm
	if p.PreserveMode && !p.HasExplicitPerm && f.Perm != 0 {
		perm = f.Perm
	}
	modTime := algebraic.None[time.Time]()
	if p.PreserveTimes && xfrcore.ValidRFC3339(f.ModTime) {
		modTime = algebraic.Some(f.ModTime)
	}
	fp := SingleUploadParams{
		FinalDest: f.Remote, StagePath: job.stagePath, RenameSpec: p.RenameSpec,
		Perm: perm, ApplyPerm: p.ApplyPerm, Resume: p.Resume, PreserveTimes: p.PreserveTimes, ModTime: modTime,
		ChunkSize: p.ChunkSize, Concurrency: chunkConc, TransferID: p.TransferID, StartedAt: p.StartedAt,
		DirProgress: dirProg, FilePath: f.Local.String(),
	}
	var res UploadSummary
	err := scopedFS.WithRoot(p.ScopedRoot, func(fileRoot ports.RootHandle) error {
		return fileRoot.WithReadRegular(f.Local, limits, func(r ports.BoundedReadHandle, size int64) error {
			var uErr error
			res, uErr = UploadFromBoundedReader(ctx, rfs, emitter, r, size, fp)
			if uErr == nil {
				dirProg.MarkFileCompleted(ctx, emitter, p.TransferID, fsm.TransferDirectionUpload, f.Local.String(), uint64(size), p.StartedAt, "uploading")
			}
			return uErr
		})
	})
	return res, err
}
