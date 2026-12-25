package xfrtree

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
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

type SingleDownloadParams struct {
	RemoteSource   pathalg.RemotePath
	RemoteStat     ports.RemoteFileStat
	LocalDest      pathalg.LocalRootedDest
	StageDest      algebraic.Option[pathalg.LocalRootedDest]
	NoClobber      bool
	Resume         bool
	PreserveTimes  bool
	ExpectedDigest algebraic.Option[security.Digest]
	ChunkSize      int64
	Concurrency    int
	TransferID     security.OperationID
	StartedAt      time.Time
	StrictPaths    bool
	AuthBinding    security.OperationBinding
	Entropy        ports.Entropy
	DirProgress    *xfrcore.DirProgress
	FilePath       string
}

type DownloadSummary struct {
	LocalDest                                                                    pathalg.LocalRootedDest
	FilesDownloaded, DirsCreated, SymlinksCreated, SymlinksSkipped, FilesSkipped int
	BytesTransferred, ResumedBytes, ChunksTransferred                            int64
	Digest                                                                       algebraic.Option[security.Digest]
	ModTimePreserved                                                             bool
}

type DirDownloadParams struct {
	RemoteSource    pathalg.RemotePath
	LocalRoot       pathalg.LocalDir
	LocalDest       pathalg.LocalRootedDest
	NoClobber       bool
	OverwritePolicy xfrcore.OverwritePolicy
	Interaction     ports.InteractionPort
	OverwritePrompt xfrcore.OverwritePromptFunc
	PreserveTimes   bool
	SymlinkPolicy   pathalg.SymlinkPolicy
	ChunkSize       int64
	Concurrency     int
	MaxFiles        int
	MaxBytes        uint64
	TransferID      security.OperationID
	StartedAt       time.Time
	StrictPaths     bool
	AuthBinding     security.OperationBinding
	LocalFlavor     pathalg.LocalPathFlavor
	Entropy         ports.Entropy
}

func DownloadFileIntoRoot(
	ctx context.Context,
	rfs ports.RemoteFSPort,
	//xops:borrowed
	root ports.RootHandle,
	emitter *xfrcore.Emitter,
	p SingleDownloadParams,
) (bytesN, resumedN, chunksN int64, dig security.Digest, modPres bool, err error) {
	st := p.RemoteStat
	fileSize := st.Size()
	if err = xfrcore.CheckLocalNoClobber(root, p.LocalDest, p.NoClobber); err != nil {
		return 0, 0, 0, dig, false, err
	}
	stageDest, err := resolveDownloadStageDest(p)
	var resumeOffset int64
	if err == nil {
		resumeOffset, err = resolveVerifiedResumeOffset(ctx, rfs, root, stageDest, fileSize, p)
	}
	if err != nil {
		return 0, 0, 0, dig, false, err
	}
	committed, dropStage := false, false
	defer func() { xfrcore.RemoveLocalIf(root, stageDest, (!committed && !p.Resume) || dropStage) }()
	if chunksN, err = xfrcore.StreamDownloadChunks(ctx, rfs, root, emitter, stageDest, fileSize, resumeOffset, xfrcore.DownloadChunkParams{
		RemoteSource: p.RemoteSource, RemotePerm: st.Perm(), ChunkSize: p.ChunkSize, Concurrency: p.Concurrency,
		TransferID: p.TransferID, StartedAt: p.StartedAt, DirProgress: p.DirProgress, FilePath: p.FilePath,
	}); err == nil {
		dig, err = xfrcore.HashLocalStagedFile(root, stageDest, fileSize)
	}
	if err != nil {
		return 0, 0, 0, dig, false, err
	}
	if expDig, ok := p.ExpectedDigest.Get(); ok && !expDig.Equal(dig) {
		dropStage = true
		return 0, 0, 0, dig, false, domi18n.EF(
			xfrcore.ErrDigestMismatch,
			domi18n.KeyCommonMismatch,
			domi18n.Str("field", "sha256"),
			domi18n.Str("expected", expDig.String()),
			domi18n.Str("actual", dig.String()),
		)
	}
	if err = remotecanon.VerifyDownloadSource(ctx, p.StrictPaths, rfs, p.AuthBinding, p.RemoteSource, st.Anchor(), fileSize, st.ModTime(), canonSentinels()); err != nil {
		dropStage = true
		return 0, 0, 0, dig, false, err
	}
	if err = root.Rename(stageDest, p.LocalDest); err != nil {
		return 0, 0, 0, dig, false, err
	}
	committed = true
	if mt := st.ModTime(); p.PreserveTimes && xfrcore.ValidRFC3339(mt) {
		err = root.Chtimes(p.LocalDest, mt, mt)
		modPres = err == nil
	}
	return fileSize, resumeOffset, chunksN, dig, modPres, err
}

func resolveDownloadStageDest(p SingleDownloadParams) (pathalg.LocalRootedDest, error) {
	if pre, ok := p.StageDest.Get(); ok {
		return pre, nil
	}
	st := p.RemoteStat
	key := fmt.Sprintf("%s|%s|%d|%d|%d|%d", p.LocalDest, p.RemoteSource, st.Size(), st.ModTime().UTC().UnixNano(), st.Anchor().Dev(), st.Anchor().Ino())
	token, err := xfrcore.StageToken(p.Entropy, "xops.scp.download.v2", key, p.Resume)
	if err != nil {
		return algebraic.Zero[pathalg.LocalRootedDest](), err
	}
	return xfrcore.MakeLocalStageDest(p.LocalDest, token)
}

type downloadFileJob struct {
	file      xfrcore.PlannedFile
	stageDest pathalg.LocalRootedDest
}

func DownloadDirectoryTree(
	ctx context.Context,
	scopedFS ports.ScopedRootFS,
	rfs ports.RemoteFSPort,
	emitter *xfrcore.Emitter,
	rootStat ports.RemoteFileStat,
	p DirDownloadParams,
) (DownloadSummary, error) {
	pl := xfrcore.NewRecursiveDownloadPlan(p.MaxFiles, p.MaxBytes)
	pl.Flavor = p.LocalFlavor
	pl.StrictPaths = p.StrictPaths
	pl.AuthBinding = p.AuthBinding
	if err := xfrcore.WalkRemoteDirTree(ctx, rfs, p.RemoteSource, rootStat, p.LocalDest, p.SymlinkPolicy, pl); err != nil {
		return DownloadSummary{}, err
	}
	if err := xfrcore.ValidateRecursivePlan(pl); err != nil {
		return DownloadSummary{}, err
	}
	if !p.NoClobber {
		if err := validateSymlinksAgainstLocalRoot(scopedFS, p.LocalRoot, p.LocalFlavor, pl.Symlinks, false); err != nil {
			return DownloadSummary{}, err
		}
	}
	if err := filterDownloadOverwriteConflicts(ctx, scopedFS, pl, p); err != nil {
		return DownloadSummary{}, err
	}
	if err := validateSymlinksAgainstLocalRoot(scopedFS, p.LocalRoot, p.LocalFlavor, pl.Symlinks, p.NoClobber); err != nil {
		return DownloadSummary{}, err
	}
	out := DownloadSummary{LocalDest: p.LocalDest, SymlinksSkipped: pl.SymlinksSkipped, FilesSkipped: pl.FilesSkipped}
	if err := scopedFS.WithRoot(p.LocalRoot, func(root ports.RootHandle) error {
		return xfrcore.CreatePlannedDirsAndSymlinks(root, pl.Dirs, nil, p.NoClobber, &out.DirsCreated, &out.SymlinksCreated)
	}); err != nil {
		return out, err
	}
	if len(pl.Files) > 0 {
		if err := downloadPlannedFilesConcurrent(ctx, scopedFS, rfs, emitter, pl, p, &out); err != nil {
			return out, err
		}
	}
	if len(pl.Symlinks) > 0 || p.PreserveTimes {
		if err := finalizeDownloadedTree(scopedFS, pl, p, &out); err != nil {
			return out, err
		}
	}
	return out, nil
}

func finalizeDownloadedTree(scopedFS ports.ScopedRootFS, pl *xfrcore.RecursiveDownloadPlan, p DirDownloadParams, out *DownloadSummary) error {
	return scopedFS.WithRoot(p.LocalRoot, func(root ports.RootHandle) error {
		if len(pl.Symlinks) > 0 {
			if err := preparePlannedSymlinksInRoot(root, pl.Symlinks, p.NoClobber); err != nil {
				return err
			}
			if err := validateSymlinksInRootHandle(root, p.LocalFlavor, pl.Symlinks, p.NoClobber); err != nil {
				return err
			}
			if err := xfrcore.CreatePlannedDirsAndSymlinks(root, nil, pl.Symlinks, p.NoClobber, &out.DirsCreated, &out.SymlinksCreated); err != nil {
				return err
			}
		}
		if p.PreserveTimes {
			return xfrcore.ApplyDirTimesOrdered(pl.Dirs, func(a, b xfrcore.PlannedDir) int {
				return cmp.Or(cmp.Compare(b.Local.Depth(), a.Local.Depth()), a.Local.Compare(b.Local))
			}, func(d xfrcore.PlannedDir) time.Time { return d.ModTime }, func(d xfrcore.PlannedDir, mt time.Time) error { return root.Chtimes(d.Local, mt, mt) }, &out.ModTimePreserved)
		}
		return nil
	})
}

type downloadCounters struct {
	files, bytes, resumed, chunks atomic.Int64
	modPres                       atomic.Bool
}

func (c *downloadCounters) record(b, res, ch int64, mod bool) {
	c.files.Add(1)
	c.bytes.Add(b)
	c.resumed.Add(res)
	c.chunks.Add(ch)
	if mod {
		c.modPres.Store(true)
	}
}

func (c *downloadCounters) apply(out *DownloadSummary) {
	out.FilesDownloaded += int(c.files.Load())
	out.BytesTransferred += c.bytes.Load()
	out.ResumedBytes += c.resumed.Load()
	out.ChunksTransferred += c.chunks.Load()
	out.ModTimePreserved = out.ModTimePreserved || c.modPres.Load()
}

func buildDownloadJobs(files []xfrcore.PlannedFile, entropy ports.Entropy) ([]downloadFileJob, error) {
	jobs := make([]downloadFileJob, len(files))
	for i, f := range files {
		sd, err := resolveDownloadStageDest(SingleDownloadParams{
			RemoteSource: f.Remote, RemoteStat: f.Stat, LocalDest: f.Local, Resume: false, Entropy: entropy,
		})
		if err != nil {
			return nil, err
		}
		jobs[i] = downloadFileJob{file: f, stageDest: sd}
	}
	return jobs, nil
}

func downloadPlannedFilesConcurrent(
	ctx context.Context,
	scopedFS ports.ScopedRootFS,
	rfs ports.RemoteFSPort,
	emitter *xfrcore.Emitter,
	pl *xfrcore.RecursiveDownloadPlan,
	p DirDownloadParams,
	out *DownloadSummary,
) error {
	jobs, err := buildDownloadJobs(pl.Files, p.Entropy)
	if err != nil {
		return err
	}
	workers := min(max(p.Concurrency, 1), len(jobs))
	chunkConc := max(1, p.Concurrency/workers)
	dirProg := xfrcore.NewDirProgress(pl.TotalBytes, uint32(len(jobs)))
	var cnt downloadCounters
	jobsCh := make(chan downloadFileJob, workers)
	runErr := conc.RunWait(ctx, func(wCtx context.Context, n *conc.Nursery) error {
		for range workers {
			if gErr := n.Go(func(c context.Context) error {
				return runDownloadFileLoop(c, scopedFS, rfs, emitter, jobsCh, chunkConc, dirProg, p, &cnt)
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

func runDownloadFileLoop(
	ctx context.Context,
	scopedFS ports.ScopedRootFS,
	rfs ports.RemoteFSPort,
	emitter *xfrcore.Emitter,
	jobsCh <-chan downloadFileJob,
	chunkConc int,
	dirProg *xfrcore.DirProgress,
	p DirDownloadParams,
	cnt *downloadCounters,
) error {
	for job := range jobsCh {
		if err := ctx.Err(); err != nil {
			return err
		}
		b, res, ch, mod, err := downloadOneFileWorker(ctx, scopedFS, rfs, emitter, job, chunkConc, dirProg, p)
		if err != nil {
			return err
		}
		cnt.record(b, res, ch, mod)
	}
	return nil
}

func downloadOneFileWorker(
	ctx context.Context,
	scopedFS ports.ScopedRootFS,
	rfs ports.RemoteFSPort,
	emitter *xfrcore.Emitter,
	job downloadFileJob,
	chunkConc int,
	dirProg *xfrcore.DirProgress,
	p DirDownloadParams,
) (bytesN, resumedN, chunksN int64, modPres bool, err error) {
	f := job.file
	sp := SingleDownloadParams{
		RemoteSource: f.Remote, RemoteStat: f.Stat, LocalDest: f.Local, StageDest: algebraic.Some(job.stageDest),
		NoClobber: p.NoClobber, Resume: false, PreserveTimes: p.PreserveTimes,
		ChunkSize: p.ChunkSize, Concurrency: chunkConc, TransferID: p.TransferID, StartedAt: p.StartedAt,
		StrictPaths: p.StrictPaths, AuthBinding: p.AuthBinding, Entropy: p.Entropy,
		DirProgress: dirProg, FilePath: f.Local.String(),
	}
	err = scopedFS.WithRoot(p.LocalRoot, func(fileRoot ports.RootHandle) error {
		var dErr error
		bytesN, resumedN, chunksN, _, modPres, dErr = DownloadFileIntoRoot(ctx, rfs, fileRoot, emitter, sp)
		if dErr == nil {
			dirProg.MarkFileCompleted(ctx, emitter, p.TransferID, fsm.TransferDirectionDownload, f.Local.String(), uint64(f.Stat.Size()), p.StartedAt, "downloading")
		}
		return dErr
	})
	return bytesN, resumedN, chunksN, modPres, err
}

func ReadAndValidateContainedSymlink(
	ctx context.Context,
	rfs ports.RemoteFSPort,
	remoteSrc pathalg.RemotePath,
	localDest pathalg.LocalRootedDest,
) (string, error) {
	target, err := rfs.ReadLink(ctx, remoteSrc)
	if err != nil {
		return "", err
	}
	if vErr := pathalg.ValidateContainedSymlink(target, localDest.Depth()-1); vErr != nil {
		return "", domi18n.WrapSentinel(xfrcore.ErrSymlinkPolicyDenied, vErr)
	}
	return target, nil
}

const (
	maxLocalSymlinkScanDepth   = 64
	maxLocalSymlinkScanEntries = 65536
)

type localSymlinkReader interface {
	ReadLink(dest pathalg.LocalRootedDest) (string, error)
}

func resolveVerifiedResumeOffset(
	ctx context.Context,
	rfs ports.RemoteFSPort,
	//xops:borrowed
	root ports.RootHandle,
	stageDest pathalg.LocalRootedDest,
	fileSize int64,
	p SingleDownloadParams,
) (int64, error) {
	resumeOffset, err := xfrcore.CalcResumeOffset(fileSize, p.ChunkSize, p.Resume, func() (int64, bool, error) {
		ls, sErr := root.Lstat(stageDest)
		return ls.Size(), ls.IsRegular(), sErr
	}, func() error { return root.Remove(stageDest) })
	if err != nil || resumeOffset == 0 || p.ExpectedDigest.IsSome() {
		return resumeOffset, err
	}
	verified, err := verifyLocalResumePrefix(ctx, rfs, root, stageDest, fileSize, resumeOffset, p.RemoteSource, p.ChunkSize)
	if err != nil {
		return 0, err
	}
	if verified < resumeOffset && verified == 0 {
		if rmErr := root.Remove(stageDest); rmErr != nil && !errors.Is(rmErr, ports.ErrNotFound) {
			return 0, rmErr
		}
	}
	return verified, nil
}

func verifyLocalResumePrefix(
	ctx context.Context,
	rfs ports.RemoteFSPort,
	//xops:borrowed
	root ports.RootHandle,
	stageDest pathalg.LocalRootedDest,
	fileSize, resumeOffset int64,
	remoteSource pathalg.RemotePath,
	chunkSize int64,
) (int64, error) {
	limits, err := ports.NewReadLimits(max(fileSize, 1))
	if err != nil {
		return 0, err
	}
	var verified int64
	err = root.WithReadRegular(stageDest, limits, func(r ports.BoundedReadHandle, size int64) error {
		if size < resumeOffset {
			return nil
		}
		localBuf := make([]byte, min(chunkSize, resumeOffset))
		for off := int64(0); off < resumeOffset; off += chunkSize {
			if err := ctx.Err(); err != nil {
				return err
			}
			n := min(chunkSize, resumeOffset-off)
			if _, rErr := io.ReadFull(r, localBuf[:n]); rErr != nil {
				if errors.Is(rErr, io.EOF) || errors.Is(rErr, io.ErrUnexpectedEOF) {
					return nil
				}
				return rErr
			}
			remoteChunk, rErr := remotecanon.ReadChunkExact(ctx, rfs, remoteSource, off, n)
			if rErr != nil {
				return rErr
			}
			if !bytes.Equal(localBuf[:n], remoteChunk) {
				return nil
			}
			verified = off + n
		}
		return nil
	})
	if errors.Is(err, ports.ErrNotFound) {
		return 0, nil
	}
	return verified, err
}

// preparePlannedSymlinksInRoot validates NoClobber and directory conflicts across all planned
// symlinks upfront, and under overwrite mode removes all pre-existing non-dir entries at
// planned symlink destinations before any new symlink is created so old and new symlinks never
// transiently form an escaping chain.
func preparePlannedSymlinksInRoot(
	//xops:borrowed
	root ports.RootHandle,
	symlinks []xfrcore.PlannedSymlink,
	noClobber bool,
) error {
	toRemove := make([]pathalg.LocalRootedDest, 0, len(symlinks))
	for _, sl := range symlinks {
		st, err := root.Lstat(sl.Local)
		if errors.Is(err, ports.ErrNotFound) {
			continue
		}
		if err != nil {
			return err
		}
		if noClobber {
			return domi18n.EF(
				ports.ErrAlreadyExists,
				domi18n.KeyCommonPathForbidden,
				domi18n.BoundStr("path", sl.Local.String()),
				domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyUCTransferReasonAlreadyExist)),
			)
		}
		if st.IsDir() {
			return domi18n.EF(
				ports.ErrRemoteIsDir,
				domi18n.KeyCommonPathForbidden,
				domi18n.BoundStr("path", sl.Local.String()),
				domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyUCTransferReasonLinkOverDir)),
			)
		}
		toRemove = append(toRemove, sl.Local)
	}
	for _, dest := range toRemove {
		if err := root.Remove(dest); err != nil && !errors.Is(err, ports.ErrNotFound) {
			return err
		}
	}
	return nil
}

func validateSymlinksAgainstLocalRoot(
	scopedFS ports.ScopedRootFS,
	localRoot pathalg.LocalDir,
	flavor pathalg.LocalPathFlavor,
	planned []xfrcore.PlannedSymlink,
	noClobber bool,
) error {
	if len(planned) == 0 {
		return nil
	}
	return scopedFS.WithRoot(localRoot, func(root ports.RootHandle) error {
		return validateSymlinksInRootHandle(root, flavor, planned, noClobber)
	})
}

func validateSymlinksInRootHandle(
	//xops:borrowed
	root ports.RootHandle,
	flavor pathalg.LocalPathFlavor,
	planned []xfrcore.PlannedSymlink,
	noClobber bool,
) error {
	if len(planned) == 0 {
		return nil
	}
	overwritten := make(map[string]struct{}, len(planned))
	combined := make([]pathalg.SymlinkBinding, 0, len(planned))
	for _, sl := range planned {
		if noClobber {
			if err := xfrcore.CheckLocalNoClobber(root, sl.Local, true); err != nil {
				return err
			}
		} else {
			overwritten[sl.Local.String()] = struct{}{}
		}
		b, err := pathalg.NewSymlinkBinding(sl.Local, sl.Target)
		if err != nil {
			return domi18n.WrapSentinel(xfrcore.ErrSymlinkPolicyDenied, err)
		}
		combined = append(combined, b)
	}
	existing, err := collectExistingLocalSymlinks(root, flavor, overwritten)
	if err != nil {
		return err
	}
	combined = append(combined, existing...)
	if err := pathalg.ValidateContainedSymlinkSet(combined); err != nil {
		return domi18n.WrapSentinel(xfrcore.ErrSymlinkPolicyDenied, err)
	}
	return nil
}

type localSymlinkScanFrame struct {
	dir   algebraic.Option[pathalg.LocalRootedDest]
	depth int
}

type localSymlinkScanner struct {
	flavor      pathalg.LocalPathFlavor
	overwritten map[string]struct{}
	stack       []localSymlinkScanFrame
	bindings    []pathalg.SymlinkBinding
	scanned     int
}

func collectExistingLocalSymlinks(
	//xops:borrowed
	root ports.RootHandle,
	flavor pathalg.LocalPathFlavor,
	overwritten map[string]struct{},
) ([]pathalg.SymlinkBinding, error) {
	reader, hasReadLink := root.(localSymlinkReader)
	sc := &localSymlinkScanner{
		flavor:      flavor,
		overwritten: overwritten,
		stack:       []localSymlinkScanFrame{{dir: algebraic.None[pathalg.LocalRootedDest](), depth: 0}},
	}
	for len(sc.stack) > 0 {
		frame := sc.stack[len(sc.stack)-1]
		sc.stack = sc.stack[:len(sc.stack)-1]
		entries, err := root.ReadDir(frame.dir)
		if err != nil {
			return nil, err
		}
		for _, ent := range entries {
			if err := sc.visitEntry(reader, hasReadLink, frame, ent); err != nil {
				return nil, err
			}
		}
	}
	return sc.bindings, nil
}

func (sc *localSymlinkScanner) visitEntry(reader localSymlinkReader, hasReadLink bool, frame localSymlinkScanFrame, ent ports.LocalDirEntry) error {
	sc.scanned++
	if sc.scanned > maxLocalSymlinkScanEntries {
		return domi18n.WrapSentinel(
			xfrcore.ErrSymlinkPolicyDenied,
			domi18n.E(domi18n.KeyCommonCountLimit, domi18n.Str("kind", "local_symlink_scan"), domi18n.Int("count", sc.scanned), domi18n.Int("limit", maxLocalSymlinkScanEntries)),
		)
	}
	child, err := joinLocalChild(frame.dir, ent.Name(), sc.flavor)
	if err != nil {
		if ent.IsSymlink() || ent.IsDir() {
			return domi18n.WrapSentinel(xfrcore.ErrSymlinkPolicyDenied, err)
		}
		return nil
	}
	if ent.IsSymlink() {
		return sc.recordSymlink(reader, hasReadLink, child)
	}
	if ent.IsDir() {
		return sc.enqueueDir(child, frame.depth+1)
	}
	return nil
}

func (sc *localSymlinkScanner) recordSymlink(reader localSymlinkReader, hasReadLink bool, child pathalg.LocalRootedDest) error {
	if _, skip := sc.overwritten[child.String()]; skip {
		return nil
	}
	if !hasReadLink {
		return domi18n.WrapS(
			xfrcore.ErrSymlinkPolicyDenied,
			ports.ErrUnsupported,
			domi18n.KeyUCTransferSymlinkPol,
			domi18n.Str("policy", pathalg.SymlinkContainedRelative.String()),
			domi18n.BoundStr("path", child.String()),
		)
	}
	target, rErr := reader.ReadLink(child)
	if rErr != nil {
		return domi18n.WrapSentinel(xfrcore.ErrSymlinkPolicyDenied, rErr)
	}
	b, bErr := pathalg.NewSymlinkBinding(child, target)
	if bErr != nil {
		return domi18n.WrapSentinel(xfrcore.ErrSymlinkPolicyDenied, bErr)
	}
	sc.bindings = append(sc.bindings, b)
	return nil
}

func (sc *localSymlinkScanner) enqueueDir(child pathalg.LocalRootedDest, nextDepth int) error {
	if nextDepth > maxLocalSymlinkScanDepth {
		return domi18n.WrapSentinel(
			xfrcore.ErrSymlinkPolicyDenied,
			domi18n.E(domi18n.KeyCommonCountLimit, domi18n.Str("kind", "local_symlink_scan_depth"), domi18n.Int("count", nextDepth), domi18n.Int("limit", maxLocalSymlinkScanDepth)),
		)
	}
	sc.stack = append(sc.stack, localSymlinkScanFrame{dir: algebraic.Some(child), depth: nextDepth})
	return nil
}

func joinLocalChild(parent algebraic.Option[pathalg.LocalRootedDest], name string, flavor pathalg.LocalPathFlavor) (pathalg.LocalRootedDest, error) {
	eff := xfrcore.EffectiveLocalFlavor(flavor)
	if p, ok := parent.Get(); ok {
		return p.JoinComponentFor(name, eff)
	}
	return pathalg.ParseLocalRootedDestFor(name, eff)
}

func WriteValidatedSingleSymlink(
	scopedFS ports.ScopedRootFS,
	localRoot pathalg.LocalDir,
	localDest pathalg.LocalRootedDest,
	target string,
	noClobber bool,
) error {
	flavor := ports.LocalPathFlavorOf(scopedFS)
	return scopedFS.WithRoot(localRoot, func(root ports.RootHandle) error {
		if err := xfrcore.CheckLocalNoClobber(root, localDest, noClobber); err != nil {
			return err
		}
		if err := validateSymlinksInRootHandle(root, flavor, []xfrcore.PlannedSymlink{{Local: localDest, Target: target}}, noClobber); err != nil {
			return err
		}
		if e := xfrcore.EnsureParentLocalDir(root, localDest); e != nil {
			return e
		}
		return xfrcore.CreateLocalSymlink(root, localDest, target, noClobber)
	})
}

func DownloadSingleSymlink(
	ctx context.Context,
	scopedFS ports.ScopedRootFS,
	rfs ports.RemoteFSPort,
	remoteSrc pathalg.RemotePath,
	localRoot pathalg.LocalDir,
	localDest pathalg.LocalRootedDest,
	symPolicy pathalg.SymlinkPolicy,
	noClobber bool,
) error {
	if symPolicy != pathalg.SymlinkContainedRelative {
		return domi18n.WrapS(
			xfrcore.ErrSymlinkPolicyDenied,
			ports.ErrSymlinkRejected,
			domi18n.KeyUCTransferSymlinkPol,
			domi18n.Str("policy", symPolicy.String()),
			domi18n.BoundStr("path", remoteSrc.String()),
		)
	}
	target, err := ReadAndValidateContainedSymlink(ctx, rfs, remoteSrc, localDest)
	if err != nil {
		return err
	}
	return WriteValidatedSingleSymlink(scopedFS, localRoot, localDest, target, noClobber)
}
