package xfrstream

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"hash"
	"io/fs"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/remotecanon"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/internal/xfrcore"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	commitPhaseNone uint32 = iota
	commitPhaseInFlight
	commitPhaseUncertain
)

type ManagedSession struct {
	mu                       *conc.CtxMutex
	conn                     ports.TransportConn
	rfs                      ports.RemoteFSPort
	revokeCtx                context.Context
	state                    fsm.TransferState
	meta                     fsm.TransferMeta
	opts                     SessionOptions
	remoteStagePath          algebraic.Option[pathalg.RemotePath]
	localStageDest           algebraic.Option[pathalg.LocalRootedDest]
	renameSpec               ports.RemoteRenameSpec
	sourceAnchor             ports.RemoteFileAnchor
	sourceModTime, startedAt time.Time
	effectivePerm            fs.FileMode
	hasher                   hash.Hash
	superseded               bool
	valid                    bool
	commitPhase              atomic.Uint32
	closed                   atomic.Bool
	closeOnce                sync.Once
	closeErr                 error
}

var (
	_ pool.ManagedResource = (*ManagedSession)(nil)
	_ xfrcore.SessionFence = (*ManagedSession)(nil)
)

func (m *ManagedSession) IsValid() bool {
	return m != nil && m.valid && !m.closed.Load() && m.conn != nil && m.rfs != nil && m.mu != nil && m.meta.IsValid()
}

func (m *ManagedSession) Close() error {
	if m == nil || !m.valid {
		return nil
	}
	m.closed.Store(true)
	m.closeOnce.Do(func() { m.closeErr = errors.Join(m.rfs.Close(), m.conn.Close()) })
	return m.closeErr
}

func (m *ManagedSession) Mu() *conc.CtxMutex { return m.mu }

func (m *ManagedSession) Meta() fsm.TransferMeta { return m.meta }

func (m *ManagedSession) State() fsm.TransferState { return m.state }

func (m *ManagedSession) IsSuperseded() bool { return m.superseded }

func (m *ManagedSession) MarkSuperseded() { m.superseded = true }

func (m *ManagedSession) IsCommitInProgress() bool { return m.commitPhase.Load() != commitPhaseNone }

func (m *ManagedSession) IsCommitUncertain() bool {
	return m.commitPhase.Load() == commitPhaseUncertain
}

func (m *ManagedSession) checkNotRevoked() error {
	if m == nil || m.superseded {
		return pool.ErrHandleRevoked
	}
	if m.revokeCtx != nil && m.revokeCtx.Err() != nil {
		if cause := context.Cause(m.revokeCtx); cause != nil && !errors.Is(cause, context.Canceled) {
			return cause
		}
		return pool.ErrHandleRevoked
	}
	return nil
}

func (m *ManagedSession) SnapshotIfMatches(targetID security.OperationID) (StatusSnapshot, bool) {
	if meta := fsm.TransferMetaOf(m.state); meta.TransferID().Equal(targetID) {
		off, chunks := xfrcore.TransferProgressOf(m.state)
		return StatusSnapshot{TransferID: meta.TransferID(), LiveHandle: true, IsTerminal: m.state.IsTerminal(), Meta: meta, StateKind: m.state.Kind(), Offset: off, ChunkCount: chunks}, true
	}
	return StatusSnapshot{}, false
}

func BuildSession(
	probeCtx, revokeCtx context.Context,
	conn ports.TransportConn,
	spec StartSpec,
	defaultPerm fs.FileMode,
	renameSpec ports.RemoteRenameSpec,
	resumedState fsm.TransferState,
	freshStart bool,
	startedAt time.Time,
) (sess *ManagedSession, effs []fsm.TransferEffect, evs []fsm.TransferEvent, err error) {
	rfs, err := conn.OpenRemoteFS(revokeCtx)
	if err != nil {
		return nil, nil, nil, err
	}
	defer func() {
		if err != nil {
			_ = rfs.Close()
		}
	}()
	totalBytes, modTime, perm, srcAnchor, srcModTime, err := inspectDownloadSource(probeCtx, rfs, spec, defaultPerm)
	if err != nil {
		return nil, nil, nil, err
	}
	meta, st, effs, evs, err := xfrcore.InitOrResumeFSM(fsm.TransferMetaSpec{
		TransferID: spec.TransferID, Dest: spec.Dest, TotalBytes: totalBytes,
		ExpectedDigest: spec.ExpectedDigest, JournalVersion: spec.JournalVersion, Generation: spec.Generation,
	}, resumedState, freshStart)
	if err != nil {
		return nil, nil, nil, err
	}
	remoteStage, localStage, err := xfrcore.ComputeStreamStagePaths(meta)
	if err != nil {
		return nil, nil, nil, err
	}
	opts := spec.Opts
	opts.ModTime = modTime
	var hasher hash.Hash
	if freshStart {
		hasher = sha256.New()
	}
	return &ManagedSession{
		mu: conc.NewCtxMutex(), conn: conn, rfs: rfs, revokeCtx: revokeCtx,
		state: st, meta: meta, opts: opts, remoteStagePath: remoteStage, localStageDest: localStage,
		renameSpec: renameSpec, sourceAnchor: srcAnchor, sourceModTime: srcModTime, effectivePerm: perm,
		hasher: hasher, startedAt: startedAt, valid: true,
	}, effs, evs, nil
}

func inspectDownloadSource(
	ctx context.Context,
	rfs ports.RemoteFSPort,
	spec StartSpec,
	defaultPerm fs.FileMode,
) (uint64, algebraic.Option[time.Time], fs.FileMode, ports.RemoteFileAnchor, time.Time, error) {
	za := algebraic.Zero[ports.RemoteFileAnchor]()
	if spec.Dest.Direction() != fsm.TransferDirectionDownload {
		return spec.TotalBytes, spec.Opts.ModTime, defaultPerm, za, time.Time{}, nil
	}
	rs, ok := spec.Opts.RemoteSource.Get()
	if !ok {
		return 0, spec.Opts.ModTime, defaultPerm, za, time.Time{}, domi18n.EF(xfrcore.ErrInvalidRequest, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "RemoteSource"))
	}
	st, err := rfs.Lstat(ctx, rs)
	if err != nil {
		return 0, spec.Opts.ModTime, defaultPerm, za, time.Time{}, err
	}
	if !st.IsRegular() {
		return 0, spec.Opts.ModTime, defaultPerm, za, time.Time{}, classifyNonRegularStat(st)
	}
	size := uint64(st.Size())
	if err := validateDownloadSize(size, spec.TotalBytes); err != nil {
		return 0, spec.Opts.ModTime, defaultPerm, za, time.Time{}, err
	}
	mt := spec.Opts.ModTime
	if spec.Opts.PreserveTimes && mt.IsNone() && xfrcore.ValidRFC3339(st.ModTime()) {
		mt = algebraic.Some(st.ModTime())
	}
	perm := defaultPerm
	if spec.Opts.Perm.IsNone() && st.Perm() != 0 {
		perm = xfrcore.SanitizeLocalDownloadPerm(st.Perm())
	}
	return size, mt, perm, st.Anchor(), st.ModTime(), nil
}

func classifyNonRegularStat(st ports.RemoteFileStat) error {
	if st.IsSymlink() {
		return ports.ErrSymlinkRejected
	}
	if st.IsDir() {
		return ports.ErrRemoteIsDir
	}
	return ports.ErrNotRegularFile
}

func validateDownloadSize(size, want uint64) error {
	if size > fsm.MaxTransferBytes {
		return domi18n.EF(
			fsm.ErrTransferSizeExceeded,
			domi18n.KeyCommonSizeLimit,
			domi18n.Str("kind", "remote_file"),
			domi18n.Uint64("size", size),
			domi18n.Uint64("limit", fsm.MaxTransferBytes),
		)
	}
	if want > 0 && want != size {
		return domi18n.EF(
			xfrcore.ErrInvalidRequest,
			domi18n.KeyCommonMismatch,
			domi18n.Str("field", "TotalBytes"),
			domi18n.Uint64("expected", size),
			domi18n.Uint64("actual", want),
		)
	}
	return nil
}

func VerifyStagedDigest(ctx context.Context, env Env, sess *ManagedSession) (dig security.Digest, err error) {
	totalBytes := sess.meta.TotalBytes()
	if totalBytes == 0 {
		return security.DigestBytes(nil), nil
	}
	if sess.meta.Direction() == fsm.TransferDirectionDownload {
		lr, okR := sess.opts.LocalRoot.Get()
		stageDest, okS := sess.localStageDest.Get()
		if env.ScopedFS == nil || !okR || !okS {
			if env.ScopedFS == nil {
				return dig, xfrcore.ErrScopedFSUnavailable
			}
			return dig, domi18n.EF(xfrcore.ErrInvalidRequest, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "LocalRoot/stage_path"))
		}
		return dig, env.ScopedFS.WithRoot(lr, func(root ports.RootHandle) error {
			dig, err = xfrcore.HashLocalStagedFile(root, stageDest, int64(totalBytes))
			return err
		})
	}
	if sess.hasher != nil {
		return xfrcore.DigestFromHash(sess.hasher), nil
	}
	return remotecanon.HashRemoteStage(ctx, sess.rfs, sess.remoteStagePath, totalBytes, env.DefaultChunkSize, xfrcore.ErrInvalidRequest)
}

//xops:syncclosure
func applyPostCommitModTime(env Env, sess *ManagedSession, fn func(time.Time) error) {
	if mt, ok := sess.opts.ModTime.Get(); sess.opts.PreserveTimes && ok && xfrcore.ValidRFC3339(mt) {
		if cErr := fn(mt); cErr != nil && env.EmitDiag != nil {
			env.EmitDiag(algebraic.Some(sess.meta.TransferID()), events.SeverityWarn, "post_commit_chtimes_failed", cErr.Error(), nil)
		}
	}
}

func commitLocalScoped(ctx context.Context, env Env, sess *ManagedSession, handleBinding security.OperationBinding) (fsm.DurabilityStatus, string, error) {
	lr, okR := sess.opts.LocalRoot.Get()
	rs, okRS := sess.opts.RemoteSource.Get()
	stageDest, okS := sess.localStageDest.Get()
	finalDest, okF := sess.meta.Dest().Local().Get()
	if env.ScopedFS == nil {
		return fsm.DurabilityNotApplied, "invalid_local_commit", xfrcore.ErrScopedFSUnavailable
	}
	if !okR || !okRS || !okS || !okF {
		return fsm.DurabilityNotApplied, "invalid_local_commit", xfrcore.ErrInvalidRequest
	}
	if err := remotecanon.VerifyDownloadSource(
		ctx,
		env.StrictPaths,
		sess.rfs,
		handleBinding,
		rs,
		sess.sourceAnchor,
		int64(sess.meta.TotalBytes()),
		sess.sourceModTime,
		canonSentinels(),
	); err != nil {
		return fsm.DurabilityNotApplied, err.Error(), err
	}
	preRejected, renameApplied := false, false
	if err := env.ScopedFS.WithRoot(lr, func(root ports.RootHandle) error {
		err := xfrcore.EnsureParentLocalDir(root, finalDest)
		if err == nil {
			err = xfrcore.CheckLocalNoClobber(root, finalDest, sess.opts.NoClobber)
		}
		if err == nil && sess.meta.TotalBytes() == 0 {
			_, err = root.WriteChunk(stageDest, 0, bytes.NewReader(nil), 0, xfrcore.SanitizeLocalDownloadPerm(sess.effectivePerm))
		}
		if err != nil {
			preRejected = true
			return err
		}
		if err = sess.checkNotRevoked(); err != nil {
			return err
		}
		if err = root.Rename(stageDest, finalDest); err != nil {
			return err
		}
		renameApplied = true
		applyPostCommitModTime(env, sess, func(mt time.Time) error { return root.Chtimes(finalDest, mt, mt) })
		return nil
	}); err != nil {
		if renameApplied {
			return fsm.DurabilityAppliedNotDurable, err.Error(), err
		}
		return commitErrorDurability(preRejected || xfrcore.IsDeterministicNotAppliedErr(err)), err.Error(), err
	}
	return fsm.DurabilityCommitted, "local_root_atomic_rename", nil
}

func commitRemoteSFTP(ctx context.Context, env Env, sess *ManagedSession, handleBinding security.OperationBinding) (fsm.DurabilityStatus, string, error) {
	stagePath, okS := sess.remoteStagePath.Get()
	finalPath, okF := sess.meta.Dest().Remote().Get()
	if !okS || !okF {
		return fsm.DurabilityNotApplied, "invalid_remote_commit", xfrcore.ErrInvalidRequest
	}
	err := remotecanon.VerifyPathAuthorized(ctx, env.StrictPaths, sess.rfs, handleBinding, finalPath, canonSentinels())
	if err == nil && sess.meta.TotalBytes() == 0 {
		err = sess.rfs.WriteChunk(ctx, stagePath, 0, bytes.NewReader(nil), 0)
	}
	if err == nil && sess.opts.Perm.IsSome() {
		err = sess.rfs.Chmod(ctx, stagePath, sess.effectivePerm)
	}
	if err != nil {
		return fsm.DurabilityNotApplied, err.Error(), err
	}
	if err = sess.checkNotRevoked(); err != nil {
		return fsm.DurabilityOutcomeUnknown, err.Error(), err
	}
	if err = sess.rfs.RenameAtomic(ctx, stagePath, finalPath, sess.renameSpec); err != nil {
		return commitErrorDurability(xfrcore.IsDeterministicNotAppliedErr(err)), err.Error(), err
	}
	applyPostCommitModTime(env, sess, func(mt time.Time) error { return sess.rfs.Chtimes(ctx, finalPath, mt, mt) })
	return fsm.DurabilityCommitted, "remote_sftp_atomic_rename", nil
}

func commitErrorDurability(notApplied bool) fsm.DurabilityStatus {
	if notApplied {
		return fsm.DurabilityNotApplied
	}
	return fsm.DurabilityOutcomeUnknown
}

func RemoveLocalBestEffort(scopedFS ports.ScopedRootFS, lrOpt algebraic.Option[pathalg.LocalDir], destOpt algebraic.Option[pathalg.LocalRootedDest]) {
	lr, okR := lrOpt.Get()
	dest, okD := destOpt.Get()
	if scopedFS != nil && okR && lr.IsValid() && okD && dest.IsValid() {
		_ = scopedFS.WithRoot(lr, func(root ports.RootHandle) error { return root.Remove(dest) })
	}
}

func CleanupStaging(ctx context.Context, scopedFS ports.ScopedRootFS, sess *ManagedSession) {
	if sess.meta.Direction() == fsm.TransferDirectionDownload {
		RemoveLocalBestEffort(scopedFS, sess.opts.LocalRoot, sess.localStageDest)
	} else if stagePath, ok := sess.remoteStagePath.Get(); ok && sess.rfs != nil {
		_ = sess.rfs.Remove(context.WithoutCancel(ctx), stagePath)
	}
}

func CleanAbortedDownloadStage(scopedFS ports.ScopedRootFS, st fsm.TransferState, localRoot algebraic.Option[pathalg.LocalDir]) {
	if st != nil && st.Kind() == fsm.TransferKindAborted {
		if meta := fsm.TransferMetaOf(st); meta.Direction() == fsm.TransferDirectionDownload {
			if _, localStageOpt, err := xfrcore.ComputeStreamStagePaths(meta); err == nil {
				RemoveLocalBestEffort(scopedFS, localRoot, localStageOpt)
			}
		}
	}
}
