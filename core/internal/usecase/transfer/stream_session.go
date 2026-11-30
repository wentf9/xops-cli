package transfer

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
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/internal/xfrcore"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/remotecanon"
	"github.com/wentf9/xops-cli/core/ports"
)

// managedTransferSession 承载托管于连接池 SlotMap 的跨请求 10 GiB 流式传输会话（ADR-009 / ADR-016）。
// 仅经 pool.RegisterLeaseHandleWith[plan.KindTransfer] 构造，持有可撤销钉选 TransportConn（零 borrowed 逃逸），
// 并由 conc.CtxMutex 串行化分片/提交/中止操作；同步 Close() 零协程且绝不误关共享底层连接。
type managedTransferSession struct {
	mu                       *conc.CtxMutex
	conn                     ports.TransportConn
	rfs                      ports.RemoteFSPort
	revokeCtx                context.Context
	state                    fsm.TransferState
	meta                     fsm.TransferMeta
	opts                     TransferSessionOptions
	remoteStagePath          algebraic.Option[pathalg.RemotePath]
	localStageDest           algebraic.Option[pathalg.LocalRootedDest]
	renameSpec               ports.RemoteRenameSpec
	sourceAnchor             ports.RemoteFileAnchor
	sourceModTime, startedAt time.Time
	effectivePerm            fs.FileMode
	hasher                   hash.Hash // 连续流式加速哈希；崩溃恢复后置 nil 强制全量回读校验
	valid                    bool
	closed                   atomic.Bool
	closeOnce                sync.Once
	closeErr                 error
}

// IsValid / Close 实现 pool.ManagedResource 契约。
func (m *managedTransferSession) IsValid() bool {
	return m != nil && m.valid && !m.closed.Load() && m.conn != nil && m.rfs != nil && m.mu != nil && m.meta.IsValid()
}
func (m *managedTransferSession) Close() error {
	if m == nil || !m.valid {
		return nil
	}
	m.closed.Store(true)
	m.closeOnce.Do(func() { m.closeErr = errors.Join(m.rfs.Close(), m.conn.Close()) })
	return m.closeErr
}
func (m *managedTransferSession) snapshotIfMatches(targetID security.OperationID) (TransferStatusSnapshot, bool) {
	if meta := fsm.TransferMetaOf(m.state); meta.TransferID().Equal(targetID) {
		off, chunks := xfrcore.TransferProgressOf(m.state)
		return TransferStatusSnapshot{TransferID: meta.TransferID(), LiveHandle: true, IsTerminal: m.state.IsTerminal(), Meta: meta, StateKind: m.state.Kind(), Offset: off, ChunkCount: chunks}, true
	}
	return TransferStatusSnapshot{}, false
}

// buildManagedTransferSession 绑定长生命 SFTP 视图至 revokeCtx，并经携带调用方取消信号的 probeCtx 探测下载源。
func (s *Service) buildManagedTransferSession(probeCtx, revokeCtx context.Context, conn ports.TransportConn, req StartTransferRequest, defaultPerm fs.FileMode, renameSpec ports.RemoteRenameSpec, resumedState fsm.TransferState, freshStart bool, startedAt time.Time) (sess *managedTransferSession, effs []fsm.TransferEffect, evs []fsm.TransferEvent, err error) {
	rfs, err := conn.OpenRemoteFS(revokeCtx)
	if err != nil {
		return nil, nil, nil, err
	}
	defer func() {
		if err != nil {
			_ = rfs.Close()
		}
	}()
	totalBytes, modTime, perm, srcAnchor, srcModTime, err := inspectStreamDownloadSource(probeCtx, rfs, req, defaultPerm)
	if err != nil {
		return nil, nil, nil, err
	}
	tid, _ := req.TransferID.Get()
	meta, st, effs, evs, err := xfrcore.InitOrResumeFSM(fsm.TransferMetaSpec{TransferID: tid, Dest: req.Dest, TotalBytes: totalBytes, ExpectedDigest: req.ExpectedDigest, JournalVersion: req.JournalVersion, Generation: req.Generation}, resumedState, freshStart)
	if err != nil {
		return nil, nil, nil, err
	}
	remoteStage, localStage, err := xfrcore.ComputeStreamStagePaths(meta)
	if err != nil {
		return nil, nil, nil, err
	}
	opts := req.TransferSessionOptions
	opts.ModTime = modTime
	return &managedTransferSession{mu: conc.NewCtxMutex(), conn: conn, rfs: rfs, revokeCtx: revokeCtx, state: st, meta: meta, opts: opts, remoteStagePath: remoteStage, localStageDest: localStage, renameSpec: renameSpec, sourceAnchor: srcAnchor, sourceModTime: srcModTime, effectivePerm: perm, hasher: xfrcore.PickIf(freshStart, sha256.New(), nil), startedAt: startedAt, valid: true}, effs, evs, nil
}
func inspectStreamDownloadSource(ctx context.Context, rfs ports.RemoteFSPort, req StartTransferRequest, defaultPerm fs.FileMode) (uint64, algebraic.Option[time.Time], fs.FileMode, ports.RemoteFileAnchor, time.Time, error) {
	za := xfrcore.ZeroVal[ports.RemoteFileAnchor]()
	if req.Dest.Direction() != fsm.TransferDirectionDownload {
		return req.TotalBytes, req.ModTime, defaultPerm, za, time.Time{}, nil
	}
	rs, ok := req.RemoteSource.Get()
	if !ok {
		return 0, req.ModTime, defaultPerm, za, time.Time{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "RemoteSource"))
	}
	st, err := rfs.Lstat(ctx, rs)
	if err != nil || !st.IsRegular() {
		return 0, req.ModTime, defaultPerm, za, time.Time{}, xfrcore.PickIf[error](err != nil, err, xfrcore.PickIf(st.IsSymlink(), ports.ErrSymlinkRejected, xfrcore.PickIf(st.IsDir(), ports.ErrRemoteIsDir, ports.ErrNotRegularFile)))
	}
	if size := uint64(st.Size()); size > fsm.MaxTransferBytes || (req.TotalBytes > 0 && req.TotalBytes != size) {
		return 0, req.ModTime, defaultPerm, za, time.Time{}, xfrcore.PickIf[error](size > fsm.MaxTransferBytes, domi18n.EF(fsm.ErrTransferSizeExceeded, domi18n.KeyCommonSizeLimit, domi18n.Str("kind", "remote_file"), domi18n.Uint64("size", size), domi18n.Uint64("limit", fsm.MaxTransferBytes)), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonMismatch, domi18n.Str("field", "TotalBytes"), domi18n.Uint64("expected", size), domi18n.Uint64("actual", req.TotalBytes)))
	}
	mt := xfrcore.PickIf(req.PreserveTimes && req.ModTime.IsNone() && xfrcore.ValidRFC3339(st.ModTime()), algebraic.Some(st.ModTime()), req.ModTime)
	return uint64(st.Size()), mt, xfrcore.PickIf(req.Perm.IsNone() && st.Perm() != 0, xfrcore.SanitizeLocalDownloadPerm(st.Perm()), defaultPerm), st.Anchor(), st.ModTime(), nil
}

// verifyStagedDigest 计算完整暂存文件 SHA-256（下载重读本机 ScopedRootFS，上传恢复后经 SFTP ReadChunk 回读）。
func (s *Service) verifyStagedDigest(ctx context.Context, sess *managedTransferSession) (dig security.Digest, err error) {
	totalBytes := sess.meta.TotalBytes()
	if totalBytes == 0 {
		return security.DigestBytes(nil), nil
	}
	if sess.meta.Direction() == fsm.TransferDirectionDownload {
		lr, okR := sess.opts.LocalRoot.Get()
		stageDest, okS := sess.localStageDest.Get()
		if s.scopedFS == nil || !okR || !okS {
			return dig, xfrcore.PickIf[error](s.scopedFS == nil, ErrScopedFSUnavailable, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "LocalRoot/stage_path")))
		}
		return dig, s.scopedFS.WithRoot(lr, func(root ports.RootHandle) error {
			dig, err = xfrcore.HashLocalStagedFile(root, stageDest, int64(totalBytes))
			return err
		})
	}
	if sess.hasher != nil {
		return xfrcore.DigestFromHash(sess.hasher), nil
	}
	return remotecanon.HashRemoteStage(ctx, sess.rfs, sess.remoteStagePath, totalBytes, s.defaultChunkSize, ErrInvalidRequest)
}

//xops:syncclosure
func (s *Service) applyPostCommitModTime(sess *managedTransferSession, fn func(time.Time) error) {
	if mt, ok := sess.opts.ModTime.Get(); sess.opts.PreserveTimes && ok && xfrcore.ValidRFC3339(mt) {
		if cErr := fn(mt); cErr != nil {
			s.emitDiagnostic(algebraic.Some(sess.meta.TransferID()), events.SeverityWarn, "post_commit_chtimes_failed", cErr.Error(), nil)
		}
	}
}
func (s *Service) commitLocalScopedTransfer(ctx context.Context, sess *managedTransferSession, handleBinding security.OperationBinding) (fsm.DurabilityStatus, string, error) {
	lr, okR := sess.opts.LocalRoot.Get()
	rs, okRS := sess.opts.RemoteSource.Get()
	stageDest, okS := sess.localStageDest.Get()
	finalDest, okF := sess.meta.Dest().Local().Get()
	if s.scopedFS == nil || !okR || !okRS || !okS || !okF {
		return fsm.DurabilityNotApplied, "invalid_local_commit", xfrcore.PickIf[error](s.scopedFS == nil, ErrScopedFSUnavailable, ErrInvalidRequest)
	}
	if err := remotecanon.VerifyDownloadSource(ctx, s.strictPaths(), sess.rfs, handleBinding, rs, sess.sourceAnchor, int64(sess.meta.TotalBytes()), sess.sourceModTime, canonSentinels()); err != nil {
		return fsm.DurabilityNotApplied, err.Error(), err
	}
	preRejected := false
	if err := s.scopedFS.WithRoot(lr, func(root ports.RootHandle) error {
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
		if err = root.Rename(stageDest, finalDest); err != nil {
			return err
		}
		s.applyPostCommitModTime(sess, func(mt time.Time) error { return root.Chtimes(finalDest, mt, mt) })
		return nil
	}); err != nil {
		return xfrcore.PickIf(preRejected || xfrcore.IsDeterministicNotAppliedErr(err), fsm.DurabilityNotApplied, fsm.DurabilityOutcomeUnknown), err.Error(), err
	}
	return fsm.DurabilityCommitted, "local_root_atomic_rename", nil
}
func (s *Service) commitRemoteSFTPTransfer(ctx context.Context, sess *managedTransferSession, handleBinding security.OperationBinding) (fsm.DurabilityStatus, string, error) {
	stagePath, okS := sess.remoteStagePath.Get()
	finalPath, okF := sess.meta.Dest().Remote().Get()
	if !okS || !okF {
		return fsm.DurabilityNotApplied, "invalid_remote_commit", ErrInvalidRequest
	}
	err := remotecanon.VerifyPathAuthorized(ctx, s.strictPaths(), sess.rfs, handleBinding, finalPath, canonSentinels())
	if err == nil && sess.meta.TotalBytes() == 0 {
		err = sess.rfs.WriteChunk(ctx, stagePath, 0, bytes.NewReader(nil), 0)
	}
	if err == nil && sess.opts.Perm.IsSome() {
		err = sess.rfs.Chmod(ctx, stagePath, sess.effectivePerm)
	}
	if err != nil {
		return fsm.DurabilityNotApplied, err.Error(), err
	}
	if err = sess.rfs.RenameAtomic(ctx, stagePath, finalPath, sess.renameSpec); err != nil {
		return xfrcore.PickIf(xfrcore.IsDeterministicNotAppliedErr(err), fsm.DurabilityNotApplied, fsm.DurabilityOutcomeUnknown), err.Error(), err
	}
	s.applyPostCommitModTime(sess, func(mt time.Time) error { return sess.rfs.Chtimes(ctx, finalPath, mt, mt) })
	return fsm.DurabilityCommitted, "remote_sftp_atomic_rename", nil
}
func (s *Service) removeLocalBestEffort(lrOpt algebraic.Option[pathalg.LocalDir], destOpt algebraic.Option[pathalg.LocalRootedDest]) {
	lr, okR := lrOpt.Get()
	dest, okD := destOpt.Get()
	if s.scopedFS != nil && okR && lr.IsValid() && okD && dest.IsValid() {
		_ = s.scopedFS.WithRoot(lr, func(root ports.RootHandle) error { return root.Remove(dest) })
	}
}
func (s *Service) cleanupTransferStaging(ctx context.Context, sess *managedTransferSession) {
	if sess.meta.Direction() == fsm.TransferDirectionDownload {
		s.removeLocalBestEffort(sess.opts.LocalRoot, sess.localStageDest)
	} else if stagePath, ok := sess.remoteStagePath.Get(); ok && sess.rfs != nil {
		_ = sess.rfs.Remove(context.WithoutCancel(ctx), stagePath)
	}
}
