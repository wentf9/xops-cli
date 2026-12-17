package xfrstream

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"io"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/remotecanon"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/internal/xfrcore"
	"github.com/wentf9/xops-cli/core/ports"
)

func DriveCommit(
	ctx context.Context,
	env Env,
	auth gate.Authorized[security.CapTransfer],
	sess *ManagedSession,
	emitter *xfrcore.Emitter,
	handleBinding security.OperationBinding,
) (CommitResult, bool, error) {
	if err := sess.checkNotRevoked(); err != nil {
		return CommitResult{}, false, err
	}
	if sess.state.Kind() != fsm.TransferKindVerifying {
		return CommitResult{}, false, domi18n.EF(fsm.ErrIllegalTransition, domi18n.KeyCommonStateForbidden, domi18n.Str("action", "commit"), domi18n.Str("state", sess.state.Kind().String()))
	}
	sess.commitPhase.Store(commitPhaseInFlight)
	defer func() {
		switch sess.state.Kind() {
		case fsm.TransferKindVerifying, fsm.TransferKindCommitted, fsm.TransferKindAborted:
			sess.commitPhase.Store(commitPhaseNone)
		case fsm.TransferKindCommitting, fsm.TransferKindUncertainCommit:
			sess.commitPhase.Store(commitPhaseUncertain)
		}
	}()
	out := CommitResult{TransferID: sess.meta.TransferID(), Generation: sess.meta.Generation()}
	actualDig, vErr := VerifyStagedDigest(ctx, env, sess)
	if revErr := sess.checkNotRevoked(); revErr != nil {
		return CommitResult{}, false, revErr
	}
	if vErr != nil && !errors.Is(vErr, io.ErrUnexpectedEOF) && !errors.Is(vErr, ports.ErrLimitExceeded) && !errors.Is(vErr, ports.ErrNotRegularFile) && !errors.Is(vErr, ports.ErrNotFound) {
		return CommitResult{}, false, vErr
	}
	verifyIn, inErr := fsm.TransferInputVerifyResult(vErr == nil, actualDig, xfrcore.ErrText(vErr))
	nextSt, verifyJFail, err := advanceTransferFSM(ctx, env.Journals, sess, emitter, verifyIn, inErr)
	if err != nil {
		return CommitResult{}, verifyJFail, err
	}
	if nextSt.Kind() == fsm.TransferKindAborted {
		CleanupStaging(ctx, env.ScopedFS, sess)
		out.State = nextSt
		return out, true, cmp.Or(vErr, xfrcore.ErrDigestMismatch)
	}
	out.ActualDigest = algebraic.Some(actualDig)
	commitFn := commitRemoteSFTP
	if sess.meta.Direction() == fsm.TransferDirectionDownload {
		commitFn = commitLocalScoped
	}
	var (
		dur       fsm.DurabilityStatus
		reason    string
		commitErr error
	)
	if revErr := sess.checkNotRevoked(); revErr != nil {
		dur, reason, commitErr = fsm.DurabilityOutcomeUnknown, revErr.Error(), revErr
	} else {
		dur, reason, commitErr = commitFn(ctx, env, sess, handleBinding)
	}
	comIn, inErr := fsm.TransferInputCommitResult(dur, reason)
	endSt, journalFailed, err := advanceTransferFSM(ctx, env.Journals, sess, emitter, comIn, inErr)
	if err != nil {
		if journalFailed {
			return transitionCommitWALFailure(ctx, auth, sess, emitter, out, dur, err)
		}
		return CommitResult{}, false, err
	}
	return finalizeCommitState(ctx, env, auth, sess, out, endSt, reason, commitErr)
}

func transitionCommitWALFailure(
	ctx context.Context,
	auth gate.Authorized[security.CapTransfer],
	sess *ManagedSession,
	emitter *xfrcore.Emitter,
	out CommitResult,
	dur fsm.DurabilityStatus,
	walErr error,
) (CommitResult, bool, error) {
	walDur := fsm.DurabilityOutcomeUnknown
	if dur == fsm.DurabilityCommitted {
		walDur = fsm.DurabilityAppliedNotDurable
	}
	if uncIn, err := fsm.TransferInputCommitResult(walDur, walErr.Error()); err == nil {
		if uncSt, _, uncEvs, tErr := fsm.TransitionTransfer(sess.state, uncIn); tErr == nil {
			sess.state, out.State = uncSt, uncSt
			emitter.EmitFSMTransitions(ctx, fsm.TransferKindCommitting, uncSt, uncEvs)
		}
	}
	xfrcore.ReportUnknownOutcome(auth, "journal_commit_append_failed", walErr.Error())
	return out, true, domi18n.WrapSentinel(xfrcore.ErrUncertainCommit, walErr)
}

func finalizeCommitState(
	ctx context.Context,
	env Env,
	auth gate.Authorized[security.CapTransfer],
	sess *ManagedSession,
	out CommitResult,
	endSt fsm.TransferState,
	reason string,
	commitErr error,
) (CommitResult, bool, error) {
	out.State = endSt
	switch endSt.(type) {
	case *fsm.TransferCommitted:
		return out, true, nil
	case *fsm.TransferAborted:
		CleanupStaging(ctx, env.ScopedFS, sess)
		return out, true, commitErr
	case *fsm.TransferUncertainCommit:
		xfrcore.ReportUnknownOutcome(auth, "transfer_uncertain_commit", reason)
		return out, true, domi18n.WrapSentinel(xfrcore.ErrUncertainCommit, commitErr)
	case *fsm.TransferInitialized, *fsm.TransferStreaming, *fsm.TransferVerifying, *fsm.TransferCommitting:
		return out, false, fsm.ErrInvalidState
	default:
		return out, false, fsm.ErrInvalidState
	}
}

func AbortSession(ctx context.Context, env Env, sess *ManagedSession, emitter *xfrcore.Emitter, reason string) (bool, error) {
	if err := sess.checkNotRevoked(); err != nil {
		return false, err
	}
	if _, jFail, aErr := advanceTransferFSM(ctx, env.Journals, sess, emitter, fsm.TransferInputAbort(reason), nil); aErr != nil {
		return jFail, aErr
	}
	CleanupStaging(ctx, env.ScopedFS, sess)
	return true, nil
}

func WriteUploadChunk(
	ctx context.Context,
	env Env,
	sess *ManagedSession,
	emitter *xfrcore.Emitter,
	handleBinding security.OperationBinding,
	offset uint64,
	data []byte,
) (WriteChunkResult, bool, error) {
	if err := sess.checkNotRevoked(); err != nil {
		return WriteChunkResult{}, false, err
	}
	stagePath, okS := sess.remoteStagePath.Get()
	finalPath, okF := sess.meta.Dest().Remote().Get()
	if sess.meta.Direction() != fsm.TransferDirectionUpload || !okS || !okF {
		if sess.meta.Direction() != fsm.TransferDirectionUpload {
			return WriteChunkResult{}, false, domi18n.EF(
				xfrcore.ErrTransferHandleMismatch,
				domi18n.KeyCommonStateForbidden,
				domi18n.Str("action", "write_chunk"),
				domi18n.Str("state", sess.meta.Direction().String()),
			)
		}
		return WriteChunkResult{}, false, xfrcore.ErrInvalidRequest
	}
	if dErr := remotecanon.VerifyPathAuthorized(ctx, env.StrictPaths, sess.rfs, handleBinding, finalPath, canonSentinels()); dErr != nil {
		return WriteChunkResult{}, false, dErr
	}
	off, chunkDig, kind, jFail, aErr := applyChunkWithWriter(ctx, env.Journals, sess, emitter, offset, data, "streaming", func() error {
		return sess.rfs.WriteChunk(ctx, stagePath, int64(offset), bytes.NewReader(data), int64(len(data)))
	})
	if aErr != nil {
		return WriteChunkResult{}, jFail, aErr
	}
	return WriteChunkResult{TransferID: sess.meta.TransferID(), NextOffset: off, TotalBytes: sess.meta.TotalBytes(), ChunkDigest: chunkDig, StateKind: kind}, false, nil
}

func PullDownloadChunk(
	ctx context.Context,
	env Env,
	sess *ManagedSession,
	emitter *xfrcore.Emitter,
	maxChunk uint64,
	handleBinding security.OperationBinding,
) (PullChunkResult, bool, error) {
	if err := sess.checkNotRevoked(); err != nil {
		return PullChunkResult{}, false, err
	}
	streamSt, ok := sess.state.(*fsm.TransferStreaming)
	if sess.meta.Direction() != fsm.TransferDirectionDownload || !ok {
		if sess.meta.Direction() != fsm.TransferDirectionDownload {
			return PullChunkResult{}, false, domi18n.EF(
				xfrcore.ErrTransferHandleMismatch,
				domi18n.KeyCommonStateForbidden,
				domi18n.Str("action", "pull_chunk"),
				domi18n.Str("state", sess.meta.Direction().String()),
			)
		}
		return PullChunkResult{}, false, domi18n.EF(fsm.ErrIllegalTransition, domi18n.KeyCommonStateForbidden, domi18n.Str("action", "pull_chunk"), domi18n.Str("state", sess.state.Kind().String()))
	}
	rs, okR := sess.opts.RemoteSource.Get()
	lr, okL := sess.opts.LocalRoot.Get()
	stageDest, okS := sess.localStageDest.Get()
	if !okR || !okL || !okS {
		return PullChunkResult{}, false, xfrcore.ErrInvalidRequest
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
		return PullChunkResult{}, false, err
	}
	offset, want := streamSt.Offset(), min(maxChunk, sess.meta.TotalBytes()-streamSt.Offset())
	data, err := remotecanon.ReadChunkExact(ctx, sess.rfs, rs, int64(offset), int64(want))
	if err != nil {
		return PullChunkResult{}, false, err
	}
	off, chunkDig, kind, jFail, err := applyChunkWithWriter(ctx, env.Journals, sess, emitter, offset, data, "downloading", func() error {
		return env.ScopedFS.WithRoot(lr, func(root ports.RootHandle) error {
			if e := xfrcore.EnsureParentLocalDir(root, stageDest); e != nil {
				return e
			}
			_, wErr := root.WriteChunk(stageDest, int64(offset), bytes.NewReader(data), int64(len(data)), xfrcore.SanitizeLocalDownloadPerm(sess.effectivePerm))
			return wErr
		})
	})
	if err != nil {
		return PullChunkResult{}, jFail, err
	}
	return PullChunkResult{
		TransferID: sess.meta.TransferID(), Offset: offset, BytesPulled: want, NextOffset: off,
		TotalBytes: sess.meta.TotalBytes(), ChunkDigest: chunkDig, StateKind: kind,
	}, false, nil
}

//xops:syncclosure
func applyChunkWithWriter(
	ctx context.Context,
	journals ports.JournalStore,
	sess *ManagedSession,
	emitter *xfrcore.Emitter,
	offset uint64,
	data []byte,
	stage string,
	writeData func() error,
) (uint64, security.Digest, fsm.TransferStateKind, bool, error) {
	chunkDig, prevKind := security.DigestBytes(data), sess.state.Kind()
	chunkIn, err := fsm.TransferInputChunk(offset, uint64(len(data)), chunkDig)
	if err != nil {
		return 0, algebraic.Zero[security.Digest](), fsm.TransferKindInvalid, false, err
	}
	nextSt, effs, evs, err := fsm.TransitionTransfer(sess.state, chunkIn)
	if err == nil {
		err = sess.checkNotRevoked()
	}
	if err == nil {
		err = writeData()
	}
	if err != nil {
		return 0, algebraic.Zero[security.Digest](), fsm.TransferKindInvalid, false, err
	}
	if jErr := PersistJournalEffects(ctx, journals, sess, effs); jErr != nil {
		// Fence this session immediately so callers cannot continue appending past a failed/possibly torn WAL write.
		sess.MarkSuperseded()
		return 0, algebraic.Zero[security.Digest](), fsm.TransferKindInvalid, true, jErr
	}
	sess.state = nextSt
	if sess.hasher != nil {
		_, _ = sess.hasher.Write(data)
	}
	off, chunks := xfrcore.TransferProgressOf(nextSt)
	emitter.EmitFSMTransitions(ctx, prevKind, nextSt, evs)
	emitter.EmitProgress(ctx, sess.meta.TransferID(), sess.meta.Direction(), off, sess.meta.TotalBytes(), chunks, sess.startedAt, stage)
	return off, chunkDig, nextSt.Kind(), false, nil
}

func advanceTransferFSM(
	ctx context.Context,
	journals ports.JournalStore,
	sess *ManagedSession,
	emitter *xfrcore.Emitter,
	in fsm.TransferInput,
	inErr error,
) (fsm.TransferState, bool, error) {
	if inErr != nil {
		return nil, false, inErr
	}
	prevKind := sess.state.Kind()
	nextSt, effs, evs, err := fsm.TransitionTransfer(sess.state, in)
	if err != nil {
		return nil, false, err
	}
	if err = PersistJournalEffects(ctx, journals, sess, effs); err != nil {
		// Fence this session immediately so concurrent callers waiting on sess.Mu() cannot append duplicate seq before dropActiveHandle runs.
		sess.MarkSuperseded()
		return nil, true, err
	}
	sess.state = nextSt
	emitter.EmitFSMTransitions(ctx, prevKind, nextSt, evs)
	return nextSt, false, nil
}

func PersistJournalEffects(ctx context.Context, journals ports.JournalStore, sess *ManagedSession, effs []fsm.TransferEffect) error {
	for _, eff := range effs {
		if eff.Kind() == fsm.TransferEffectWriteJournal {
			if err := sess.checkNotRevoked(); err != nil {
				return err
			}
			if rec, ok := eff.Record().Get(); !ok || !rec.IsValid() {
				return fsm.ErrInvalidJournal
			} else if err := journals.Append(ctx, rec); err != nil {
				return err
			}
		}
	}
	return nil
}
