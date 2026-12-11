package fsm

import (
	"cmp"
	"fmt"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/security"
)

func NewTransferState(meta TransferMeta) (*TransferInitialized, error) {
	if !meta.IsValid() {
		return nil, ErrInvalidContext
	}
	return &TransferInitialized{tMix(meta, TransferKindInitialized, "")}, nil
}

func TransferInputStart() TransferInput { return TransferInput{kind: transferInStart, valid: true} }
func TransferInputChunk(offset, length uint64, chunkDigest security.Digest) (TransferInput, error) {
	if length == 0 || length > MaxTransferChunkBytes {
		return TransferInput{}, fmt.Errorf("%w: chunk_length value %d is out of range [1, %d]", ErrInvalidChunkOffset, length, MaxTransferChunkBytes)
	}
	if !chunkDigest.IsValid() {
		return TransferInput{}, fmt.Errorf("%w: chunk_digest is invalid", ErrInvalidInput)
	}
	return TransferInput{kind: transferInChunk, offset: offset, length: length, digest: chunkDigest, valid: true}, nil
}
func TransferInputVerifyResult(ok bool, actualDigest security.Digest, reason string) (TransferInput, error) {
	if ok && !actualDigest.IsValid() {
		return TransferInput{}, fmt.Errorf("%w: actual_digest is invalid", ErrInvalidInput)
	}
	return TransferInput{kind: transferInVerifyResult, ok: ok, digest: actualDigest, reason: sanitizeReason(reason), valid: true}, nil
}
func TransferInputCommitResult(durability DurabilityStatus, reason string) (TransferInput, error) {
	if !durability.IsValid() {
		return TransferInput{}, fmt.Errorf("%w: %w", ErrInvalidInput, ErrInvalidDurability)
	}
	return TransferInput{kind: transferInCommitResult, durability: durability, reason: sanitizeReason(reason), valid: true}, nil
}
func TransferInputAbort(reason string) TransferInput {
	return TransferInput{kind: transferInAbort, reason: sanitizeReason(reason), valid: true}
}

func TransitionTransfer(state TransferState, input TransferInput) (TransferState, []TransferEffect, []TransferEvent, error) {
	if state == nil || !state.IsValid() {
		return state, nil, nil, ErrInvalidState
	}
	if !input.IsValid() {
		return state, nil, nil, ErrInvalidInput
	}
	switch s := state.(type) {
	case *TransferInitialized:
		return stepTransferInitialized(s, input)
	case *TransferStreaming:
		return stepTransferStreaming(s, input)
	case *TransferVerifying:
		return stepTransferVerifying(s, input)
	case *TransferCommitting:
		return stepTransferCommitting(s, input)
	case *TransferCommitted, *TransferAborted, *TransferUncertainCommit:
		return state, nil, nil, fmt.Errorf("%w: terminal state %s accepts no input", ErrIllegalTransition, s.Kind().String())
	default:
		return state, nil, nil, ErrInvalidState
	}
}

func stepTransferInitialized(s *TransferInitialized, in TransferInput) (TransferState, []TransferEffect, []TransferEvent, error) {
	switch in.kind {
	case transferInStart:
		initRec, err := NewTransferJournalRecord(TransferJournalRecordSpec{
			s.meta.journalVersion,
			s.meta.generation,
			1,
			JournalRecordInit,
			s.meta.transferID,
			algebraic.Some(s.meta.dest),
			0,
			0,
			s.meta.totalBytes,
			s.meta.expectedDigest,
			algebraic.None[security.Digest](),
		})
		if err != nil {
			return s, nil, nil, err
		}
		if s.meta.totalBytes == 0 {
			return &TransferVerifying{tProg(s.meta, TransferKindVerifying, 0, 0, 2, initRec.recordDigest)}, []TransferEffect{
				journalEffect(initRec),
				simpleTransferEffect(TransferEffectVerifyFullDigest),
			}, []TransferEvent{transferEvent(TransferEventStarted, 0, "empty_stream_verifying")}, nil
		}
		return &TransferStreaming{tProg(
			s.meta,
			TransferKindStreaming,
			0,
			0,
			2,
			initRec.recordDigest,
		)}, []TransferEffect{journalEffect(initRec)}, []TransferEvent{transferEvent(TransferEventStarted, 0, "streaming")}, nil
	case transferInAbort:
		return &TransferAborted{tMix(s.meta, TransferKindAborted, in.reason)}, []TransferEffect{simpleTransferEffect(TransferEffectCleanupStaging)}, []TransferEvent{transferEvent(
			TransferEventAborted,
			0,
			in.reason,
		)}, nil
	default:
		return s, nil, nil, fmt.Errorf("%w: state %s only accepts Start/Abort", ErrIllegalTransition, s.Kind().String())
	}
}
func stepTransferStreaming(s *TransferStreaming, in TransferInput) (TransferState, []TransferEffect, []TransferEvent, error) {
	switch in.kind {
	case transferInChunk:
		return acceptTransferChunk(s, in)
	case transferInAbort:
		return abortTransferWithJournal(s, s.meta, s.offset, s.nextSeq, s.lastDigest, in.reason)
	default:
		return s, nil, nil, fmt.Errorf("%w: state %s only accepts Chunk/Abort", ErrIllegalTransition, s.Kind().String())
	}
}
func acceptTransferChunk(s *TransferStreaming, in TransferInput) (TransferState, []TransferEffect, []TransferEvent, error) {
	if in.offset != s.offset {
		return s, nil, nil, fmt.Errorf("%w: offset mismatch: expected %d, got %d", ErrInvalidChunkOffset, s.offset, in.offset)
	}
	if in.length > s.meta.totalBytes-s.offset {
		return s, nil, nil, fmt.Errorf("%w: chunk length %d exceeds remaining %d bytes", ErrTransferSizeExceeded, in.length, s.meta.totalBytes-s.offset)
	}
	rec, err := buildFollowRecord(s.meta, s.nextSeq, s.lastDigest, JournalRecordChunk, in.offset, in.length, algebraic.Some(in.digest))
	if err != nil {
		return s, nil, nil, err
	}
	nextOffset := s.offset + in.length
	if nextOffset == s.meta.totalBytes {
		return &TransferVerifying{tProg(s.meta, TransferKindVerifying, nextOffset, s.chunkCount+1, s.nextSeq+1, rec.recordDigest)}, []TransferEffect{
			journalEffect(rec),
			simpleTransferEffect(TransferEffectVerifyFullDigest),
		}, []TransferEvent{
			transferEvent(TransferEventChunkAccepted, nextOffset, "final_chunk"),
			transferEvent(TransferEventStreamCompleted, nextOffset, "verifying"),
		}, nil
	}
	return &TransferStreaming{tProg(
		s.meta,
		TransferKindStreaming,
		nextOffset,
		s.chunkCount+1,
		s.nextSeq+1,
		rec.recordDigest,
	)}, []TransferEffect{journalEffect(rec)}, []TransferEvent{transferEvent(TransferEventChunkAccepted, nextOffset, "chunk_ok")}, nil
}
func stepTransferVerifying(s *TransferVerifying, in TransferInput) (TransferState, []TransferEffect, []TransferEvent, error) {
	switch in.kind {
	case transferInVerifyResult:
		exp, hasExp := s.meta.expectedDigest.Get()
		if !in.ok || (hasExp && !exp.Equal(in.digest)) {
			return abortTransferWithJournal(s, s.meta, s.meta.totalBytes, s.nextSeq, s.lastDigest, cmp.Or(in.reason, "full stream digest mismatch"))
		}
		verRec, err := buildFollowRecord(s.meta, s.nextSeq, s.lastDigest, JournalRecordVerified, 0, 0, algebraic.Some(in.digest))
		if err != nil {
			return s, nil, nil, err
		}
		commitRec, err := buildFollowRecord(s.meta, s.nextSeq+1, verRec.recordDigest, JournalRecordCommitStarted, 0, 0, algebraic.None[security.Digest]())
		if err != nil {
			return s, nil, nil, err
		}
		return &TransferCommitting{tProg(s.meta, TransferKindCommitting, s.meta.totalBytes, s.chunkCount, s.nextSeq+2, commitRec.recordDigest)}, []TransferEffect{
			journalEffect(verRec),
			journalEffect(commitRec),
			simpleTransferEffect(TransferEffectAtomicCommit),
		}, []TransferEvent{
			transferEvent(TransferEventDigestVerified, s.meta.totalBytes, in.digest.String()),
			transferEvent(TransferEventCommitStarted, s.meta.totalBytes, s.meta.dest.String()),
		}, nil
	case transferInAbort:
		return abortTransferWithJournal(s, s.meta, s.meta.totalBytes, s.nextSeq, s.lastDigest, in.reason)
	default:
		return s, nil, nil, fmt.Errorf("%w: state %s only accepts VerifyResult/Abort", ErrIllegalTransition, s.Kind().String())
	}
}
func stepTransferCommitting(s *TransferCommitting, in TransferInput) (TransferState, []TransferEffect, []TransferEvent, error) {
	if in.kind != transferInCommitResult {
		return s, nil, nil, fmt.Errorf("%w: state %s only accepts CommitResult", ErrIllegalTransition, s.Kind().String())
	}
	switch in.durability {
	case DurabilityCommitted:
		rec, err := buildFollowRecord(s.meta, s.nextSeq, s.lastDigest, JournalRecordCommitted, 0, 0, algebraic.None[security.Digest]())
		if err != nil {
			return s, nil, nil, err
		}
		return &TransferCommitted{tMix(s.meta, TransferKindCommitted, "")}, []TransferEffect{journalEffect(rec)}, []TransferEvent{transferEvent(
			TransferEventCommitted,
			s.meta.totalBytes,
			s.meta.dest.String(),
		)}, nil
	case DurabilityNotApplied:
		return abortTransferWithJournal(s, s.meta, s.meta.totalBytes, s.nextSeq, s.lastDigest, cmp.Or(in.reason, "commit_not_applied"))
	case DurabilityAppliedNotDurable, DurabilityOutcomeUnknown:
		reason := in.reason
		if reason == "" {
			reason = in.durability.String()
		}
		return &TransferUncertainCommit{tMix(s.meta, TransferKindUncertainCommit, reason)}, nil, []TransferEvent{transferEvent(TransferEventUncertainCommit, s.meta.totalBytes, reason)}, nil
	default:
		return s, nil, nil, ErrInvalidDurability
	}
}
func buildFollowRecord(m TransferMeta, seq uint64, lastDigest security.Digest, kind JournalRecordKind, offset, length uint64, dig algebraic.Option[security.Digest]) (TransferJournalRecord, error) {
	prev := algebraic.None[security.Digest]()
	if m.journalVersion == JournalVersionV2 {
		prev = algebraic.Some(lastDigest)
	}
	return NewTransferJournalRecord(TransferJournalRecordSpec{m.journalVersion, m.generation, seq, kind, m.transferID, algebraic.None[TransferDest](), offset, length, m.totalBytes, dig, prev})
}
func abortTransferWithJournal(cur TransferState, meta TransferMeta, offset, nextSeq uint64, lastDigest security.Digest, reason string) (TransferState, []TransferEffect, []TransferEvent, error) {
	rec, err := buildFollowRecord(meta, nextSeq, lastDigest, JournalRecordAborted, 0, 0, algebraic.None[security.Digest]())
	if err != nil {
		return cur, nil, nil, err
	}
	clean := sanitizeReason(reason)
	return &TransferAborted{tMix(meta, TransferKindAborted, clean)}, []TransferEffect{
		journalEffect(rec),
		simpleTransferEffect(TransferEffectCleanupStaging),
	}, []TransferEvent{transferEvent(TransferEventAborted, offset, clean)}, nil
}

func RecoverTransferFromDualJournal(active, staging []TransferJournalRecord) (TransferState, []TransferEffect, []TransferEvent, error) {
	if len(active) == 0 {
		return RecoverTransferFromJournal(staging)
	}
	if len(staging) == 0 {
		return RecoverTransferFromJournal(active)
	}
	mA, _, errHeadA := parseJournalInitMeta(active)
	mS, _, errHeadS := parseJournalInitMeta(staging)
	if errHeadA == nil && errHeadS == nil && (!sameTransferIdentity(mA, mS) || mA.generation == mS.generation) {
		return nil, nil, nil, fmt.Errorf("%w: dual_journal_meta is invalid", ErrCorruptJournal)
	}
	stA, effA, evA, errA := RecoverTransferFromJournal(active)
	stS, effS, evS, errS := RecoverTransferFromJournal(staging)
	if stA != nil && stA.Kind() == TransferKindUncertainCommit {
		return stA, effA, evA, errA
	}
	if stS != nil && stS.Kind() == TransferKindUncertainCommit {
		return stS, effS, evS, errS
	}
	if errA == nil && errS == nil {
		return selectBothValidDualJournal(mA, stA, effA, evA, mS, stS, effS, evS)
	}
	return selectSingleValidDualJournal(errHeadA == nil, mA, stA, effA, evA, errA, mS, stS, effS, evS, errS)
}

func sameTransferIdentity(a, b TransferMeta) bool {
	return a.IsValid() && b.IsValid() && a.transferID.Equal(b.transferID) && a.dest.Equal(b.dest) &&
		a.totalBytes == b.totalBytes && equalOptionFunc(a.expectedDigest, b.expectedDigest, security.Digest.Equal)
}
func selectBothValidDualJournal(
	mA TransferMeta,
	stA TransferState,
	effA []TransferEffect,
	evA []TransferEvent,
	mS TransferMeta,
	stS TransferState,
	effS []TransferEffect,
	evS []TransferEvent,
) (TransferState, []TransferEffect, []TransferEvent, error) {
	loSt, hiSt, hiEff, hiEv := stA, stS, effS, evS
	if mA.generation > mS.generation {
		loSt, hiSt, hiEff, hiEv = stS, stA, effA, evA
	}
	if loSt.Kind() == TransferKindCommitted && hiSt.Kind() != TransferKindCommitted {
		return nil, nil, nil, fmt.Errorf("%w: journal generation split-brain: lower generation committed while higher generation uncommitted", ErrCorruptJournal)
	}
	return hiSt, hiEff, hiEv, nil
}
func selectSingleValidDualJournal(
	hasHeadA bool,
	mA TransferMeta,
	stA TransferState,
	effA []TransferEffect,
	evA []TransferEvent,
	errA error,
	mS TransferMeta,
	stS TransferState,
	effS []TransferEffect,
	evS []TransferEvent,
	errS error,
) (TransferState, []TransferEffect, []TransferEvent, error) {
	if errA == nil {
		return stA, effA, evA, nil
	}
	if errS != nil {
		return nil, nil, nil, fmt.Errorf("%w: both active and staging journals are corrupt: %w", ErrCorruptJournal, errA)
	}
	if !hasHeadA || mS.generation <= mA.generation {
		return nil, nil, nil, fmt.Errorf("%w: cannot roll back from corrupt higher-generation active journal to older staging journal: %w", ErrCorruptJournal, errA)
	}
	return stS, effS, evS, nil
}
func journalEffect(r TransferJournalRecord) TransferEffect {
	return TransferEffect{TransferEffectWriteJournal, algebraic.Some(r), true}
}
func simpleTransferEffect(k TransferEffectKind) TransferEffect {
	return TransferEffect{kind: k, valid: true}
}
func transferEvent(k TransferEventKind, off uint64, d string) TransferEvent {
	return TransferEvent{k, off, sanitizeReason(d), true}
}
