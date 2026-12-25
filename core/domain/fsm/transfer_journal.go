package fsm

import (
	"fmt"
	"io"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/security"
)

const transferJournalDomainTag = "xops.fsm.transfer_journal_record.v2"

type (
	TransferJournalRecordSpec struct {
		Version    JournalVersion
		Generation uint64
		Seq        uint64
		Kind       JournalRecordKind
		TransferID security.OperationID
		Dest       algebraic.Option[TransferDest]
		Offset     uint64
		Length     uint64
		TotalBytes uint64
		Digest     algebraic.Option[security.Digest]
		PrevDigest algebraic.Option[security.Digest]
	}
	//xops:opaque
	//xops:failclosed
	//xops:canonicalhash
	TransferJournalRecord struct {
		version      JournalVersion
		generation   uint64
		seq          uint64
		kind         JournalRecordKind
		transferID   security.OperationID
		dest         algebraic.Option[TransferDest]
		offset       uint64
		length       uint64
		totalBytes   uint64
		digest       algebraic.Option[security.Digest]
		prevDigest   algebraic.Option[security.Digest]
		recordDigest security.Digest //xops:hash-exclude:由 WriteCanonical 派生的自校验记录摘要
		valid        bool
	}
)

func NewTransferJournalRecord(spec TransferJournalRecordSpec) (TransferJournalRecord, error) {
	if err := validateJournalRecordSpec(spec); err != nil {
		return TransferJournalRecord{}, err
	}
	rec := TransferJournalRecord{
		spec.Version, spec.Generation, spec.Seq, spec.Kind, spec.TransferID,
		spec.Dest, spec.Offset, spec.Length, spec.TotalBytes, spec.Digest, spec.PrevDigest, algebraic.Zero[security.Digest](), true,
	}
	dig, err := digestCanonical(rec.WriteCanonical)
	if err != nil {
		return TransferJournalRecord{}, fmt.Errorf("%w: %w", ErrInvalidJournal, err)
	}
	rec.recordDigest = dig
	return rec, nil
}

func validateJournalRecordSpec(s TransferJournalRecordSpec) error {
	if !s.Version.IsValid() || s.Generation == 0 || s.Seq == 0 || s.Seq > MaxJournalRecords || !s.Kind.IsValid() || !s.TransferID.IsValid() {
		return fmt.Errorf("%w: journal_header is invalid", ErrInvalidJournal)
	}
	if s.TotalBytes > MaxTransferBytes {
		return fmt.Errorf("%w: total_bytes size %d exceeds limit %d", ErrTransferSizeExceeded, s.TotalBytes, MaxTransferBytes)
	}
	p, hasPrev := s.PrevDigest.Get()
	if (hasPrev && !p.IsValid()) || (s.Version == JournalVersionV1 && hasPrev) || (s.Version == JournalVersionV2 && (s.Seq == 1) == hasPrev) {
		return fmt.Errorf("%w: prev_digest is invalid", ErrInvalidJournal)
	}
	return validateJournalKindFields(s)
}
func validChunkSpan(s TransferJournalRecordSpec) bool {
	return s.Length > 0 && s.Length <= MaxTransferChunkBytes && s.Offset <= s.TotalBytes && s.Length <= s.TotalBytes-s.Offset
}
func validateJournalKindFields(s TransferJournalRecordSpec) error {
	dest, hasDest := s.Dest.Get()
	dig, hasDig := s.Digest.Get()
	if (hasDest && !dest.IsValid()) || (hasDig && !dig.IsValid()) {
		return fmt.Errorf("%w: dest/digest is invalid", ErrInvalidJournal)
	}
	zeroSpan := s.Offset == 0 && s.Length == 0
	var ok bool
	switch s.Kind {
	case JournalRecordInit:
		ok = s.Seq == 1 && hasDest && zeroSpan
	case JournalRecordChunk:
		ok = s.Seq >= 2 && !hasDest && hasDig && validChunkSpan(s)
	case JournalRecordVerified:
		ok = s.Seq >= 2 && !hasDest && hasDig && zeroSpan
	case JournalRecordCommitStarted, JournalRecordCommitted, JournalRecordAborted:
		ok = s.Seq >= 2 && !hasDest && !hasDig && zeroSpan
	}
	if !ok {
		return fmt.Errorf("%w: invalid journal_record: %s", ErrInvalidJournal, s.Kind.String())
	}
	return nil
}

func (r TransferJournalRecord) IsValid() bool {
	return r.valid && r.version.IsValid() && r.generation > 0 && r.seq > 0 && r.seq <= MaxJournalRecords && r.kind.IsValid() &&
		r.transferID.IsValid() && r.recordDigest.IsValid() && r.totalBytes <= MaxTransferBytes
}
func (r TransferJournalRecord) Version() JournalVersion                       { return r.version }
func (r TransferJournalRecord) Generation() uint64                            { return r.generation }
func (r TransferJournalRecord) Seq() uint64                                   { return r.seq }
func (r TransferJournalRecord) Kind() JournalRecordKind                       { return r.kind }
func (r TransferJournalRecord) TransferID() security.OperationID              { return r.transferID }
func (r TransferJournalRecord) Dest() algebraic.Option[TransferDest]          { return r.dest }
func (r TransferJournalRecord) Offset() uint64                                { return r.offset }
func (r TransferJournalRecord) Length() uint64                                { return r.length }
func (r TransferJournalRecord) TotalBytes() uint64                            { return r.totalBytes }
func (r TransferJournalRecord) Digest() algebraic.Option[security.Digest]     { return r.digest }
func (r TransferJournalRecord) PrevDigest() algebraic.Option[security.Digest] { return r.prevDigest }
func (r TransferJournalRecord) RecordDigest() security.Digest                 { return r.recordDigest }
func (r TransferJournalRecord) Equal(o TransferJournalRecord) bool {
	return r.IsValid() && o.IsValid() && r.version == o.version && r.generation == o.generation && r.seq == o.seq &&
		r.kind == o.kind && r.transferID.Equal(o.transferID) && r.recordDigest.Equal(o.recordDigest) &&
		r.offset == o.offset && r.length == o.length && r.totalBytes == o.totalBytes &&
		equalOptionFunc(r.dest, o.dest, TransferDest.Equal) && equalOptionFunc(r.digest, o.digest, security.Digest.Equal) &&
		equalOptionFunc(r.prevDigest, o.prevDigest, security.Digest.Equal)
}

func (r TransferJournalRecord) WriteCanonical(w io.Writer) error {
	if w == nil {
		return ErrNilWriter
	}
	if !r.valid || !r.version.IsValid() || r.generation == 0 || r.seq == 0 || !r.kind.IsValid() || !r.transferID.IsValid() {
		return ErrInvalidJournal
	}
	enc := &canonicalEncoder{w: w}
	enc.writeString(transferJournalDomainTag)
	enc.writeUint8(uint8(r.version))
	enc.writeUint64(r.generation)
	enc.writeUint64(r.seq)
	enc.writeUint8(uint8(r.kind))
	enc.writeString(r.transferID.String())
	d, hasD := r.dest.Get()
	enc.writeBool(hasD)
	if hasD {
		d.writeCanonical(enc)
	}
	enc.writeUint64(r.offset)
	enc.writeUint64(r.length)
	enc.writeUint64(r.totalBytes)
	writeOptDigest(enc, r.digest)
	writeOptDigest(enc, r.prevDigest)
	return enc.err
}
func writeOptDigest(enc *canonicalEncoder, opt algebraic.Option[security.Digest]) {
	d, ok := opt.Get()
	enc.writeBool(ok)
	if ok {
		if sum, valid := d.Bytes(); valid {
			enc.writeBytes(sum[:])
		} else {
			enc.err = ErrInvalidJournal
		}
	}
}

type recoveryAcc struct {
	meta           TransferMeta
	offset, chunks uint64
	lastSeq        uint64
	lastDigest     security.Digest
	verifiedDigest algebraic.Option[security.Digest]
	phase          JournalRecordKind
	commitSeen     bool
}

func RecoverTransferFromJournal(records []TransferJournalRecord) (TransferState, []TransferEffect, []TransferEvent, error) {
	meta, first, err := parseJournalInitMeta(records)
	if err != nil {
		return nil, nil, nil, err
	}
	acc := recoveryAcc{meta: meta, lastSeq: 1, lastDigest: first.recordDigest, phase: JournalRecordInit}
	for i := 1; i < len(records); i++ {
		if err := applyRecoveryRecord(&acc, records[i]); err != nil {
			acc.commitSeen = acc.commitSeen || hasCommitMarkerInTail(records[i:], acc.meta)
			return failClosedRecovery(acc, err)
		}
	}
	return finalizeRecoveryAcc(acc)
}
func parseJournalInitMeta(records []TransferJournalRecord) (TransferMeta, TransferJournalRecord, error) {
	if len(records) == 0 || len(records) > MaxJournalRecords {
		return TransferMeta{}, TransferJournalRecord{}, fmt.Errorf("%w: journal_records count %d exceeds limit %d", ErrCorruptJournal, len(records), MaxJournalRecords)
	}
	first := records[0]
	dest, okD := first.dest.Get()
	if !first.IsValid() || first.kind != JournalRecordInit || first.seq != 1 || !okD {
		return TransferMeta{}, TransferJournalRecord{}, fmt.Errorf("%w: init_record is invalid", ErrCorruptJournal)
	}
	meta, err := NewTransferMeta(TransferMetaSpec{first.transferID, dest, first.totalBytes, first.digest, first.version, first.generation})
	if err != nil {
		return TransferMeta{}, TransferJournalRecord{}, fmt.Errorf("%w: %w", ErrCorruptJournal, err)
	}
	return meta, first, nil
}
func hasCommitMarkerInTail(tail []TransferJournalRecord, meta TransferMeta) bool {
	return slices.ContainsFunc(tail, func(rec TransferJournalRecord) bool {
		return rec.IsValid() && rec.transferID.Equal(meta.transferID) && rec.generation == meta.generation &&
			(rec.kind == JournalRecordCommitStarted || rec.kind == JournalRecordCommitted)
	})
}

// inspectCorruptJournalPrefix replays records up to the first corrupt entry and returns the
// intact prefix's recovered state kind, whether any commit marker was observed, and the cause error.
func inspectCorruptJournalPrefix(records []TransferJournalRecord) (TransferStateKind, bool, error) {
	meta, first, err := parseJournalInitMeta(records)
	if err != nil {
		return TransferKindInvalid, false, err
	}
	acc := recoveryAcc{meta: meta, lastSeq: 1, lastDigest: first.recordDigest, phase: JournalRecordInit}
	var corruptErr error
	commitSeen := false
	for i := 1; i < len(records); i++ {
		if aErr := applyRecoveryRecord(&acc, records[i]); aErr != nil {
			corruptErr = aErr
			commitSeen = acc.commitSeen || hasCommitMarkerInTail(records[i:], acc.meta)
			break
		}
	}
	if commitSeen {
		return TransferKindUncertainCommit, true, corruptErr
	}
	st, _, _, rErr := finalizeRecoveryAcc(acc)
	if rErr != nil {
		return TransferKindInvalid, false, rErr
	}
	if st == nil {
		return TransferKindInvalid, false, corruptErr
	}
	return st.Kind(), false, corruptErr
}
func applyRecoveryRecord(acc *recoveryAcc, rec TransferJournalRecord) error {
	if !rec.IsValid() || !rec.transferID.Equal(acc.meta.transferID) || rec.version != acc.meta.journalVersion ||
		rec.generation != acc.meta.generation || rec.totalBytes != acc.meta.totalBytes || rec.seq != acc.lastSeq+1 {
		return fmt.Errorf("%w: journal_sequence is invalid", ErrCorruptJournal)
	}
	if prev, ok := rec.prevDigest.Get(); acc.meta.journalVersion == JournalVersionV2 && (!ok || !prev.Equal(acc.lastDigest)) {
		return fmt.Errorf("%w: prev_digest_chain is invalid", ErrCorruptJournal)
	}
	if err := advanceRecoveryPhase(acc, rec); err != nil {
		return err
	}
	acc.lastSeq, acc.lastDigest = rec.seq, rec.recordDigest
	return nil
}
func applyRecoveryChunk(acc *recoveryAcc, rec TransferJournalRecord) error {
	if (acc.phase != JournalRecordInit && acc.phase != JournalRecordChunk) || rec.offset != acc.offset || rec.length > acc.meta.totalBytes-acc.offset {
		return fmt.Errorf("%w: chunk_offset is invalid", ErrCorruptJournal)
	}
	acc.offset, acc.chunks, acc.phase = acc.offset+rec.length, acc.chunks+1, JournalRecordChunk
	return nil
}
func applyRecoveryVerified(acc *recoveryAcc, rec TransferJournalRecord) error {
	dig, ok := rec.digest.Get()
	exp, hasExp := acc.meta.expectedDigest.Get()
	canVerify := acc.phase == JournalRecordInit || acc.phase == JournalRecordChunk || acc.phase == JournalRecordVerified
	if !canVerify || acc.offset != acc.meta.totalBytes || !ok || (hasExp && !exp.Equal(dig)) {
		return fmt.Errorf("%w: verified_digest is invalid", ErrCorruptJournal)
	}
	if prev, hasPrev := acc.verifiedDigest.Get(); hasPrev && !prev.Equal(dig) {
		return fmt.Errorf("%w: verified_digest is invalid", ErrCorruptJournal)
	}
	acc.verifiedDigest, acc.phase = algebraic.Some(dig), JournalRecordVerified
	return nil
}
func advanceRecoveryPhase(acc *recoveryAcc, rec TransferJournalRecord) error {
	switch rec.kind {
	case JournalRecordChunk:
		return applyRecoveryChunk(acc, rec)
	case JournalRecordVerified:
		return applyRecoveryVerified(acc, rec)
	case JournalRecordCommitStarted:
		if acc.phase != JournalRecordVerified {
			return fmt.Errorf("%w: state %s only accepts verified_before_commit_started", ErrCorruptJournal, acc.phase.String())
		}
		acc.commitSeen, acc.phase = true, JournalRecordCommitStarted
	case JournalRecordCommitted:
		if acc.phase != JournalRecordCommitStarted {
			return fmt.Errorf("%w: state %s only accepts commit_started_before_committed", ErrCorruptJournal, acc.phase.String())
		}
		acc.phase = JournalRecordCommitted
	case JournalRecordAborted:
		if acc.phase == JournalRecordCommitted || acc.phase == JournalRecordAborted {
			return fmt.Errorf("%w: terminal state %s accepts no input", ErrCorruptJournal, acc.phase.String())
		}
		acc.phase = JournalRecordAborted
	default:
		return fmt.Errorf("%w: unknown journal_record: %s", ErrCorruptJournal, rec.kind.String())
	}
	return nil
}
func failClosedRecovery(acc recoveryAcc, err error) (TransferState, []TransferEffect, []TransferEvent, error) {
	if acc.commitSeen {
		return &TransferUncertainCommit{tMix(
			acc.meta,
			TransferKindUncertainCommit,
			sanitizeReason(err.Error()),
		)}, nil, []TransferEvent{transferEvent(TransferEventUncertainCommit, acc.offset, err.Error())}, err
	}
	return &TransferAborted{tMix(
		acc.meta,
		TransferKindAborted,
		sanitizeReason(err.Error()),
	)}, []TransferEffect{simpleTransferEffect(TransferEffectCleanupStaging)}, []TransferEvent{transferEvent(TransferEventAborted, acc.offset, err.Error())}, err
}
func finalizeRecoveryAcc(acc recoveryAcc) (TransferState, []TransferEffect, []TransferEvent, error) {
	switch acc.phase {
	case JournalRecordInit, JournalRecordChunk:
		if acc.offset < acc.meta.totalBytes {
			return &TransferStreaming{tProg(
				acc.meta,
				TransferKindStreaming,
				acc.offset,
				acc.chunks,
				acc.lastSeq+1,
				acc.lastDigest,
			)}, nil, []TransferEvent{transferEvent(TransferEventRecovered, acc.offset, "streaming")}, nil
		}
		return &TransferVerifying{tProg(
			acc.meta,
			TransferKindVerifying,
			acc.offset,
			acc.chunks,
			acc.lastSeq+1,
			acc.lastDigest,
		)}, []TransferEffect{simpleTransferEffect(TransferEffectVerifyFullDigest)}, []TransferEvent{transferEvent(TransferEventRecovered, acc.offset, "verifying")}, nil
	case JournalRecordVerified:
		return &TransferVerifying{tProg(
			acc.meta,
			TransferKindVerifying,
			acc.offset,
			acc.chunks,
			acc.lastSeq+1,
			acc.lastDigest,
		)}, []TransferEffect{simpleTransferEffect(TransferEffectVerifyFullDigest)}, []TransferEvent{transferEvent(TransferEventRecovered, acc.offset, "reverify_before_commit")}, nil
	case JournalRecordCommitStarted:
		return &TransferUncertainCommit{tMix(
			acc.meta,
			TransferKindUncertainCommit,
			"crashed after commit_started before committed",
		)}, nil, []TransferEvent{transferEvent(TransferEventUncertainCommit, acc.offset, "crashed_mid_commit")}, nil
	case JournalRecordCommitted:
		return &TransferCommitted{tMix(acc.meta, TransferKindCommitted, "")}, nil, []TransferEvent{transferEvent(TransferEventRecovered, acc.offset, "committed")}, nil
	case JournalRecordAborted:
		return &TransferAborted{tMix(acc.meta, TransferKindAborted, "aborted_before_crash")}, []TransferEffect{simpleTransferEffect(TransferEffectCleanupStaging)}, []TransferEvent{transferEvent(
			TransferEventRecovered,
			acc.offset,
			"aborted",
		)}, nil
	default:
		return nil, nil, nil, ErrCorruptJournal
	}
}
