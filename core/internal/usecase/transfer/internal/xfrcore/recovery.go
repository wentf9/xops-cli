package xfrcore

import (
	"errors"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
)

type TransferRecoveryResult struct {
	TransferID        security.OperationID
	State             fsm.TransferState
	SelectedGen       uint64
	PrunedGenerations []uint64
	UncertainCommit   bool
	Effects           []fsm.TransferEffect
}

func ExtractLatestJournalDest(snaps []ports.JournalGenerationSnapshot) (fsm.TransferDest, bool) {
	for i := len(snaps) - 1; i >= 0; i-- {
		var recs []fsm.TransferJournalRecord
		if snaps[i].Corrupt() {
			recs = snaps[i].PartialRecords()
		} else {
			recs = snaps[i].Records()
		}
		if len(recs) > 0 && recs[0].IsValid() && recs[0].Kind() == fsm.JournalRecordInit {
			if d, ok := recs[0].Dest().Get(); ok && d.IsValid() {
				return d, true
			}
		}
	}
	return algebraic.Zero[fsm.TransferDest](), false
}

func RecoverFromGenerationSnapshots(transferID security.OperationID, snaps []ports.JournalGenerationSnapshot) (TransferRecoveryResult, []uint64, error) {
	if err := validateSnapshotOrdering(snaps); err != nil {
		return TransferRecoveryResult{TransferID: transferID}, nil, err
	}
	if res, err, matched := detectAnyCommitUncertainty(transferID, snaps); matched {
		return res, nil, err
	}
	highest := snaps[len(snaps)-1]
	if highest.Corrupt() {
		return TransferRecoveryResult{
			TransferID:  transferID,
			SelectedGen: highest.Generation(),
		}, nil, domi18n.WrapS(ErrCorruptJournal, highest.Err(), domi18n.KeyUCTransferGenRollback, domi18n.Uint64("gen", highest.Generation()))
	}
	return recoverHealthyHighestWithLowers(transferID, snaps[:len(snaps)-1], highest)
}
func validateSnapshotOrdering(snaps []ports.JournalGenerationSnapshot) error {
	var prevGen uint64
	for _, snap := range snaps {
		if !snap.IsValid() || snap.Generation() <= prevGen {
			return domi18n.EF(ErrCorruptJournal, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "generation_snapshots"))
		}
		prevGen = snap.Generation()
	}
	if len(snaps) == 0 {
		return domi18n.EF(ErrCorruptJournal, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "generation_snapshots"))
	}
	return nil
}
func isCommitMarkerRecord(r fsm.TransferJournalRecord) bool {
	return r.IsValid() && (r.Kind() == fsm.JournalRecordCommitStarted || r.Kind() == fsm.JournalRecordCommitted)
}

func detectAnyCommitUncertainty(transferID security.OperationID, snaps []ports.JournalGenerationSnapshot) (TransferRecoveryResult, error, bool) {
	for i := len(snaps) - 1; i >= 0; i-- {
		snap := snaps[i]
		if snap.Corrupt() {
			if res, err, ok := detectCorruptSnapUncertainty(transferID, snap); ok {
				return res, err, true
			}
			continue
		}
		recs := snap.Records()
		st, _, _, rErr := fsm.RecoverTransferFromJournal(recs)
		if (st != nil && st.Kind() == fsm.TransferKindUncertainCommit) ||
			(rErr != nil && slices.ContainsFunc(recs, isCommitMarkerRecord)) {
			if st == nil || st.Kind() != fsm.TransferKindUncertainCommit {
				st = buildUncertainStateFromPartial(recs)
			}
			err := domi18n.EF(ErrUncertainCommit, domi18n.KeyUCTransferGenUncert, domi18n.Uint64("gen", snap.Generation()))
			if rErr != nil {
				err = domi18n.WrapS(ErrUncertainCommit, rErr, domi18n.KeyUCTransferGenUncert, domi18n.Uint64("gen", snap.Generation()))
			}
			return TransferRecoveryResult{
				TransferID:      transferID,
				State:           st,
				SelectedGen:     snap.Generation(),
				UncertainCommit: true,
			}, err, true
		}
	}
	return TransferRecoveryResult{}, nil, false
}

func detectCorruptSnapUncertainty(transferID security.OperationID, snap ports.JournalGenerationSnapshot) (TransferRecoveryResult, error, bool) {
	partial := snap.PartialRecords()
	uncertain := errors.Is(snap.Err(), ports.ErrLimitExceeded) || slices.ContainsFunc(partial, isCommitMarkerRecord)
	if !uncertain && len(partial) > 0 {
		// All payload bytes received/verified before corrupted tail: CommitStarted may have lived in the damaged tail.
		if st, _, _, rErr := fsm.RecoverTransferFromJournal(partial); rErr == nil && st != nil && st.Kind() == fsm.TransferKindVerifying {
			uncertain = true
		}
	}
	if !uncertain {
		return TransferRecoveryResult{}, nil, false
	}
	return TransferRecoveryResult{
		TransferID:      transferID,
		State:           buildUncertainStateFromPartial(partial),
		SelectedGen:     snap.Generation(),
		UncertainCommit: true,
	}, domi18n.WrapS(ErrUncertainCommit, snap.Err(), domi18n.KeyUCTransferGenUncert, domi18n.Uint64("gen", snap.Generation())), true
}
func buildUncertainStateFromPartial(partial []fsm.TransferJournalRecord) fsm.TransferState {
	cut := len(partial)
	if idx := slices.IndexFunc(partial, func(r fsm.TransferJournalRecord) bool { return r.Kind() == fsm.JournalRecordCommitStarted }); idx >= 0 {
		cut = idx + 1
	}
	st, _, _, _ := fsm.RecoverTransferFromJournal(partial[:cut])
	if st != nil && st.Kind() == fsm.TransferKindUncertainCommit {
		return st
	}
	return nil
}
func recoverHealthyHighestWithLowers(transferID security.OperationID, lowers []ports.JournalGenerationSnapshot, highest ports.JournalGenerationSnapshot) (TransferRecoveryResult, []uint64, error) {
	hiRecs := highest.Records()
	hiSt, hiEffs, _, hiErr := fsm.RecoverTransferFromJournal(hiRecs)
	if hiErr != nil || !fsm.TransferMetaOf(hiSt).TransferID().Equal(transferID) {
		return TransferRecoveryResult{
			TransferID:  transferID,
			SelectedGen: highest.Generation(),
		}, nil, domi18n.WrapS(ErrCorruptJournal, hiErr, domi18n.KeyUCTransferGenRollback, domi18n.Uint64("gen", highest.Generation()))
	}
	pruneList, hiMeta := make([]uint64, 0, len(lowers)), fsm.TransferMetaOf(hiSt)
	for _, lo := range lowers {
		if lo.Corrupt() {
			if err := verifyCorruptLowerSafe(lo, hiMeta); err != nil {
				return TransferRecoveryResult{TransferID: transferID, SelectedGen: highest.Generation()}, nil, err
			}
			pruneList = append(pruneList, lo.Generation())
			continue
		}
		loRecs := lo.Records()
		if loSt, _, _, loErr := fsm.RecoverTransferFromJournal(loRecs); loErr != nil || loSt == nil {
			return TransferRecoveryResult{TransferID: transferID, SelectedGen: highest.Generation()}, nil, domi18n.WrapSentinel(ErrCorruptJournal, loErr)
		}
		if _, _, _, dErr := fsm.RecoverTransferFromDualJournal(loRecs, hiRecs); dErr != nil {
			return TransferRecoveryResult{TransferID: transferID, SelectedGen: highest.Generation()}, nil, domi18n.WrapSentinel(ErrCorruptJournal, dErr)
		}
		// Preserve generations carrying CommitStarted (e.g. clean CommitStarted->Aborted after NotApplied)
		// as forensic evidence, aligned with PruneSupersededGeneration's isWALCommitMarker guardrail.
		if !slices.ContainsFunc(loRecs, isCommitMarkerRecord) {
			pruneList = append(pruneList, lo.Generation())
		}
	}
	return TransferRecoveryResult{TransferID: transferID, State: hiSt, SelectedGen: highest.Generation(), Effects: hiEffs}, pruneList, nil
}
func verifyCorruptLowerSafe(lo ports.JournalGenerationSnapshot, hiMeta fsm.TransferMeta) error {
	partial := lo.PartialRecords()
	if len(partial) == 0 || slices.ContainsFunc(partial, isCommitMarkerRecord) {
		return domi18n.WrapS(ErrCorruptJournal, lo.Err(), domi18n.KeyUCTransferGenRollback, domi18n.Uint64("gen", lo.Generation()))
	}
	// A corrupt lower generation may only be superseded/pruned if its intact prefix cleanly proves
	// pre-commit TransferKindAborted; otherwise unparseable trailing bytes could have held CommitStarted.
	loSt, _, _, loErr := fsm.RecoverTransferFromJournal(partial)
	if loErr != nil || loSt == nil || loSt.Kind() != fsm.TransferKindAborted {
		return domi18n.WrapS(ErrCorruptJournal, lo.Err(), domi18n.KeyUCTransferGenRollback, domi18n.Uint64("gen", lo.Generation()))
	}
	loMeta := fsm.TransferMetaOf(loSt)
	hiExp, okH := hiMeta.ExpectedDigest().Get()
	loExp, okL := loMeta.ExpectedDigest().Get()
	bad := loMeta.Generation() != lo.Generation() || !loMeta.TransferID().Equal(hiMeta.TransferID()) ||
		!loMeta.Dest().Equal(hiMeta.Dest()) || loMeta.TotalBytes() != hiMeta.TotalBytes() ||
		okH != okL || (okH && !hiExp.Equal(loExp))
	if bad {
		return domi18n.EF(
			ErrCorruptJournal,
			domi18n.KeyCommonMismatch,
			domi18n.Str("field", "journal_generation_meta"),
			domi18n.Uint64("expected", hiMeta.Generation()),
			domi18n.Uint64("actual", loMeta.Generation()),
		)
	}
	return nil
}
