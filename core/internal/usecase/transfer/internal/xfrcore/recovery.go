package xfrcore

import (
	"slices"

	"github.com/wentf9/xops-cli/core/domain/fsm"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
)

// TransferRecoveryResult 描述单任务双代 Journal 崩溃恢复裁决结果（父包 transfer 以同名类型别名导出）。
type TransferRecoveryResult struct {
	TransferID        security.OperationID
	State             fsm.TransferState
	SelectedGen       uint64
	PrunedGenerations []uint64
	UncertainCommit   bool
	Effects           []fsm.TransferEffect
}

// ExtractLatestJournalDest 自最高世代向下查找首条合法 Init 记录并返回其传输目标。
func ExtractLatestJournalDest(snaps []ports.JournalGenerationSnapshot) (fsm.TransferDest, bool) {
	for i := len(snaps) - 1; i >= 0; i-- {
		if recs := PickIf(snaps[i].Corrupt(), snaps[i].PartialRecords(), snaps[i].Records()); len(recs) > 0 && recs[0].IsValid() && recs[0].Kind() == fsm.JournalRecordInit {
			if d, ok := recs[0].Dest().Get(); ok && d.IsValid() {
				return d, true
			}
		}
	}
	return ZeroVal[fsm.TransferDest](), false
}

// RecoverFromGenerationSnapshots 是纯函数双代/多代恢复裁决核心，严格强制全部三条崩溃恢复铁律。
func RecoverFromGenerationSnapshots(transferID security.OperationID, snaps []ports.JournalGenerationSnapshot) (TransferRecoveryResult, []uint64, error) {
	if err := validateSnapshotOrdering(snaps); err != nil {
		return TransferRecoveryResult{TransferID: transferID}, nil, err
	}
	// 铁律 2（最高优先）：任意损坏世代含提交标记或健康世代悬停于 CommitStarted -> TransferUncertainCommit 零副作用。
	if res, err, matched := detectAnyCommitUncertainty(transferID, snaps); matched {
		return res, nil, err
	}
	// 铁律 1 & 3：高世代损坏（含空前缀损坏）严禁回退低世代，Fail-Closed 返回 ErrCorruptJournal。
	highest := snaps[len(snaps)-1]
	if highest.Corrupt() {
		return TransferRecoveryResult{TransferID: transferID, SelectedGen: highest.Generation()}, nil, domi18n.WrapS(ErrCorruptJournal, highest.Err(), domi18n.KeyUCTransferGenRollback, domi18n.Uint64("gen", highest.Generation()))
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
	return PickIf[error](len(snaps) == 0, domi18n.EF(ErrCorruptJournal, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "generation_snapshots")), nil)
}
func detectAnyCommitUncertainty(transferID security.OperationID, snaps []ports.JournalGenerationSnapshot) (TransferRecoveryResult, error, bool) {
	for i := len(snaps) - 1; i >= 0; i-- {
		snap := snaps[i]
		if snap.Corrupt() {
			if slices.ContainsFunc(snap.PartialRecords(), func(r fsm.TransferJournalRecord) bool {
				return r.IsValid() && (r.Kind() == fsm.JournalRecordCommitStarted || r.Kind() == fsm.JournalRecordCommitted)
			}) {
				return TransferRecoveryResult{TransferID: transferID, State: buildUncertainStateFromPartial(snap.PartialRecords()), SelectedGen: snap.Generation(), UncertainCommit: true}, domi18n.WrapS(ErrUncertainCommit, snap.Err(), domi18n.KeyUCTransferGenUncert, domi18n.Uint64("gen", snap.Generation())), true
			}
			continue
		}
		if st, _, _, _ := fsm.RecoverTransferFromJournal(snap.Records()); st != nil && st.Kind() == fsm.TransferKindUncertainCommit {
			return TransferRecoveryResult{TransferID: transferID, State: st, SelectedGen: snap.Generation(), UncertainCommit: true}, domi18n.EF(ErrUncertainCommit, domi18n.KeyUCTransferGenUncert, domi18n.Uint64("gen", snap.Generation())), true
		}
	}
	return TransferRecoveryResult{}, nil, false
}
func buildUncertainStateFromPartial(partial []fsm.TransferJournalRecord) fsm.TransferState {
	cut := len(partial)
	if idx := slices.IndexFunc(partial, func(r fsm.TransferJournalRecord) bool { return r.Kind() == fsm.JournalRecordCommitStarted }); idx >= 0 {
		cut = idx + 1
	}
	st, _, _, _ := fsm.RecoverTransferFromJournal(partial[:cut])
	return PickIf(st != nil && st.Kind() == fsm.TransferKindUncertainCommit, st, nil)
}
func recoverHealthyHighestWithLowers(transferID security.OperationID, lowers []ports.JournalGenerationSnapshot, highest ports.JournalGenerationSnapshot) (TransferRecoveryResult, []uint64, error) {
	hiRecs := highest.Records()
	hiSt, hiEffs, _, hiErr := fsm.RecoverTransferFromJournal(hiRecs)
	if hiErr != nil || !fsm.TransferMetaOf(hiSt).TransferID().Equal(transferID) {
		return TransferRecoveryResult{TransferID: transferID, SelectedGen: highest.Generation()}, nil, domi18n.WrapS(ErrCorruptJournal, hiErr, domi18n.KeyUCTransferGenRollback, domi18n.Uint64("gen", highest.Generation()))
	}
	pruneList, hiMeta := make([]uint64, 0, len(lowers)), fsm.TransferMetaOf(hiSt)
	for _, lo := range lowers {
		if lo.Corrupt() {
			if err := verifyCorruptLowerIdentity(lo.PartialRecords(), hiMeta); err != nil {
				return TransferRecoveryResult{TransferID: transferID, SelectedGen: highest.Generation()}, nil, err
			}
		} else if _, _, _, dErr := fsm.RecoverTransferFromDualJournal(lo.Records(), hiRecs); dErr != nil {
			return TransferRecoveryResult{TransferID: transferID, SelectedGen: highest.Generation()}, nil, domi18n.WrapSentinel(ErrCorruptJournal, dErr)
		}
		pruneList = append(pruneList, lo.Generation())
	}
	return TransferRecoveryResult{TransferID: transferID, State: hiSt, SelectedGen: highest.Generation(), Effects: hiEffs}, pruneList, nil
}
func verifyCorruptLowerIdentity(partial []fsm.TransferJournalRecord, hiMeta fsm.TransferMeta) error {
	if len(partial) == 0 || !partial[0].IsValid() || partial[0].Kind() != fsm.JournalRecordInit {
		return nil
	}
	first := partial[0]
	dest, okD := first.Dest().Get()
	hiExp, okH := hiMeta.ExpectedDigest().Get()
	loExp, okL := first.Digest().Get()
	bad := !okD || !first.TransferID().Equal(hiMeta.TransferID()) || !dest.Equal(hiMeta.Dest()) || first.TotalBytes() != hiMeta.TotalBytes() || okH != okL || (okH && !hiExp.Equal(loExp))
	return PickIf[error](bad, domi18n.EF(ErrCorruptJournal, domi18n.KeyCommonMismatch, domi18n.Str("field", "journal_generation_meta"), domi18n.Uint64("expected", hiMeta.Generation()), domi18n.Uint64("actual", first.Generation())), nil)
}
