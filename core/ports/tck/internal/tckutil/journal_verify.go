package tckutil

import (
	"context"
	"slices"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/fsm"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
)

func VerifyJournalSingleGen(t *testing.T, store ports.JournalStore) {
	t.Helper()
	ctx := context.Background()
	ent := NewDeterministicEntropy(21)
	idA, err := security.NewOperationIDFrom(ent)
	RequireNoErr(t, err, "opA")
	idB, err := security.NewOperationIDFrom(ent)
	RequireNoErr(t, err, "opB")
	chainA := MustV2JournalChain(t, idA)
	for _, rec := range chainA {
		RequireNoErr(t, store.Append(ctx, rec), "Append(chainA)")
	}
	chainB := MustV2JournalChain(t, idB)
	RequireNoErr(t, store.Append(ctx, chainB[0]), "Append(chainB[0])")
	loaded, err := store.Load(ctx, idA)
	RequireNoErr(t, err, "Load(idA)")
	RequireTrue(t, slices.EqualFunc(loaded, chainA, fsm.TransferJournalRecord.Equal), "加载序列须与写入记录逐条一致")
	state, _, _, err := fsm.RecoverTransferFromJournal(loaded)
	RequireNoErr(t, err, "RecoverTransferFromJournal")
	RequireTrue(t, state.Kind() == fsm.TransferKindCommitted, "完整 V2 链必须恢复为 Committed 态")
	active, err := store.ListActive(ctx)
	RequireNoErr(t, err, "ListActive")
	RequireTrue(t, len(active) == 2 && active[0].Compare(active[1]) < 0, "ListActive 须确定性排序返回活跃传输 ID")
	RequireNoErr(t, store.Delete(ctx, idA), "Delete(idA)")
	_, err = store.Load(ctx, idA)
	RequireErrIs(t, err, ports.ErrNotFound, "删除后 Load 须返回 ErrNotFound")
	RequireErrIs(t, store.Delete(ctx, idA), ports.ErrNotFound, "重复删除须返回 ErrNotFound")
}

func VerifyJournalDualGenAndPrune(t *testing.T, store ports.JournalStore) {
	t.Helper()
	ctx := context.Background()
	id, err := security.NewOperationIDFrom(NewDeterministicEntropy(61))
	RequireNoErr(t, err, "NewOperationIDFrom")
	gen1 := MustV2JournalChainGen(t, id, 1)[:2]
	gen2 := MustV2JournalChainGen(t, id, 2)
	// Create gen1 Seq==1 before gen2 (lower-gen Seq==1 must not resurrect after a higher gen exists),
	// while still appending gen1[1] after gen2 to verify Load returns (Generation asc, Seq asc).
	RequireNoErr(t, store.Append(ctx, gen1[0]), "Append(gen1[0])")
	for _, rec := range gen2 {
		RequireNoErr(t, store.Append(ctx, rec), "Append(gen2)")
	}
	RequireNoErr(t, store.Append(ctx, gen1[1]), "Append(gen1[1])")
	wantAll := append(slices.Clone(gen1), gen2...)
	loaded, err := store.Load(ctx, id)
	RequireNoErr(t, err, "Load(dual)")
	RequireTrue(t, slices.EqualFunc(loaded, wantAll, fsm.TransferJournalRecord.Equal), "Load 须按 (Generation 升序, Seq 升序) 稳定返回")
	snaps, err := store.LoadGenerations(ctx, id)
	RequireNoErr(t, err, "LoadGenerations")
	RequireTrue(t, len(snaps) == 2 && snaps[0].Generation() == 1 && snaps[1].Generation() == 2, "LoadGenerations 须按世代升序返回 [1, 2]")
	RequireTrue(t, !snaps[0].Corrupt() && !snaps[1].Corrupt(), "健康双代快照 Corrupt 须为 false")
	st, _, _, err := fsm.RecoverTransferFromDualJournal(snaps[0].Records(), snaps[1].Records())
	RequireNoErr(t, err, "RecoverTransferFromDualJournal(dual)")
	RequireTrue(t, st.Kind() == fsm.TransferKindCommitted && fsm.TransferMetaOf(st).Generation() == 2, "双代恢复须采纳更高世代 Committed 态")
	RequireNoErr(t, store.PruneGeneration(ctx, id, 1), "PruneGeneration(1)")
	RequireErrIs(t, store.PruneGeneration(ctx, id, 1), ports.ErrNotFound, "重复 PruneGeneration(1) 须返回 ErrNotFound")
	snaps2, err := store.LoadGenerations(ctx, id)
	RequireNoErr(t, err, "LoadGenerations(after prune 1)")
	RequireTrue(t, len(snaps2) == 1 && snaps2[0].Generation() == 2, "清理 Gen 1 后仅保留 Gen 2")
	RequireNoErr(t, store.PruneGeneration(ctx, id, 2), "PruneGeneration(2)")
	active, err := store.ListActive(ctx)
	RequireNoErr(t, err, "ListActive(empty)")
	RequireTrue(t, len(active) == 0, "清空全部世代后 ListActive 须为空")
}

func VerifyJournalCorruptionIsolation(t *testing.T, store ports.JournalStore, corrupt func(t *testing.T, s ports.JournalStore, id security.OperationID, gen uint64)) {
	t.Helper()
	ctx := context.Background()
	ent := NewDeterministicEntropy(73)
	idHi, err := security.NewOperationIDFrom(ent)
	RequireNoErr(t, err, "NewOperationIDFrom(idHi)")
	gen1Hi := MustV2JournalChainGen(t, idHi, 1)[:2]
	gen2Hi := MustV2JournalChainGen(t, idHi, 2)[:2]
	for _, rec := range append(slices.Clone(gen1Hi), gen2Hi...) {
		RequireNoErr(t, store.Append(ctx, rec), "Append(idHi)")
	}
	corrupt(t, store, idHi, 2)
	_, err = store.Load(ctx, idHi)
	RequireErrIs(t, err, ports.ErrCorruptData, "存在高世代损坏时合并 Load 须失败关闭并返回 ErrCorruptData")
	snapsHi, err := store.LoadGenerations(ctx, idHi)
	RequireNoErr(t, err, "LoadGenerations(high-gen corrupt)")
	RequireTrue(
		t,
		len(snapsHi) == 2 && snapsHi[0].Generation() == 1 && !snapsHi[0].Corrupt() && snapsHi[0].Err() == nil && snapsHi[0].PartialRecords() == nil && slices.EqualFunc(
			snapsHi[0].Records(),
			gen1Hi,
			fsm.TransferJournalRecord.Equal,
		),
		"健康 Gen 1 快照须完整保留且不受 Gen 2 损坏影响",
	)
	RequireTrue(t, snapsHi[1].Generation() == 2 && snapsHi[1].Corrupt() && snapsHi[1].Err() != nil && snapsHi[1].Records() == nil, "损坏 Gen 2 快照须显式隔离且 Records() 为 nil")
	idLo, err := security.NewOperationIDFrom(ent)
	RequireNoErr(t, err, "NewOperationIDFrom(idLo)")
	gen1Lo := MustV2JournalChainGen(t, idLo, 1)[:2]
	gen2Lo := MustV2JournalChainGen(t, idLo, 2)
	for _, rec := range append(slices.Clone(gen1Lo), gen2Lo...) {
		RequireNoErr(t, store.Append(ctx, rec), "Append(idLo)")
	}
	corrupt(t, store, idLo, 1)
	_, err = store.Load(ctx, idLo)
	RequireErrIs(t, err, ports.ErrCorruptData, "存在低世代损坏时合并 Load 须失败关闭并返回 ErrCorruptData")
	snapsLo, err := store.LoadGenerations(ctx, idLo)
	RequireNoErr(t, err, "LoadGenerations(low-gen corrupt)")
	RequireTrue(t, len(snapsLo) == 2 && snapsLo[0].Generation() == 1 && snapsLo[0].Corrupt() && snapsLo[0].Err() != nil && snapsLo[0].Records() == nil, "损坏 Gen 1 快照须显式隔离报告")
	RequireTrue(
		t,
		snapsLo[1].Generation() == 2 && !snapsLo[1].Corrupt() && snapsLo[1].Err() == nil && slices.EqualFunc(snapsLo[1].Records(), gen2Lo, fsm.TransferJournalRecord.Equal),
		"健康高世代 Gen 2 不得被低世代 Gen 1 损坏毒化",
	)
	st, _, _, err := fsm.RecoverTransferFromJournal(snapsLo[1].Records())
	RequireNoErr(t, err, "RecoverTransferFromJournal(healthy higher Gen 2)")
	RequireTrue(t, st.Kind() == fsm.TransferKindCommitted && fsm.TransferMetaOf(st).Generation() == 2, "低世代损坏隔离后应可前向恢复健康高世代 Gen 2（Committed）")
}
