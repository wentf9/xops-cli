package transfer_test

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestStreamTransfer_UploadDownloadZeroBytesAndManagedHandleLifecycle(t *testing.T) {
	defer goleak.VerifyNone(t)
	rig := newTransferRig(t, rigOptions{omitOperatorRead: true})
	defer rig.close()
	ctx := context.Background()

	upDest, err := fsm.NewUploadDest(mustRemotePath(t, "/srv/huge.bin"))
	requireNoErr(t, err, "NewUploadDest")

	t.Run("reject_exceeding_max_transfer_bytes", func(t *testing.T) {
		_, err = rig.svc.StartTransfer(ctx, transfer.StartTransferRequest{CallBase: rig.callBase(nil), Dest: upDest, TotalBytes: fsm.MaxTransferBytes + 1})
		requireErrIs(t, err, fsm.ErrTransferSizeExceeded, "超出 10 GiB 必须拒绝")
	})

	t.Run("chunked_upload_managed_handle_lifecycle_and_events", func(t *testing.T) {
		assertChunkedUploadManagedHandleLifecycle(t, ctx, rig, upDest)
	})

	t.Run("zero_byte_upload_and_abort_cleanup", func(t *testing.T) {
		assertZeroByteUploadAndAbortCleanup(t, ctx, rig)
	})
}

func assertChunkedUploadManagedHandleLifecycle(t *testing.T, ctx context.Context, rig *transferTestRig, upDest fsm.TransferDest) {
	t.Helper()
	payload := makePatternPayload(10000)
	expDig := security.DigestBytes(payload)
	requireNoErr(t, rig.remoteFS.MkdirAll(ctx, mustRemotePath(t, "/srv"), 0o755), "MkdirAll /srv")
	streamStart := mustNewOpStream(t, rig.rng)
	info, err := rig.svc.StartTransfer(ctx, transfer.StartTransferRequest{
		CallBase: rig.callBase(streamStart), Dest: upDest, TotalBytes: uint64(len(payload)), ExpectedDigest: algebraic.Some(expDig),
	})
	requireNoErr(t, err, "StartTransfer upload")
	assertHasStartedAndCompleted(t, drainOpStream(t, streamStart), true)

	stats := rig.pool.Stats()
	if stats.ActiveLeases != 0 || stats.ActiveHandles != 1 || rig.pool.EvictIdle() != 0 {
		t.Fatalf("托管句柄池状态异常: stats=%+v", stats)
	}
	_, err = rig.svc.WriteTransferChunk(ctx, transfer.WriteTransferChunkRequest{CallBase: rig.callBase(nil), Handle: info.Handle, Offset: 4096, Data: payload[4096:8192]})
	requireErrIs(t, err, fsm.ErrInvalidChunkOffset, "跳跃偏移必须拒绝")

	w1, err := rig.svc.WriteTransferChunk(ctx, transfer.WriteTransferChunkRequest{CallBase: rig.callBase(nil), Handle: info.Handle, Offset: 0, Data: payload[:4096]})
	requireNoErr(t, err, "chunk 1")
	w2, err := rig.svc.WriteTransferChunk(ctx, transfer.WriteTransferChunkRequest{CallBase: rig.callBase(nil), Handle: info.Handle, Offset: 4096, Data: payload[4096:]})
	requireNoErr(t, err, "chunk 2")
	if w1.StateKind != fsm.TransferKindStreaming || w2.StateKind != fsm.TransferKindVerifying {
		t.Fatalf("状态推进异常: w1=%s w2=%s", w1.StateKind, w2.StateKind)
	}
	snap, err := rig.svc.InspectTransfer(ctx, transfer.InspectTransferRequest{CallBase: rig.callBase(nil), TransferID: info.TransferID})
	requireNoErr(t, err, "InspectTransfer live")
	if !snap.LiveHandle || snap.StateKind != fsm.TransferKindVerifying || snap.Offset != uint64(len(payload)) {
		t.Fatalf("InspectTransfer 快照异常: %+v", snap)
	}
	comRes, err := rig.svc.CommitTransfer(ctx, transfer.CommitTransferRequest{CallBase: rig.callBase(nil), Handle: info.Handle})
	requireNoErr(t, err, "CommitTransfer upload")
	if comRes.State.Kind() != fsm.TransferKindCommitted || !bytes.Equal(mustReadRemote(t, rig.remoteFS, "/srv/huge.bin"), payload) {
		t.Fatalf("CommitTransfer 上传结果异常: %+v", comRes)
	}
	if rig.pool.Stats().ActiveHandles != 0 {
		t.Fatalf("提交后必须释放托管句柄，实际=%d", rig.pool.Stats().ActiveHandles)
	}
}

func assertZeroByteUploadAndAbortCleanup(t *testing.T, ctx context.Context, rig *transferTestRig) {
	t.Helper()
	zeroDest, err := fsm.NewUploadDest(mustRemotePath(t, "/srv/empty.bin"))
	requireNoErr(t, err, "zeroDest")
	zInfo, err := rig.svc.StartTransfer(ctx, transfer.StartTransferRequest{CallBase: rig.callBase(nil), Dest: zeroDest, TotalBytes: 0})
	requireNoErr(t, err, "StartTransfer 0-byte")
	if zInfo.State.Kind() != fsm.TransferKindVerifying {
		t.Fatalf("0 字节传输应直达 Verifying，实际=%s", zInfo.State.Kind())
	}
	_, err = rig.svc.CommitTransfer(ctx, transfer.CommitTransferRequest{CallBase: rig.callBase(nil), Handle: zInfo.Handle})
	requireNoErr(t, err, "CommitTransfer 0-byte")

	abDest, err := fsm.NewUploadDest(mustRemotePath(t, "/srv/abort.bin"))
	requireNoErr(t, err, "abDest")
	abInfo, err := rig.svc.StartTransfer(ctx, transfer.StartTransferRequest{CallBase: rig.callBase(nil), Dest: abDest, TotalBytes: 8})
	requireNoErr(t, err, "StartTransfer abort")
	_, err = rig.svc.WriteTransferChunk(ctx, transfer.WriteTransferChunkRequest{CallBase: rig.callBase(nil), Handle: abInfo.Handle, Offset: 0, Data: []byte("1234")})
	requireNoErr(t, err, "write partial before abort")
	requireNoErr(t, rig.svc.AbortTransfer(ctx, transfer.AbortTransferRequest{CallBase: rig.callBase(nil), Handle: abInfo.Handle, Reason: "user cancel"}), "AbortTransfer")
	if rig.pool.Stats().ActiveHandles != 0 {
		t.Fatalf("AbortTransfer 后句柄未释放")
	}
}

func TestStreamTransfer_DownloadScopedCommitTimesAndNoClobberAbort(t *testing.T) {
	defer goleak.VerifyNone(t)
	rig := newTransferRig(t, rigOptions{omitOperatorRead: true})
	defer rig.close()
	ctx := context.Background()

	payload := makePatternPayload(10000)
	expDig := security.DigestBytes(payload)
	remTime := time.Date(2025, time.September, 2, 7, 15, 0, 0, time.UTC)
	mustWriteRemote(t, rig.remoteFS, "/srv/huge.bin", payload)
	requireNoErr(t, rig.remoteFS.Chtimes(ctx, mustRemotePath(t, "/srv/huge.bin"), remTime, remTime), "Chtimes")

	dlDest, err := fsm.NewDownloadDest(mustLocalDest(t, "stream/dl.bin"))
	requireNoErr(t, err, "NewDownloadDest")
	dlInfo, err := rig.svc.StartTransfer(ctx, transfer.StartTransferRequest{
		CallBase: rig.callBase(nil), Dest: dlDest, ExpectedDigest: algebraic.Some(expDig),
		TransferSessionOptions: transfer.TransferSessionOptions{
			LocalRoot: algebraic.Some(rig.localRoot), RemoteSource: algebraic.Some(mustRemotePath(t, "/srv/huge.bin")), PreserveTimes: true,
		},
	})
	requireNoErr(t, err, "StartTransfer download")
	for {
		pRes, pErr := rig.svc.PullTransferChunk(ctx, transfer.PullTransferChunkRequest{CallBase: rig.callBase(nil), Handle: dlInfo.Handle, MaxChunkBytes: 4096})
		requireNoErr(t, pErr, "PullTransferChunk")
		if pRes.StateKind == fsm.TransferKindVerifying {
			break
		}
	}
	dlCom, err := rig.svc.CommitTransfer(ctx, transfer.CommitTransferRequest{CallBase: rig.callBase(nil), Handle: dlInfo.Handle})
	requireNoErr(t, err, "CommitTransfer download")
	if dlCom.State.Kind() != fsm.TransferKindCommitted || !bytes.Equal(mustReadLocal(t, rig.scopedFS, rig.localRoot, "stream/dl.bin"), payload) {
		t.Fatalf("流式下载落盘内容异常")
	}

	ncInfo, err := rig.svc.StartTransfer(ctx, transfer.StartTransferRequest{
		CallBase: rig.callBase(nil), Dest: dlDest,
		TransferSessionOptions: transfer.TransferSessionOptions{
			LocalRoot: algebraic.Some(rig.localRoot), RemoteSource: algebraic.Some(mustRemotePath(t, "/srv/huge.bin")), NoClobber: true,
		},
	})
	requireNoErr(t, err, "StartTransfer download noClobber")
	for {
		pRes, pErr := rig.svc.PullTransferChunk(ctx, transfer.PullTransferChunkRequest{CallBase: rig.callBase(nil), Handle: ncInfo.Handle, MaxChunkBytes: 8192})
		requireNoErr(t, pErr, "PullTransferChunk noClobber")
		if pRes.StateKind == fsm.TransferKindVerifying {
			break
		}
	}
	ncCom, err := rig.svc.CommitTransfer(ctx, transfer.CommitTransferRequest{CallBase: rig.callBase(nil), Handle: ncInfo.Handle})
	requireErrIs(t, err, ports.ErrAlreadyExists, "本地 NoClobber 冲突应确定性 NotApplied")
	if ncCom.State == nil || ncCom.State.Kind() != fsm.TransferKindAborted || rig.pool.Stats().ActiveHandles != 0 {
		t.Fatalf("确定性 NotApplied 必须转 Aborted 并释放句柄: %+v", ncCom)
	}
}

func TestStreamTransfer_CrashResumeSameGenAndNextGenPrune(t *testing.T) {
	defer goleak.VerifyNone(t)
	rig := newTransferRig(t, rigOptions{omitOperatorRead: true})
	defer rig.close()
	ctx := context.Background()

	payload := makePatternPayload(12000)
	expDig := security.DigestBytes(payload)
	requireNoErr(t, rig.remoteFS.MkdirAll(ctx, mustRemotePath(t, "/resume"), 0o755), "MkdirAll /resume")
	dest, err := fsm.NewUploadDest(mustRemotePath(t, "/resume/item.bin"))
	requireNoErr(t, err, "NewUploadDest")

	t.Run("same_gen_crash_resume_and_full_remote_rehash", func(t *testing.T) {
		info1, err := rig.svc.StartTransfer(ctx, transfer.StartTransferRequest{
			CallBase: rig.callBase(nil), Dest: dest, TotalBytes: uint64(len(payload)), ExpectedDigest: algebraic.Some(expDig),
		})
		requireNoErr(t, err, "StartTransfer")
		_, err = rig.svc.WriteTransferChunk(ctx, transfer.WriteTransferChunkRequest{CallBase: rig.callBase(nil), Handle: info1.Handle, Offset: 0, Data: payload[:4096]})
		requireNoErr(t, err, "WriteTransferChunk part1")

		hopDig, _ := rig.plan.HopDigestAt(0)
		requireNoErr(t, rig.pool.RetireHop(hopDig), "RetireHop")
		rec, err := rig.svc.RecoverTransfer(ctx, transfer.RecoverTransferRequest{CallBase: rig.callBase(nil), TransferID: info1.TransferID})
		requireNoErr(t, err, "RecoverTransfer mid-stream")
		if rec.State.Kind() != fsm.TransferKindStreaming || rec.SelectedGen != 1 {
			t.Fatalf("恢复状态异常: %+v", rec)
		}
		resInfo, err := rig.svc.ResumeTransfer(ctx, transfer.ResumeTransferRequest{CallBase: rig.callBase(nil), TransferID: info1.TransferID, StartNextGen: false})
		requireNoErr(t, err, "ResumeTransfer same gen")
		_, err = rig.svc.WriteTransferChunk(ctx, transfer.WriteTransferChunkRequest{CallBase: rig.callBase(nil), Handle: resInfo.Handle, Offset: 4096, Data: payload[4096:]})
		requireNoErr(t, err, "WriteTransferChunk part2")
		comRes, err := rig.svc.CommitTransfer(ctx, transfer.CommitTransferRequest{CallBase: rig.callBase(nil), Handle: resInfo.Handle})
		requireNoErr(t, err, "CommitTransfer after resume (full remote re-hash)")
		if comRes.State.Kind() != fsm.TransferKindCommitted || !bytes.Equal(mustReadRemote(t, rig.remoteFS, "/resume/item.bin"), payload) {
			t.Fatalf("同代续传提交结果异常: %+v", comRes)
		}
	})

	t.Run("start_next_gen_revokes_old_handle_and_prunes_gen1", func(t *testing.T) {
		dest2, err := fsm.NewUploadDest(mustRemotePath(t, "/resume/nextgen.bin"))
		requireNoErr(t, err, "dest2")
		g1Info, err := rig.svc.StartTransfer(ctx, transfer.StartTransferRequest{CallBase: rig.callBase(nil), Dest: dest2, TotalBytes: 8})
		requireNoErr(t, err, "start g1")
		g2Info, err := rig.svc.ResumeTransfer(ctx, transfer.ResumeTransferRequest{CallBase: rig.callBase(nil), TransferID: g1Info.TransferID, StartNextGen: true})
		requireNoErr(t, err, "ResumeTransfer StartNextGen")
		if g2Info.Meta.Generation() != 2 || rig.pool.Stats().ActiveHandles != 1 {
			t.Fatalf("期望 generation=2 且旧代句柄已原子释放: gen=%d active=%d", g2Info.Meta.Generation(), rig.pool.Stats().ActiveHandles)
		}
		_, err = rig.svc.WriteTransferChunk(ctx, transfer.WriteTransferChunkRequest{CallBase: rig.callBase(nil), Handle: g1Info.Handle, Offset: 0, Data: []byte("1234")})
		requireErrIs(t, err, pool.ErrHandleNotFound, "StartNextGen=true 必须撤销旧代 g1 活跃句柄")
		_, err = rig.svc.WriteTransferChunk(ctx, transfer.WriteTransferChunkRequest{CallBase: rig.callBase(nil), Handle: g2Info.Handle, Offset: 0, Data: []byte("12345678")})
		requireNoErr(t, err, "write g2")
		_, err = rig.svc.CommitTransfer(ctx, transfer.CommitTransferRequest{CallBase: rig.callBase(nil), Handle: g2Info.Handle})
		requireNoErr(t, err, "commit g2")

		rec2, err := rig.svc.RecoverTransfer(ctx, transfer.RecoverTransferRequest{CallBase: rig.callBase(nil), TransferID: g1Info.TransferID, PruneSuperseded: true})
		requireNoErr(t, err, "RecoverTransfer prune gen 1")
		if rec2.SelectedGen != 2 || len(rec2.PrunedGenerations) != 1 || rec2.PrunedGenerations[0] != 1 {
			t.Fatalf("高代恢复裁剪旧代异常: %+v", rec2)
		}
		snaps, err := rig.journals.LoadGenerations(ctx, g1Info.TransferID)
		requireNoErr(t, err, "LoadGenerations after prune")
		if len(snaps) != 1 || snaps[0].Generation() != 2 {
			t.Fatalf("裁剪后应仅剩 gen 2: %+v", snaps)
		}
	})
}

func TestRecoveryIronRules_CorruptHighGenAndEmptyPrefixNeverFallback(t *testing.T) {
	defer goleak.VerifyNone(t)
	rig := newTransferRig(t, rigOptions{omitOperatorRead: true})
	defer rig.close()
	ctx := context.Background()
	dest, err := fsm.NewUploadDest(mustRemotePath(t, "/iron/file.bin"))
	requireNoErr(t, err, "NewUploadDest")

	t.Run("iron_rule_1_corrupt_high_gen_never_falls_back", func(t *testing.T) {
		id1 := seedHealthyGen(t, rig, dest, 1, 16, seedStageStreaming)
		seedPartialGen(t, rig, id1, dest, 2, 16, seedStageStreaming)
		rig.journals.inner.CorruptGeneration(id1, 2, errors.New("crc mismatch on gen 2"))
		p0, d0 := rig.journals.mutationCounts()
		_, err := rig.svc.RecoverTransfer(ctx, transfer.RecoverTransferRequest{CallBase: rig.callBase(nil), TransferID: id1, PruneSuperseded: true})
		requireErrIs(t, err, transfer.ErrCorruptJournal, "铁律 1：高世代损坏严禁回退低世代")
		assertZeroJournalMutations(t, rig.journals, p0, d0, "铁律 1")
		_, err = rig.svc.ResumeTransfer(ctx, transfer.ResumeTransferRequest{CallBase: rig.callBase(nil), TransferID: id1})
		requireErrIs(t, err, transfer.ErrCorruptJournal, "损坏高世代严禁 Resume")
	})

	t.Run("iron_rule_3_empty_prefix_corrupt_high_gen_fail_closed", func(t *testing.T) {
		idEmpty := seedHealthyGen(t, rig, dest, 1, 16, seedStageCommitted)
		rig.journals.inner.CorruptGeneration(idEmpty, 2, errors.New("truncated header gen 2"))
		p1, d1 := rig.journals.mutationCounts()
		_, err := rig.svc.RecoverTransfer(ctx, transfer.RecoverTransferRequest{CallBase: rig.callBase(nil), TransferID: idEmpty, PruneSuperseded: true})
		requireErrIs(t, err, transfer.ErrCorruptJournal, "铁律 3：空前缀高世代损坏必须 Fail-Closed")
		assertZeroJournalMutations(t, rig.journals, p1, d1, "铁律 3")
	})

	t.Run("healthy_high_gen_supersedes_corrupt_low_gen_only_when_aborted_proven", func(t *testing.T) {
		// Pre-commit Aborted prefix + trailing corruption proves CommitStarted never lived in tail -> safe to prune.
		idLowAborted := seedAbortedGen(t, rig, dest, 1, 8)
		rig.journals.inner.CorruptGeneration(idLowAborted, 1, errors.New("gen 1 trailing junk after pre-commit abort"))
		seedGenWithID(t, rig, idLowAborted, dest, 2, 8, seedStageCommitted)
		recLowBad, err := rig.svc.RecoverTransfer(ctx, transfer.RecoverTransferRequest{CallBase: rig.callBase(nil), TransferID: idLowAborted, PruneSuperseded: true})
		requireNoErr(t, err, "健康高代可安全覆盖含完整提交前 Aborted 前缀的尾损坏低代")
		if recLowBad.SelectedGen != 2 || len(recLowBad.PrunedGenerations) != 1 || recLowBad.PrunedGenerations[0] != 1 {
			t.Fatalf("应选 gen 2 并裁剪 gen 1: %+v", recLowBad)
		}

		// Non-Aborted Streaming corrupt lower gen cannot prove absence of CommitStarted -> fail closed, NEVER prune.
		idLowStreaming := mustOpID(t, rig)
		seedGenWithID(t, rig, idLowStreaming, dest, 1, 8, seedStageStreaming)
		rig.journals.inner.CorruptGeneration(idLowStreaming, 1, errors.New("gen 1 corrupt during streaming"))
		seedGenWithID(t, rig, idLowStreaming, dest, 2, 8, seedStageCommitted)
		pS, dS := rig.journals.mutationCounts()
		_, err = rig.svc.RecoverTransfer(ctx, transfer.RecoverTransferRequest{CallBase: rig.callBase(nil), TransferID: idLowStreaming, PruneSuperseded: true})
		requireErrIs(t, err, transfer.ErrCorruptJournal, "未证明 Aborted 的 Streaming 损坏低代必须 Fail-Closed 禁裁剪")
		assertZeroJournalMutations(t, rig.journals, pS, dS, "streaming corrupt low gen")
	})

	t.Run("empty_prefix_or_oversized_corrupt_low_gen_fail_closed", func(t *testing.T) {
		for _, tc := range []struct {
			name          string
			cause         error
			wantErr       error
			wantUncertain bool
		}{
			{name: "corrupt_line1_empty_prefix", cause: errors.New("empty gen 1 header corrupt"), wantErr: transfer.ErrCorruptJournal},
			{name: "limit_exceeded_oversized_wal", cause: ports.ErrLimitExceeded, wantErr: transfer.ErrUncertainCommit, wantUncertain: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				idLowEmpty := mustOpID(t, rig)
				rig.journals.inner.CorruptGeneration(idLowEmpty, 1, tc.cause)
				seedGenWithID(t, rig, idLowEmpty, dest, 2, 8, seedStageCommitted)
				p0, d0 := rig.journals.mutationCounts()
				res, err := rig.svc.RecoverTransfer(ctx, transfer.RecoverTransferRequest{CallBase: rig.callBase(nil), TransferID: idLowEmpty, PruneSuperseded: true})
				requireErrIs(t, err, tc.wantErr, "空前缀/超限损坏低代必须 Fail-Closed 禁裁剪")
				if res.UncertainCommit != tc.wantUncertain {
					t.Fatalf("%s: UncertainCommit=%v, want %v", tc.name, res.UncertainCommit, tc.wantUncertain)
				}
				assertZeroJournalMutations(t, rig.journals, p0, d0, tc.name)
			})
		}
	})

	t.Run("corrupt_low_gen_dest_mismatch_fail_closed", func(t *testing.T) {
		idMismatch := mustOpID(t, rig)
		otherDest, err := fsm.NewUploadDest(mustRemotePath(t, "/iron/other.bin"))
		requireNoErr(t, err, "otherDest")
		seedPartialGen(t, rig, idMismatch, otherDest, 1, 8, seedStageStreaming)
		rig.journals.inner.CorruptGeneration(idMismatch, 1, errors.New("gen 1 mid-stream corrupt"))
		seedGenWithID(t, rig, idMismatch, dest, 2, 8, seedStageCommitted)
		p2, d2 := rig.journals.mutationCounts()
		_, err = rig.svc.RecoverTransfer(ctx, transfer.RecoverTransferRequest{CallBase: rig.callBase(nil), TransferID: idMismatch, PruneSuperseded: true})
		requireErrIs(t, err, transfer.ErrCorruptJournal, "损坏低代元数据不一致必须 Fail-Closed")
		assertZeroJournalMutations(t, rig.journals, p2, d2, "低代元数据不一致")
	})

	t.Run("iron_rule_1b_broken_v2_hash_chain_fail_closed", func(t *testing.T) {
		idBadChain := seedHealthyGen(t, rig, dest, 1, 8, seedStageStreaming)
		seedGenWithID(t, rig, idBadChain, dest, 2, 8, seedStageStreaming)
		tamperedRec, err := fsm.NewTransferJournalRecord(fsm.TransferJournalRecordSpec{
			Version: fsm.JournalVersionV2, Generation: 2, Seq: 3, Kind: fsm.JournalRecordChunk,
			TransferID: idBadChain, Offset: 4, Length: 4, TotalBytes: 8,
			Digest: algebraic.Some(security.DigestBytes([]byte("5678"))), PrevDigest: algebraic.Some(security.DigestBytes([]byte("forged-prev"))),
		})
		requireNoErr(t, err, "tamperedRec")
		requireNoErr(t, rig.journals.inner.Append(ctx, tamperedRec), "append tamperedRec")
		pChain, dChain := rig.journals.mutationCounts()
		_, err = rig.svc.RecoverTransfer(ctx, transfer.RecoverTransferRequest{CallBase: rig.callBase(nil), TransferID: idBadChain, PruneSuperseded: true})
		requireErrIs(t, err, transfer.ErrCorruptJournal, "铁律 1b：高代 V2 哈希链断裂严禁回退低代")
		assertZeroJournalMutations(t, rig.journals, pChain, dChain, "铁律 1b")
	})

	t.Run("dual_gen_split_brain_fail_closed", func(t *testing.T) {
		idSplit := seedHealthyGen(t, rig, dest, 1, 8, seedStageCommitted)
		seedPartialGen(t, rig, idSplit, dest, 2, 8, seedStageStreaming)
		p3, d3 := rig.journals.mutationCounts()
		_, err := rig.svc.RecoverTransfer(ctx, transfer.RecoverTransferRequest{CallBase: rig.callBase(nil), TransferID: idSplit, PruneSuperseded: true})
		requireErrIs(t, err, transfer.ErrCorruptJournal, "双代脑裂必须 Fail-Closed")
		assertZeroJournalMutations(t, rig.journals, p3, d3, "双代脑裂")
	})
}

func TestRecoveryIronRule2_UncertainCommitAndLiveAmbiguousCommitZeroSideEffects(t *testing.T) {
	defer goleak.VerifyNone(t)
	rig := newTransferRig(t, rigOptions{omitOperatorRead: true})
	defer rig.close()
	ctx := context.Background()
	dest, err := fsm.NewUploadDest(mustRemotePath(t, "/uncertain/data.bin"))
	requireNoErr(t, err, "NewUploadDest")

	t.Run("corrupt_high_gen_with_commit_started", func(t *testing.T) {
		idA := seedHealthyGen(t, rig, dest, 1, 8, seedStageStreaming)
		seedGenWithID(t, rig, idA, dest, 2, 8, seedStageCommitStarted)
		rig.journals.inner.CorruptGeneration(idA, 2, errors.New("trailing garbage after commit_started"))
		assertUncertainZeroSideEffects(t, rig, idA, 2, "损坏高代含 CommitStarted")
	})

	t.Run("corrupt_high_gen_with_committed", func(t *testing.T) {
		idB := seedHealthyGen(t, rig, dest, 1, 8, seedStageStreaming)
		seedGenWithID(t, rig, idB, dest, 2, 8, seedStageCommitted)
		rig.journals.inner.CorruptGeneration(idB, 2, errors.New("trailing bytes after committed"))
		assertUncertainZeroSideEffects(t, rig, idB, 2, "损坏高代含 Committed")
	})

	t.Run("corrupt_low_gen_with_commit_started", func(t *testing.T) {
		idC := mustOpID(t, rig)
		seedGenWithID(t, rig, idC, dest, 1, 8, seedStageCommitStarted)
		rig.journals.inner.CorruptGeneration(idC, 1, errors.New("gen 1 corrupt after commit_started"))
		seedGenWithID(t, rig, idC, dest, 2, 8, seedStageCommitted)
		assertUncertainZeroSideEffects(t, rig, idC, 1, "损坏低代含 CommitStarted")
	})

	t.Run("healthy_single_gen_at_commit_started", func(t *testing.T) {
		idD := seedHealthyGen(t, rig, dest, 1, 8, seedStageCommitStarted)
		assertUncertainZeroSideEffects(t, rig, idD, 1, "健康单代悬停 CommitStarted")
	})

	t.Run("live_rename_atomic_ambiguous_disconnect", func(t *testing.T) {
		assertLiveAmbiguousRenameDisconnect(t, ctx, rig)
	})

	t.Run("live_committed_journal_write_failure", func(t *testing.T) {
		assertLiveCommittedJournalFailure(t, ctx, rig)
	})

	t.Run("recover_all_transfers_continues_past_faults", func(t *testing.T) {
		allRes, err := rig.svc.RecoverAllTransfers(ctx, transfer.RecoverAllRequest{PruneSuperseded: false})
		requireNoErr(t, err, "RecoverAllTransfers")
		if len(allRes.Entries) < 5 {
			t.Fatalf("RecoverAllTransfers 应扫描全部活跃任务，实际=%d", len(allRes.Entries))
		}
	})
}

func assertLiveAmbiguousRenameDisconnect(t *testing.T, ctx context.Context, rig *transferTestRig) {
	t.Helper()
	requireNoErr(t, rig.remoteFS.MkdirAll(ctx, mustRemotePath(t, "/uncertain"), 0o755), "MkdirAll")
	liveDest, err := fsm.NewUploadDest(mustRemotePath(t, "/uncertain/live.bin"))
	requireNoErr(t, err, "liveDest")
	liveInfo, err := rig.svc.StartTransfer(ctx, transfer.StartTransferRequest{CallBase: rig.callBase(nil), Dest: liveDest, TotalBytes: 4})
	requireNoErr(t, err, "StartTransfer live")
	_, err = rig.svc.WriteTransferChunk(ctx, transfer.WriteTransferChunkRequest{CallBase: rig.callBase(nil), Handle: liveInfo.Handle, Offset: 0, Data: []byte("abcd")})
	requireNoErr(t, err, "write live")
	rig.dialer.mu.Lock()
	rig.dialer.onBeforeRenameAtomic = func(_ context.Context, _, _ pathalg.RemotePath) error { return ports.ErrClosed }
	rig.dialer.mu.Unlock()
	comRes, err := rig.svc.CommitTransfer(ctx, transfer.CommitTransferRequest{CallBase: rig.callBase(nil), Handle: liveInfo.Handle})
	rig.dialer.mu.Lock()
	rig.dialer.onBeforeRenameAtomic = nil
	rig.dialer.mu.Unlock()
	requireErrIs(t, err, transfer.ErrUncertainCommit, "RenameAtomic 歧义断连必须返回 ErrUncertainCommit")
	if comRes.State == nil || comRes.State.Kind() != fsm.TransferKindUncertainCommit {
		t.Fatalf("实时歧义提交必须进入 TransferUncertainCommit: %+v", comRes)
	}
	assertAuditContainsUnknownOutcome(t, rig.auditClust.Entries())
	assertUncertainZeroSideEffects(t, rig, liveInfo.TransferID, 1, "实时歧义提交后恢复")
}

func assertLiveCommittedJournalFailure(t *testing.T, ctx context.Context, rig *transferTestRig) {
	t.Helper()
	jFailDest, err := fsm.NewUploadDest(mustRemotePath(t, "/uncertain/jfail.bin"))
	requireNoErr(t, err, "jFailDest")
	jfInfo, err := rig.svc.StartTransfer(ctx, transfer.StartTransferRequest{CallBase: rig.callBase(nil), Dest: jFailDest, TotalBytes: 4})
	requireNoErr(t, err, "StartTransfer jfail")
	_, err = rig.svc.WriteTransferChunk(ctx, transfer.WriteTransferChunkRequest{CallBase: rig.callBase(nil), Handle: jfInfo.Handle, Offset: 0, Data: []byte("wxyz")})
	requireNoErr(t, err, "write jfail")
	rig.journals.mu.Lock()
	rig.journals.failOnAppendKind = fsm.JournalRecordCommitted
	rig.journals.appendErr = errors.New("disk full on committed journal")
	rig.journals.mu.Unlock()
	_, err = rig.svc.CommitTransfer(ctx, transfer.CommitTransferRequest{CallBase: rig.callBase(nil), Handle: jfInfo.Handle})
	rig.journals.mu.Lock()
	rig.journals.appendErr = nil
	rig.journals.mu.Unlock()
	requireErrIs(t, err, transfer.ErrUncertainCommit, "Committed WAL 写盘失败必须返回 ErrUncertainCommit")
}

func TestInspectTransfer_GateBeforeExistenceCheck(t *testing.T) {
	defer goleak.VerifyNone(t)
	rig := newTransferRig(t, rigOptions{
		profile:          gate.PolicyProfileStrictAgent,
		approvalThresh:   security.RiskSafe,
		omitOperatorRead: true,
	})
	defer rig.close()
	unknownID := mustOpID(t, rig)
	_, err := rig.svc.InspectTransfer(context.Background(), transfer.InspectTransferRequest{CallBase: rig.callBase(nil), TransferID: unknownID})
	if err == nil || errors.Is(err, transfer.ErrTransferNotFound) {
		t.Fatalf("INV-E5：InspectTransfer 必须先经 Gate 拒绝，严禁泄露 ErrTransferNotFound，实际=%v", err)
	}
	_, err = rig.svc.ResumeTransfer(context.Background(), transfer.ResumeTransferRequest{CallBase: rig.callBase(nil), TransferID: unknownID})
	if err == nil || errors.Is(err, transfer.ErrTransferNotFound) {
		t.Fatalf("INV-E5：ResumeTransfer 对未知 ID 必须先经 Gate 拒绝，实际=%v", err)
	}
}

func TestDST_TransferDualGenCrashRecovery(t *testing.T) {
	defer goleak.VerifyNone(t)
	seeds := resolveTransferDSTSeeds(t)
	rig := newTransferRig(t, rigOptions{omitOperatorRead: true})
	defer rig.close()
	dest, err := fsm.NewUploadDest(mustRemotePath(t, "/dst/payload.bin"))
	requireNoErr(t, err, "NewUploadDest")
	for _, seed := range seeds {
		runOneRecoveryDSTSeed(t, rig, dest, seed)
	}
}

func resolveTransferDSTSeeds(t *testing.T) []uint64 {
	t.Helper()
	if raw := os.Getenv("XOPS_DST_SEED"); raw != "" {
		v, err := strconv.ParseUint(raw, 10, 64)
		requireNoErr(t, err, "parse XOPS_DST_SEED")
		return []uint64{v}
	}
	n := 64
	if raw := os.Getenv("XOPS_DST_SEEDS"); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v <= 0 {
			t.Fatalf("无效 XOPS_DST_SEEDS=%q: %v", raw, err)
		}
		n = v
	}
	seeds := make([]uint64, n)
	for i := range n {
		seeds[i] = uint64(i) + 1
	}
	return seeds
}

type recoveryDSTScenario int

const (
	dstCaseHighGenNonEmptyCorrupt recoveryDSTScenario = iota
	dstCaseHighGenCommitStartedCorrupt
	dstCaseHighGenCommittedTailCorrupt
	dstCaseHighGenEmptyPrefixCorrupt
	dstCaseLowCorruptHighHealthyPrune
	dstCaseDualGenSplitBrain
	dstCaseCount
)

func runOneRecoveryDSTSeed(t *testing.T, rig *transferTestRig, dest fsm.TransferDest, seed uint64) {
	t.Helper()
	rng := sim.NewSeededRand(seed)
	id, err := security.NewOperationIDFrom(rng)
	requireNoErr(t, err, "NewOperationIDFrom")
	scenario := recoveryDSTScenario(rng.IntN(int(dstCaseCount)))
	p0, d0 := rig.journals.mutationCounts()
	ctx := context.Background()
	switch scenario {
	case dstCaseHighGenNonEmptyCorrupt:
		seedGenWithID(t, rig, id, dest, 1, 8, seedStageStreaming)
		seedGenWithID(t, rig, id, dest, 2, 8, seedStageStreaming)
		rig.journals.inner.CorruptGeneration(id, 2, errors.New("dst corrupt high"))
		_, recErr := rig.svc.RecoverTransfer(ctx, transfer.RecoverTransferRequest{CallBase: rig.callBase(nil), TransferID: id, PruneSuperseded: true})
		requireErrIs(t, recErr, transfer.ErrCorruptJournal, "DST seed 铁律1")
		assertZeroJournalMutations(t, rig.journals, p0, d0, "DST 铁律1")
	case dstCaseHighGenCommitStartedCorrupt:
		seedGenWithID(t, rig, id, dest, 1, 8, seedStageStreaming)
		seedGenWithID(t, rig, id, dest, 2, 8, seedStageCommitStarted)
		rig.journals.inner.CorruptGeneration(id, 2, errors.New("dst corrupt after commit_started"))
		res, recErr := rig.svc.RecoverTransfer(ctx, transfer.RecoverTransferRequest{CallBase: rig.callBase(nil), TransferID: id, PruneSuperseded: true})
		requireErrIs(t, recErr, transfer.ErrUncertainCommit, "DST seed 铁律2(CommitStarted)")
		if !res.UncertainCommit || res.State == nil || res.State.Kind() != fsm.TransferKindUncertainCommit {
			t.Fatalf("seed=%d 未进入 UncertainCommit: %+v", seed, res)
		}
		assertZeroJournalMutations(t, rig.journals, p0, d0, "DST 铁律2")
	case dstCaseHighGenCommittedTailCorrupt:
		seedGenWithID(t, rig, id, dest, 1, 8, seedStageStreaming)
		seedGenWithID(t, rig, id, dest, 2, 8, seedStageCommitted)
		rig.journals.inner.CorruptGeneration(id, 2, errors.New("dst corrupt after committed"))
		res, recErr := rig.svc.RecoverTransfer(ctx, transfer.RecoverTransferRequest{CallBase: rig.callBase(nil), TransferID: id, PruneSuperseded: true})
		requireErrIs(t, recErr, transfer.ErrUncertainCommit, "DST seed 铁律2(Committed)")
		if !res.UncertainCommit {
			t.Fatalf("seed=%d 必须停留 UncertainCommit", seed)
		}
		assertZeroJournalMutations(t, rig.journals, p0, d0, "DST 铁律2b")
	case dstCaseHighGenEmptyPrefixCorrupt:
		seedGenWithID(t, rig, id, dest, 1, 8, seedStageCommitted)
		rig.journals.inner.CorruptGeneration(id, 2, errors.New("dst empty high corrupt"))
		_, recErr := rig.svc.RecoverTransfer(ctx, transfer.RecoverTransferRequest{CallBase: rig.callBase(nil), TransferID: id, PruneSuperseded: true})
		requireErrIs(t, recErr, transfer.ErrCorruptJournal, "DST seed 铁律3")
		assertZeroJournalMutations(t, rig.journals, p0, d0, "DST 铁律3")
	case dstCaseLowCorruptHighHealthyPrune:
		seedAbortedGenWithID(t, rig, id, dest, 1, 8)
		rig.journals.inner.CorruptGeneration(id, 1, errors.New("dst corrupt low after pre-commit abort"))
		seedGenWithID(t, rig, id, dest, 2, 8, seedStageCommitted)
		res, recErr := rig.svc.RecoverTransfer(ctx, transfer.RecoverTransferRequest{CallBase: rig.callBase(nil), TransferID: id, PruneSuperseded: true})
		requireNoErr(t, recErr, "DST seed 健康高代覆盖提交前已中止尾损坏低代")
		if res.SelectedGen != 2 || len(res.PrunedGenerations) != 1 || res.PrunedGenerations[0] != 1 {
			t.Fatalf("seed=%d 裁剪结果异常: %+v", seed, res)
		}
	case dstCaseDualGenSplitBrain:
		seedGenWithID(t, rig, id, dest, 1, 8, seedStageCommitted)
		seedGenWithID(t, rig, id, dest, 2, 8, seedStageStreaming)
		_, recErr := rig.svc.RecoverTransfer(ctx, transfer.RecoverTransferRequest{CallBase: rig.callBase(nil), TransferID: id, PruneSuperseded: true})
		requireErrIs(t, recErr, transfer.ErrCorruptJournal, "DST seed 双代脑裂")
		assertZeroJournalMutations(t, rig.journals, p0, d0, "DST 脑裂")
	default:
		t.Fatalf("unexpected recovery DST scenario: %d", scenario)
	}
}

func assertUncertainZeroSideEffects(t *testing.T, rig *transferTestRig, id security.OperationID, expectGen uint64, label string) {
	t.Helper()
	ctx := context.Background()
	p0, d0 := rig.journals.mutationCounts()
	res, err := rig.svc.RecoverTransfer(ctx, transfer.RecoverTransferRequest{CallBase: rig.callBase(nil), TransferID: id, PruneSuperseded: true})
	requireErrIs(t, err, transfer.ErrUncertainCommit, label+" RecoverTransfer")
	if !res.UncertainCommit || res.SelectedGen != expectGen || res.State == nil || res.State.Kind() != fsm.TransferKindUncertainCommit {
		t.Fatalf("%s 必须返回 TransferUncertainCommit(gen=%d): %+v", label, expectGen, res)
	}
	assertZeroJournalMutations(t, rig.journals, p0, d0, label)
	_, err = rig.svc.ResumeTransfer(ctx, transfer.ResumeTransferRequest{CallBase: rig.callBase(nil), TransferID: id, StartNextGen: true})
	requireErrIs(t, err, transfer.ErrUncertainCommit, label+" ResumeTransfer 必须拒绝")
	assertZeroJournalMutations(t, rig.journals, p0, d0, label+" after resume")
}

func assertZeroJournalMutations(t *testing.T, js *spyJournalStore, prevPrunes, prevDeletes int, label string) {
	t.Helper()
	p, d := js.mutationCounts()
	if p != prevPrunes || d != prevDeletes {
		t.Fatalf("%s 违反零副作用铁律: prunes %d->%d deletes %d->%d", label, prevPrunes, p, prevDeletes, d)
	}
}

func assertAuditContainsUnknownOutcome(t *testing.T, entries []ports.AuditEntry) {
	t.Helper()
	for _, e := range entries {
		if e.Phase() == ports.AuditPhaseFinalized && e.Outcome() == ports.AuditOutcomeUnknown {
			return
		}
	}
	t.Fatalf("审计日志缺少 AuditOutcomeUnknown 记录")
}

func mustOpID(t *testing.T, rig *transferTestRig) security.OperationID {
	t.Helper()
	id, err := security.NewOperationIDFrom(rig.rng)
	requireNoErr(t, err, "NewOperationIDFrom")
	return id
}

type seedJournalStage uint8

const (
	seedStageStreaming seedJournalStage = iota
	seedStageCommitStarted
	seedStageCommitted
)

func seedHealthyGen(t *testing.T, rig *transferTestRig, dest fsm.TransferDest, gen, total uint64, stage seedJournalStage) security.OperationID {
	t.Helper()
	id := mustOpID(t, rig)
	seedGenWithID(t, rig, id, dest, gen, total, stage)
	return id
}

func seedPartialGen(t *testing.T, rig *transferTestRig, id security.OperationID, dest fsm.TransferDest, gen, total uint64, stage seedJournalStage) {
	t.Helper()
	seedGenWithID(t, rig, id, dest, gen, total, stage)
}

func seedGenWithID(t *testing.T, rig *transferTestRig, id security.OperationID, dest fsm.TransferDest, gen, total uint64, stage seedJournalStage) {
	t.Helper()
	meta, err := fsm.NewTransferMeta(fsm.TransferMetaSpec{TransferID: id, Dest: dest, TotalBytes: total, JournalVersion: fsm.JournalVersionV2, Generation: gen})
	requireNoErr(t, err, "NewTransferMeta")
	initSt, err := fsm.NewTransferState(meta)
	requireNoErr(t, err, "NewTransferState")
	st, effs, _, err := fsm.TransitionTransfer(initSt, fsm.TransferInputStart())
	requireNoErr(t, err, "Start")
	appendTestEffs(t, rig, effs)
	half := max(total/2, 1)
	if stage == seedStageStreaming {
		in, iErr := fsm.TransferInputChunk(0, half, security.DigestBytes(make([]byte, half)))
		requireNoErr(t, iErr, "TransferInputChunk half")
		_, effs, _, err = fsm.TransitionTransfer(st, in)
		requireNoErr(t, err, "Transition half")
		appendTestEffs(t, rig, effs)
		return
	}
	inAll, err := fsm.TransferInputChunk(0, total, security.DigestBytes(make([]byte, total)))
	requireNoErr(t, err, "TransferInputChunk all")
	st, effs, _, err = fsm.TransitionTransfer(st, inAll)
	requireNoErr(t, err, "Transition all")
	appendTestEffs(t, rig, effs)
	vIn, err := fsm.TransferInputVerifyResult(true, security.DigestBytes(make([]byte, total)), "")
	requireNoErr(t, err, "TransferInputVerifyResult")
	st, effs, _, err = fsm.TransitionTransfer(st, vIn)
	requireNoErr(t, err, "Transition verify")
	appendTestEffs(t, rig, effs)
	if stage == seedStageCommitStarted {
		return
	}
	cIn, err := fsm.TransferInputCommitResult(fsm.DurabilityCommitted, "ok")
	requireNoErr(t, err, "TransferInputCommitResult")
	_, effs, _, err = fsm.TransitionTransfer(st, cIn)
	requireNoErr(t, err, "Transition commit")
	appendTestEffs(t, rig, effs)
}

func appendTestEffs(t *testing.T, rig *transferTestRig, effs []fsm.TransferEffect) {
	t.Helper()
	for _, eff := range effs {
		if eff.Kind() == fsm.TransferEffectWriteJournal {
			rec, ok := eff.Record().Get()
			if !ok {
				t.Fatalf("missing journal record")
			}
			requireNoErr(t, rig.journals.inner.Append(context.Background(), rec), "Append test journal")
		}
	}
}

func TestResumeTransfer_INVE5AntiOracleOnExistingTasksAndRound2ProtectedPath(t *testing.T) {
	defer goleak.VerifyNone(t)
	denyRule, err := security.NewNodeOverrideRuleWithFloor("node-*", security.RiskDangerous, security.DecisionKindDeny)
	requireNoErr(t, err, "NewNodeOverrideRule")
	denyOvr, err := security.NewNodeOverrides(denyRule)
	requireNoErr(t, err, "NewNodeOverrides")
	rig := newTransferRig(t, rigOptions{
		profile: gate.PolicyProfileStrictAgent, approvalThresh: security.RiskDangerous,
		nodeOverrides: algebraic.Some(denyOvr), omitOperatorRead: true,
	})
	defer rig.close()
	ctx := context.Background()
	dest, err := fsm.NewUploadDest(mustRemotePath(t, "/tmp/oracle.bin"))
	requireNoErr(t, err, "dest")

	idCommitted := seedHealthyGen(t, rig, dest, 1, 8, seedStageCommitted)
	idUncertain := seedHealthyGen(t, rig, dest, 1, 8, seedStageCommitStarted)
	idStreaming := seedHealthyGen(t, rig, dest, 1, 8, seedStageStreaming)
	idCorrupt := mustOpID(t, rig)
	rig.journals.inner.CorruptGeneration(idCorrupt, 1, errors.New("corrupt"))
	idAborted := seedAbortedGen(t, rig, dest, 1, 8)

	sub, err := rig.bus.Subscribe()
	requireNoErr(t, err, "Subscribe bus")
	loadsBefore := rig.journals.loadGenCalls.Load()
	entriesBefore := len(rig.auditClust.Entries())

	for _, id := range []security.OperationID{idCommitted, idAborted, idUncertain, idCorrupt, idStreaming} {
		_, rErr := rig.svc.ResumeTransfer(ctx, transfer.ResumeTransferRequest{CallBase: rig.callBase(nil), TransferID: id})
		requireErrIs(t, rErr, gate.ErrAuthorizationDenied, "INV-E5：已存在任务被拒前严禁泄露存在性或状态")
	}
	sub.Close()
	if rig.journals.loadGenCalls.Load() != loadsBefore {
		t.Fatalf("Gate 拒绝前不应读取 JournalStore: before=%d after=%d", loadsBefore, rig.journals.loadGenCalls.Load())
	}
	assertNoTransferDiagnostics(t, sub)
	if !hasAuditOutcomeSince(rig.auditClust.Entries()[entriesBefore:], ports.AuditOutcomeDenied) {
		t.Fatalf("审计日志缺少 AuditOutcomeDenied 记录")
	}

	strictRig := newTransferRig(t, rigOptions{profile: gate.PolicyProfileStrictAgent, approvalThresh: security.RiskDangerous, omitOperatorRead: true})
	defer strictRig.close()
	requireNoErr(t, strictRig.remoteFS.MkdirAll(ctx, mustRemotePath(t, "/tmp"), 0o755), "MkdirAll /tmp")
	requireNoErr(t, strictRig.remoteFS.PutSymlink(mustRemotePath(t, "/tmp/res_link"), "/etc"), "PutSymlink /tmp/res_link")
	escDest, err := fsm.NewUploadDest(mustRemotePath(t, "/tmp/res_link/pwn.conf"))
	requireNoErr(t, err, "escDest")
	escID := seedHealthyGen(t, strictRig, escDest, 1, 8, seedStageStreaming)
	_, err = strictRig.svc.ResumeTransfer(ctx, transfer.ResumeTransferRequest{CallBase: strictRig.callBase(nil), TransferID: escID})
	requireErrIs(t, err, gate.ErrApprovalRequired, "ResumeTransfer Round-2 必须拦截经软链指向 /etc 的持久化目标")
}

func TestRecovery_UncertainCommitOutcomeUnknownAuditAndHealthyLowerCommitStarted(t *testing.T) {
	defer goleak.VerifyNone(t)
	rig := newTransferRig(t, rigOptions{omitOperatorRead: true})
	defer rig.close()
	ctx := context.Background()
	dest, err := fsm.NewUploadDest(mustRemotePath(t, "/unc/audit.bin"))
	requireNoErr(t, err, "dest")

	idMix := seedHealthyGen(t, rig, dest, 1, 8, seedStageCommitStarted)
	seedPartialGen(t, rig, idMix, dest, 2, 8, seedStageStreaming)
	rig.journals.inner.CorruptGeneration(idMix, 2, errors.New("gen 2 tail corrupt"))

	beforeRec := len(rig.auditClust.Entries())
	stRec := mustNewOpStream(t, rig.rng)
	res, err := rig.svc.RecoverTransfer(ctx, transfer.RecoverTransferRequest{CallBase: rig.callBase(stRec), TransferID: idMix, PruneSuperseded: true})
	requireErrIs(t, err, transfer.ErrUncertainCommit, "健康低代 CommitStarted + 损坏高代须判 ErrUncertainCommit")
	if !res.UncertainCommit || res.SelectedGen != 1 {
		t.Fatalf("应选中 UncertainCommit gen=1: %+v", res)
	}
	if !hasAuditOutcomeSince(rig.auditClust.Entries()[beforeRec:], ports.AuditOutcomeUnknown) {
		t.Fatalf("RecoverTransfer 命中 UncertainCommit 必须写入 AuditOutcomeUnknown")
	}
	assertStreamCompletedOutcomeKind(t, drainOpStream(t, stRec), execution.OutcomeKindUnknown)

	beforeRes := len(rig.auditClust.Entries())
	stRes := mustNewOpStream(t, rig.rng)
	_, err = rig.svc.ResumeTransfer(ctx, transfer.ResumeTransferRequest{CallBase: rig.callBase(stRes), TransferID: idMix})
	requireErrIs(t, err, transfer.ErrUncertainCommit, "ResumeTransfer 命中 UncertainCommit 须返回 ErrUncertainCommit")
	if !hasAuditOutcomeSince(rig.auditClust.Entries()[beforeRes:], ports.AuditOutcomeUnknown) {
		t.Fatalf("ResumeTransfer 命中 UncertainCommit 必须写入 AuditOutcomeUnknown")
	}
	assertStreamCompletedOutcomeKind(t, drainOpStream(t, stRes), execution.OutcomeKindUnknown)
}

func TestTransferAdmission_GenerationLockDuplicateIDAndLiveHandleMutex(t *testing.T) {
	defer goleak.VerifyNone(t)
	rig := newTransferRig(t, rigOptions{omitOperatorRead: true})
	defer rig.close()
	ctx := context.Background()
	requireNoErr(t, rig.remoteFS.MkdirAll(ctx, mustRemotePath(t, "/adm"), 0o755), "MkdirAll /adm")
	dest, err := fsm.NewUploadDest(mustRemotePath(t, "/adm/f.bin"))
	requireNoErr(t, err, "dest")

	t.Run("reject_start_generation_gt_1", func(t *testing.T) {
		_, err := rig.svc.StartTransfer(ctx, transfer.StartTransferRequest{CallBase: rig.callBase(nil), Dest: dest, TotalBytes: 4, Generation: 2})
		requireErrIs(t, err, transfer.ErrInvalidRequest, "StartTransfer 禁止指定 Generation > 1")
	})

	t.Run("reject_duplicate_persisted_transfer_id", func(t *testing.T) {
		idCom := seedHealthyGen(t, rig, dest, 1, 4, seedStageCommitted)
		idUnc := seedHealthyGen(t, rig, dest, 1, 4, seedStageCommitStarted)
		for _, existingID := range []security.OperationID{idCom, idUnc} {
			_, err := rig.svc.StartTransfer(ctx, transfer.StartTransferRequest{
				CallBase: rig.callBase(nil), TransferID: algebraic.Some(existingID), Dest: dest, TotalBytes: 4,
			})
			requireErrIs(t, err, ports.ErrAlreadyExists, "已落盘 TransferID 禁止重复 StartTransfer")
		}
	})

	t.Run("reject_duplicate_start_and_same_gen_resume_while_live", func(t *testing.T) {
		liveID := mustOpID(t, rig)
		info, err := rig.svc.StartTransfer(ctx, transfer.StartTransferRequest{
			CallBase: rig.callBase(nil), TransferID: algebraic.Some(liveID), Dest: dest, TotalBytes: 4,
		})
		requireNoErr(t, err, "StartTransfer live")
		_, err = rig.svc.StartTransfer(ctx, transfer.StartTransferRequest{
			CallBase: rig.callBase(nil), TransferID: algebraic.Some(liveID), Dest: dest, TotalBytes: 4,
		})
		requireErrIs(t, err, ports.ErrAlreadyExists, "活跃句柄存在时禁止重复 StartTransfer")
		_, err = rig.svc.ResumeTransfer(ctx, transfer.ResumeTransferRequest{
			CallBase: rig.callBase(nil), TransferID: liveID, StartNextGen: false,
		})
		requireErrIs(t, err, ports.ErrAlreadyExists, "同代句柄活跃时禁止双活 ResumeTransfer")
		requireNoErr(t, rig.svc.AbortTransfer(ctx, transfer.AbortTransferRequest{CallBase: rig.callBase(nil), Handle: info.Handle, Reason: "cleanup"}), "cleanup abort")
	})
}

func TestTransferRegister_AuditPostWriteErrorRollsBackHandle(t *testing.T) {
	defer goleak.VerifyNone(t)
	rig := newTransferRig(t, rigOptions{profile: gate.PolicyProfileDirectOperator, omitOperatorRead: true})
	defer rig.close()
	ctx := context.Background()
	dest, err := fsm.NewUploadDest(mustRemotePath(t, "/rb/out.bin"))
	requireNoErr(t, err, "dest")

	t.Run("start_transfer_audit_failure_rolls_back_handle", func(t *testing.T) {
		rig.auditSink.SetBoundaryHook(func(b sim.AuditBoundary, _ security.OperationID) {
			if b == sim.AuditBoundaryAfterAuthorized {
				rig.auditClust.SetENOSPC(true)
			}
		})
		info, err := rig.svc.StartTransfer(ctx, transfer.StartTransferRequest{CallBase: rig.callBase(nil), Dest: dest, TotalBytes: 4})
		rig.auditSink.SetBoundaryHook(nil)
		rig.auditClust.SetENOSPC(false)
		requireErrIs(t, err, ports.ErrAuditPostWrite, "StartTransfer 终态审计失败须返回 ErrAuditPostWrite")
		if info.Handle.IsValid() || rig.pool.Stats().ActiveHandles != 0 {
			t.Fatalf("StartTransfer 审计失败必须回滚句柄并返回零值: handleValid=%v active=%d", info.Handle.IsValid(), rig.pool.Stats().ActiveHandles)
		}
	})

	t.Run("resume_transfer_audit_failure_rolls_back_handle", func(t *testing.T) {
		resumeID := seedHealthyGen(t, rig, dest, 1, 4, seedStageStreaming)
		rig.auditSink.SetBoundaryHook(func(b sim.AuditBoundary, _ security.OperationID) {
			if b == sim.AuditBoundaryAfterAuthorized {
				rig.auditClust.SetENOSPC(true)
			}
		})
		resInfo, err := rig.svc.ResumeTransfer(ctx, transfer.ResumeTransferRequest{CallBase: rig.callBase(nil), TransferID: resumeID})
		rig.auditSink.SetBoundaryHook(nil)
		rig.auditClust.SetENOSPC(false)
		requireErrIs(t, err, ports.ErrAuditPostWrite, "ResumeTransfer 终态审计失败须返回 ErrAuditPostWrite")
		if resInfo.Handle.IsValid() || rig.pool.Stats().ActiveHandles != 0 {
			t.Fatalf("ResumeTransfer 审计失败必须回滚句柄并返回零值: handleValid=%v active=%d", resInfo.Handle.IsValid(), rig.pool.Stats().ActiveHandles)
		}
	})
}

func TestCommitTransfer_TransientVerifyPartialWALAndCommittedWALUncertainState(t *testing.T) {
	defer goleak.VerifyNone(t)
	rig := newTransferRig(t, rigOptions{omitOperatorRead: true})
	defer rig.close()
	ctx := context.Background()
	requireNoErr(t, rig.remoteFS.MkdirAll(ctx, mustRemotePath(t, "/cm"), 0o755), "MkdirAll /cm")

	t.Run("transient_verify_and_partial_wal_recovery", func(t *testing.T) {
		assertTransientVerifyAndPartialWALRecovery(t, rig)
	})

	t.Run("committed_wal_write_failure_transitions_to_uncertain_commit", func(t *testing.T) {
		dest3, err := fsm.NewUploadDest(mustRemotePath(t, "/cm/cwal.bin"))
		requireNoErr(t, err, "dest3")
		info3, err := rig.svc.StartTransfer(ctx, transfer.StartTransferRequest{CallBase: rig.callBase(nil), Dest: dest3, TotalBytes: 4})
		requireNoErr(t, err, "start3")
		_, err = rig.svc.WriteTransferChunk(ctx, transfer.WriteTransferChunkRequest{CallBase: rig.callBase(nil), Handle: info3.Handle, Offset: 0, Data: []byte("abcd")})
		requireNoErr(t, err, "write3")
		rig.journals.mu.Lock()
		rig.journals.failOnAppendKind, rig.journals.appendErr = fsm.JournalRecordCommitted, errors.New("disk full")
		rig.journals.mu.Unlock()
		beforeAud := len(rig.auditClust.Entries())
		stCom := mustNewOpStream(t, rig.rng)
		comRes, err := rig.svc.CommitTransfer(ctx, transfer.CommitTransferRequest{CallBase: rig.callBase(stCom), Handle: info3.Handle})
		rig.journals.mu.Lock()
		rig.journals.appendErr = nil
		rig.journals.mu.Unlock()
		requireErrIs(t, err, transfer.ErrUncertainCommit, "Committed WAL 写盘失败须返回 ErrUncertainCommit")
		if comRes.State == nil || comRes.State.Kind() != fsm.TransferKindUncertainCommit {
			t.Fatalf("Committed WAL 失败必须确定性转 TransferUncertainCommit，实际=%+v", comRes.State)
		}
		if !hasAuditOutcomeSince(rig.auditClust.Entries()[beforeAud:], ports.AuditOutcomeUnknown) {
			t.Fatalf("Committed WAL 失败必须写入 AuditOutcomeUnknown")
		}
		evs := drainOpStream(t, stCom)
		assertStreamCompletedOutcomeKind(t, evs, execution.OutcomeKindUnknown)
		assertStreamHasTransferState(t, evs, fsm.TransferKindUncertainCommit)
	})
}

func assertTransientVerifyAndPartialWALRecovery(t *testing.T, rig *transferTestRig) {
	t.Helper()
	ctx := context.Background()
	dest, err := fsm.NewUploadDest(mustRemotePath(t, "/cm/tv.bin"))
	requireNoErr(t, err, "dest")
	info, err := rig.svc.StartTransfer(ctx, transfer.StartTransferRequest{CallBase: rig.callBase(nil), Dest: dest, TotalBytes: 4})
	requireNoErr(t, err, "start")
	_, err = rig.svc.WriteTransferChunk(ctx, transfer.WriteTransferChunkRequest{CallBase: rig.callBase(nil), Handle: info.Handle, Offset: 0, Data: []byte("1234")})
	requireNoErr(t, err, "write")
	hopDig, _ := rig.plan.HopDigestAt(0)
	requireNoErr(t, rig.pool.RetireHop(hopDig), "RetireHop")
	resumed, err := rig.svc.ResumeTransfer(ctx, transfer.ResumeTransferRequest{CallBase: rig.callBase(nil), TransferID: info.TransferID})
	requireNoErr(t, err, "ResumeTransfer")

	rig.dialer.mu.Lock()
	rig.dialer.onReadChunk = func(context.Context, pathalg.RemotePath, int64, int64) error { return ports.ErrClosed }
	rig.dialer.mu.Unlock()
	_, err = rig.svc.CommitTransfer(ctx, transfer.CommitTransferRequest{CallBase: rig.callBase(nil), Handle: resumed.Handle})
	requireErrIs(t, err, ports.ErrClosed, "瞬态读盘失败须原样返回且不中止")
	rig.dialer.mu.Lock()
	rig.dialer.onReadChunk = nil
	rig.dialer.mu.Unlock()
	snap, err := rig.svc.InspectTransfer(ctx, transfer.InspectTransferRequest{CallBase: rig.callBase(nil), TransferID: info.TransferID})
	requireNoErr(t, err, "InspectTransfer after transient verify error")
	if !snap.LiveHandle || snap.StateKind != fsm.TransferKindVerifying {
		t.Fatalf("瞬态核验失败必须保留 Verifying 与活跃句柄: %+v", snap)
	}

	rig.journals.mu.Lock()
	rig.journals.failOnAppendKind, rig.journals.appendErr = fsm.JournalRecordCommitStarted, errors.New("wal transient")
	rig.journals.mu.Unlock()
	_, err = rig.svc.CommitTransfer(ctx, transfer.CommitTransferRequest{CallBase: rig.callBase(nil), Handle: resumed.Handle})
	rig.journals.mu.Lock()
	rig.journals.appendErr = nil
	rig.journals.mu.Unlock()
	if err == nil || rig.pool.Stats().ActiveHandles != 0 {
		t.Fatalf("部分 WAL 落盘失败必须返回错误并释放句柄: err=%v active=%d", err, rig.pool.Stats().ActiveHandles)
	}
	resumed2, err := rig.svc.ResumeTransfer(ctx, transfer.ResumeTransferRequest{CallBase: rig.callBase(nil), TransferID: info.TransferID})
	requireNoErr(t, err, "ResumeTransfer after partial WAL")
	com2, err := rig.svc.CommitTransfer(ctx, transfer.CommitTransferRequest{CallBase: rig.callBase(nil), Handle: resumed2.Handle})
	requireNoErr(t, err, "CommitTransfer retry after partial WAL")
	if com2.State.Kind() != fsm.TransferKindCommitted || string(mustReadRemote(t, rig.remoteFS, "/cm/tv.bin")) != "1234" {
		t.Fatalf("恢复后重试提交失败: %+v", com2)
	}
}

func TestStreamTransfer_CrossRequestSymlinkDriftAndEnrichedAuditParams(t *testing.T) {
	defer goleak.VerifyNone(t)
	rig := newTransferRig(t, rigOptions{profile: gate.PolicyProfileStrictAgent, approvalThresh: security.RiskDangerous, omitOperatorRead: true})
	defer rig.close()
	ctx := context.Background()
	requireNoErr(t, rig.remoteFS.MkdirAll(ctx, mustRemotePath(t, "/tmp/drift1"), 0o755), "MkdirAll drift1")
	requireNoErr(t, rig.remoteFS.MkdirAll(ctx, mustRemotePath(t, "/tmp/drift2"), 0o755), "MkdirAll drift2")
	requireNoErr(t, rig.remoteFS.MkdirAll(ctx, mustRemotePath(t, "/etc"), 0o755), "MkdirAll /etc")

	t.Run("write_chunk_parent_symlink_drift_escalates_zero_writes", func(t *testing.T) {
		dest1, err := fsm.NewUploadDest(mustRemotePath(t, "/tmp/drift1/a.bin"))
		requireNoErr(t, err, "dest1")
		info1, err := rig.svc.StartTransfer(ctx, transfer.StartTransferRequest{CallBase: rig.callBase(nil), Dest: dest1, TotalBytes: 4})
		requireNoErr(t, err, "start1")
		requireNoErr(t, rig.remoteFS.RemoveDir(ctx, mustRemotePath(t, "/tmp/drift1")), "rm drift1")
		requireNoErr(t, rig.remoteFS.PutSymlink(mustRemotePath(t, "/tmp/drift1"), "/etc"), "symlink drift1->/etc")
		var chunkWrites atomic.Int64
		rig.dialer.mu.Lock()
		rig.dialer.onWriteChunk = func(context.Context, pathalg.RemotePath, int64, int64) error { chunkWrites.Add(1); return nil }
		rig.dialer.mu.Unlock()
		beforeW := len(rig.auditClust.Entries())
		_, err = rig.svc.WriteTransferChunk(ctx, transfer.WriteTransferChunkRequest{CallBase: rig.callBase(nil), Handle: info1.Handle, Offset: 0, Data: []byte("evil")})
		rig.dialer.mu.Lock()
		rig.dialer.onWriteChunk = nil
		rig.dialer.mu.Unlock()
		requireErrIs(t, err, gate.ErrScopeEscalated, "WriteTransferChunk 跨请求软链漂移必须返回 ErrScopeEscalated")
		if chunkWrites.Load() != 0 {
			t.Fatalf("漂移拦截后不得调用远端 WriteChunk，实际=%d", chunkWrites.Load())
		}
		assertAuditParamsContainTransferID(t, rig.auditClust.Entries()[beforeW:], info1.TransferID.String())
		requireNoErr(t, rig.svc.AbortTransfer(ctx, transfer.AbortTransferRequest{CallBase: rig.callBase(nil), Handle: info1.Handle, Reason: "drift"}), "abort1")
	})

	t.Run("commit_transfer_target_symlink_drift_aborts_not_applied", func(t *testing.T) {
		dest2, err := fsm.NewUploadDest(mustRemotePath(t, "/tmp/drift2/b.bin"))
		requireNoErr(t, err, "dest2")
		info2, err := rig.svc.StartTransfer(ctx, transfer.StartTransferRequest{CallBase: rig.callBase(nil), Dest: dest2, TotalBytes: 4})
		requireNoErr(t, err, "start2")
		_, err = rig.svc.WriteTransferChunk(ctx, transfer.WriteTransferChunkRequest{CallBase: rig.callBase(nil), Handle: info2.Handle, Offset: 0, Data: []byte("abcd")})
		requireNoErr(t, err, "write2")
		requireNoErr(t, rig.remoteFS.PutSymlink(mustRemotePath(t, "/tmp/drift2/b.bin"), "/etc/b.bin"), "symlink b.bin->/etc/b.bin")
		com2, err := rig.svc.CommitTransfer(ctx, transfer.CommitTransferRequest{CallBase: rig.callBase(nil), Handle: info2.Handle})
		requireErrIs(t, err, gate.ErrScopeEscalated, "CommitTransfer 跨请求软链漂移必须返回 ErrScopeEscalated")
		if com2.State == nil || com2.State.Kind() != fsm.TransferKindAborted {
			t.Fatalf("CommitTransfer 漂移拦截应按 DurabilityNotApplied 转 Aborted: %+v", com2)
		}
		if _, sErr := rig.remoteFS.Lstat(ctx, mustRemotePath(t, "/etc/b.bin")); sErr == nil {
			t.Fatalf("/etc/b.bin 不得被写入")
		}
	})
}

func seedAbortedGen(t *testing.T, rig *transferTestRig, dest fsm.TransferDest, gen, total uint64) security.OperationID {
	t.Helper()
	id := mustOpID(t, rig)
	seedAbortedGenWithID(t, rig, id, dest, gen, total)
	return id
}

func seedAbortedGenWithID(t *testing.T, rig *transferTestRig, id security.OperationID, dest fsm.TransferDest, gen, total uint64) {
	t.Helper()
	meta, err := fsm.NewTransferMeta(fsm.TransferMetaSpec{TransferID: id, Dest: dest, TotalBytes: total, JournalVersion: fsm.JournalVersionV2, Generation: gen})
	requireNoErr(t, err, "meta")
	initSt, err := fsm.NewTransferState(meta)
	requireNoErr(t, err, "initSt")
	st, effs, _, err := fsm.TransitionTransfer(initSt, fsm.TransferInputStart())
	requireNoErr(t, err, "start")
	appendTestEffs(t, rig, effs)
	_, effs, _, err = fsm.TransitionTransfer(st, fsm.TransferInputAbort("seeded"))
	requireNoErr(t, err, "abort")
	appendTestEffs(t, rig, effs)
}

func hasAuditOutcomeSince(entries []ports.AuditEntry, want ports.AuditOutcome) bool {
	for _, e := range entries {
		if e.Outcome() == want {
			return true
		}
	}
	return false
}

func assertAuditParamsContainTransferID(t *testing.T, entries []ports.AuditEntry, wantID string) {
	t.Helper()
	for _, e := range entries {
		if e.Binding().Parameters()["transfer_id"] == wantID {
			return
		}
	}
	t.Fatalf("审计记录缺少 transfer_id=%s 参数上下文", wantID)
}

func assertStreamCompletedOutcomeKind(t *testing.T, evs []events.Event, want execution.OutcomeKind) {
	t.Helper()
	for _, ev := range evs {
		if c, ok := ev.(*events.OperationCompletedEvent); ok {
			out, has := c.Outcome().Get()
			if !has || out.Kind() != want {
				t.Fatalf("OperationCompletedEvent.Outcome=%v(has=%v), want %s", out, has, want)
			}
			return
		}
	}
	t.Fatalf("事件流缺少 OperationCompletedEvent")
}

func assertStreamHasTransferState(t *testing.T, evs []events.Event, want fsm.TransferStateKind) {
	t.Helper()
	for _, ev := range evs {
		if f, ok := ev.(*events.FSMTransitionEvent); ok && f.ToState() == want.String() {
			return
		}
	}
	t.Fatalf("事件流缺少目标状态 %s 的 FSMTransitionEvent", want)
}

func assertNoTransferDiagnostics(t *testing.T, sub *events.SystemSubscription) {
	t.Helper()
	for {
		ev, ok, err := sub.Next(context.Background())
		requireNoErr(t, err, "SystemSubscription.Next")
		if !ok {
			return
		}
		if d, ok := ev.(*events.DiagnosticEvent); ok && d.Scope() == events.DiagnosticScopeTransfer {
			t.Fatalf("Gate 拒绝前不应向 SystemBus 发射 transfer 诊断事件: code=%s msg=%s", d.Code(), d.Message())
		}
	}
}

func TestStreamTransfer_TwoStepApprovalWithoutTransferIDAndConsistentAuditParams(t *testing.T) {
	defer goleak.VerifyNone(t)
	rig := newTransferRig(t, rigOptions{
		profile:          gate.PolicyProfileStrictAgent,
		approvalThresh:   security.RiskDangerous,
		omitOperatorRead: true,
	})
	defer rig.close()
	ctx := context.Background()
	requireNoErr(t, rig.remoteFS.MkdirAll(ctx, mustRemotePath(t, "/etc"), 0o755), "MkdirAll /etc")
	requireNoErr(t, rig.remoteFS.MkdirAll(ctx, mustRemotePath(t, "/tmp"), 0o755), "MkdirAll /tmp")

	t.Run("start_transfer_without_id_approval_and_audit_meta", func(t *testing.T) {
		dest, err := fsm.NewUploadDest(mustRemotePath(t, "/etc/approved.bin"))
		requireNoErr(t, err, "NewUploadDest")
		baseReq := transfer.StartTransferRequest{CallBase: rig.callBase(nil), Dest: dest, TotalBytes: 4}
		_, err = rig.svc.StartTransfer(ctx, baseReq)
		if !errors.Is(err, gate.ErrApprovalRequired) || !errors.Is(err, ports.ErrApprovalChannelUnavailable) {
			t.Fatalf("无通道 StartTransfer(TransferID=None) 应失败关闭，实际=%v", err)
		}

		approvedReq := baseReq
		approvedReq.Approver = newTransferApprover(ports.ApprovalDecisionApproved)
		info, err := rig.svc.StartTransfer(ctx, approvedReq)
		requireNoErr(t, err, "携带显式 Approver 执行 StartTransfer(TransferID=None) 必须成功")
		if !info.TransferID.IsValid() || !info.Handle.IsValid() {
			t.Fatalf("受权后句柄与 TransferID 必须有效: %+v", info)
		}
		beforeWrite := len(rig.auditClust.Entries())
		_, err = rig.svc.WriteTransferChunk(ctx, transfer.WriteTransferChunkRequest{CallBase: rig.callBase(nil), Handle: info.Handle, Offset: 0, Data: []byte("okay")})
		requireNoErr(t, err, "WriteTransferChunk after approval")
		_, err = rig.svc.CommitTransfer(ctx, transfer.CommitTransferRequest{CallBase: rig.callBase(nil), Handle: info.Handle})
		requireNoErr(t, err, "CommitTransfer after approval")
		if string(mustReadRemote(t, rig.remoteFS, "/etc/approved.bin")) != "okay" {
			t.Fatalf("审批后远端文件内容不符")
		}
		assertAuditParamsContainTransferMeta(t, rig.auditClust.Entries()[beforeWrite:], info.TransferID.String(), "upload", dest.String())
	})

	t.Run("resume_transfer_round2_approval_and_audit_meta", func(t *testing.T) {
		resDest, err := fsm.NewUploadDest(mustRemotePath(t, "/tmp/res_params.bin"))
		requireNoErr(t, err, "resDest")
		resID := seedHealthyGen(t, rig, resDest, 1, 8, seedStageStreaming)
		resReq := transfer.ResumeTransferRequest{CallBase: rig.callBase(nil), TransferID: resID}
		_, err = rig.svc.ResumeTransfer(ctx, resReq)
		if !errors.Is(err, gate.ErrApprovalRequired) || !errors.Is(err, ports.ErrApprovalChannelUnavailable) {
			t.Fatalf("StrictAgent 无通道 ResumeTransfer 应失败关闭，实际=%v", err)
		}
		resReq.Approver = newTransferApprover(ports.ApprovalDecisionApproved)
		resInfo, err := rig.svc.ResumeTransfer(ctx, resReq)
		requireNoErr(t, err, "携带显式 Approver 执行 ResumeTransfer 必须成功")
		beforeResOp := len(rig.auditClust.Entries())
		requireNoErr(t, rig.svc.AbortTransfer(ctx, transfer.AbortTransferRequest{CallBase: rig.callBase(nil), Handle: resInfo.Handle, Reason: "audit-check"}), "AbortTransfer")
		assertAuditParamsContainTransferMeta(t, rig.auditClust.Entries()[beforeResOp:], resID.String(), "upload", resDest.String())
	})
}

func assertAuditParamsContainTransferMeta(t *testing.T, entries []ports.AuditEntry, wantID, wantDir, wantTarget string) {
	t.Helper()
	for _, e := range entries {
		p := e.Binding().Parameters()
		if p["transfer_id"] == wantID && p["direction"] == wantDir && p["target"] == wantTarget {
			return
		}
	}
	t.Fatalf("审计记录缺少完整传输上下文: transfer_id=%s direction=%s target=%s", wantID, wantDir, wantTarget)
}

func TestStreamDownload_LstatSymlinkRejectAndCrossRequestDriftAndAnchorPinning(t *testing.T) {
	defer goleak.VerifyNone(t)
	assertStreamDownloadSymlinkRejectAndDrift(t)
	assertStreamDownloadAnchorMismatchPullAndCommit(t)
}

func assertStreamDownloadSymlinkRejectAndDrift(t *testing.T) {
	t.Helper()
	ctx := context.Background()

	t.Run("lstat_rejects_symlink_source", func(t *testing.T) {
		opRig := newTransferRig(t, rigOptions{omitOperatorRead: true})
		defer opRig.close()
		mustWriteRemote(t, opRig.remoteFS, "/etc/shadow", []byte("root:secret"))
		requireNoErr(t, opRig.remoteFS.MkdirAll(ctx, mustRemotePath(t, "/tmp"), 0o755), "MkdirAll /tmp")
		requireNoErr(t, opRig.remoteFS.PutSymlink(mustRemotePath(t, "/tmp/sym_src"), "/etc/shadow"), "PutSymlink sym_src")
		dlDest, err := fsm.NewDownloadDest(mustLocalDest(t, "stream/sym.bin"))
		requireNoErr(t, err, "NewDownloadDest")
		_, err = opRig.svc.StartTransfer(ctx, transfer.StartTransferRequest{
			CallBase: opRig.callBase(nil), Dest: dlDest,
			TransferSessionOptions: transfer.TransferSessionOptions{
				LocalRoot: algebraic.Some(opRig.localRoot), RemoteSource: algebraic.Some(mustRemotePath(t, "/tmp/sym_src")),
			},
		})
		requireErrIs(t, err, ports.ErrSymlinkRejected, "StartTransfer(Download) 必须经 Lstat 拒绝软链源")
	})

	t.Run("pull_chunk_cross_request_symlink_drift_escalates", func(t *testing.T) {
		strictRig := newTransferRig(t, rigOptions{profile: gate.PolicyProfileStrictAgent, approvalThresh: security.RiskDangerous, omitOperatorRead: true})
		defer strictRig.close()
		srcPath := mustRemotePath(t, "/tmp/pub/a.bin")
		mustWriteRemote(t, strictRig.remoteFS, srcPath.String(), []byte("12345678"))
		mustWriteRemote(t, strictRig.remoteFS, "/etc/shadow", []byte("root:secret"))
		dlDestA, err := fsm.NewDownloadDest(mustLocalDest(t, "stream/a.bin"))
		requireNoErr(t, err, "dlDestA")
		info, err := strictRig.svc.StartTransfer(ctx, transfer.StartTransferRequest{
			CallBase: strictRig.callBase(nil), Dest: dlDestA,
			TransferSessionOptions: transfer.TransferSessionOptions{
				LocalRoot: algebraic.Some(strictRig.localRoot), RemoteSource: algebraic.Some(srcPath),
			},
		})
		requireNoErr(t, err, "StartTransfer download a.bin")
		requireNoErr(t, strictRig.remoteFS.Remove(ctx, srcPath), "remove a.bin")
		requireNoErr(t, strictRig.remoteFS.PutSymlink(srcPath, "/etc/shadow"), "swap a.bin->/etc/shadow")
		var readCalls atomic.Int64
		strictRig.dialer.mu.Lock()
		strictRig.dialer.onReadChunk = func(context.Context, pathalg.RemotePath, int64, int64) error { readCalls.Add(1); return nil }
		strictRig.dialer.mu.Unlock()
		_, err = strictRig.svc.PullTransferChunk(ctx, transfer.PullTransferChunkRequest{CallBase: strictRig.callBase(nil), Handle: info.Handle, MaxChunkBytes: 4})
		strictRig.dialer.mu.Lock()
		strictRig.dialer.onReadChunk = nil
		strictRig.dialer.mu.Unlock()
		requireErrIs(t, err, gate.ErrScopeEscalated, "PullTransferChunk 跨请求软链漂移必须返回 ErrScopeEscalated")
		if readCalls.Load() != 0 {
			t.Fatalf("漂移拦截后不得读取远端分片，实际=%d", readCalls.Load())
		}
		requireNoErr(t, strictRig.svc.AbortTransfer(ctx, transfer.AbortTransferRequest{CallBase: strictRig.callBase(nil), Handle: info.Handle, Reason: "cleanup"}), "abort drift")
	})
}

func assertStreamDownloadAnchorMismatchPullAndCommit(t *testing.T) {
	t.Helper()
	rig := newTransferRig(t, rigOptions{omitOperatorRead: true})
	defer rig.close()
	ctx := context.Background()

	t.Run("pull_chunk_remote_anchor_mismatch", func(t *testing.T) {
		srcB := mustRemotePath(t, "/tmp/pub/b.bin")
		mustWriteRemote(t, rig.remoteFS, srcB.String(), []byte("12345678"))
		dlB, err := fsm.NewDownloadDest(mustLocalDest(t, "stream/b.bin"))
		requireNoErr(t, err, "dlB")
		infoB, err := rig.svc.StartTransfer(ctx, transfer.StartTransferRequest{
			CallBase: rig.callBase(nil), Dest: dlB,
			TransferSessionOptions: transfer.TransferSessionOptions{LocalRoot: algebraic.Some(rig.localRoot), RemoteSource: algebraic.Some(srcB)},
		})
		requireNoErr(t, err, "start b.bin")
		_, err = rig.svc.PullTransferChunk(ctx, transfer.PullTransferChunkRequest{CallBase: rig.callBase(nil), Handle: infoB.Handle, MaxChunkBytes: 4})
		requireNoErr(t, err, "pull b.bin first half")
		mustWriteRemote(t, rig.remoteFS, srcB.String(), []byte("ABCD5678"))
		_, err = rig.svc.PullTransferChunk(ctx, transfer.PullTransferChunkRequest{CallBase: rig.callBase(nil), Handle: infoB.Handle, MaxChunkBytes: 4})
		requireErrIs(t, err, ports.ErrRemoteAnchorMismatch, "拉片间隙远端换源必须触发 ErrRemoteAnchorMismatch")
		requireNoErr(t, rig.svc.AbortTransfer(ctx, transfer.AbortTransferRequest{CallBase: rig.callBase(nil), Handle: infoB.Handle, Reason: "anchor-drift"}), "abort b.bin")
	})

	t.Run("commit_transfer_remote_anchor_mismatch_aborts", func(t *testing.T) {
		srcC := mustRemotePath(t, "/tmp/pub/c.bin")
		mustWriteRemote(t, rig.remoteFS, srcC.String(), []byte("12345678"))
		dlC, err := fsm.NewDownloadDest(mustLocalDest(t, "stream/c.bin"))
		requireNoErr(t, err, "dlC")
		infoC, err := rig.svc.StartTransfer(ctx, transfer.StartTransferRequest{
			CallBase: rig.callBase(nil), Dest: dlC,
			TransferSessionOptions: transfer.TransferSessionOptions{LocalRoot: algebraic.Some(rig.localRoot), RemoteSource: algebraic.Some(srcC)},
		})
		requireNoErr(t, err, "start c.bin")
		pRes, err := rig.svc.PullTransferChunk(ctx, transfer.PullTransferChunkRequest{CallBase: rig.callBase(nil), Handle: infoC.Handle, MaxChunkBytes: 8})
		requireNoErr(t, err, "pull c.bin all")
		if pRes.StateKind != fsm.TransferKindVerifying {
			t.Fatalf("应进入 Verifying，实际=%s", pRes.StateKind)
		}
		mustWriteRemote(t, rig.remoteFS, srcC.String(), []byte("ZZZZZZZZ"))
		comC, err := rig.svc.CommitTransfer(ctx, transfer.CommitTransferRequest{CallBase: rig.callBase(nil), Handle: infoC.Handle})
		requireErrIs(t, err, ports.ErrRemoteAnchorMismatch, "CommitTransfer 前远端换源必须触发 ErrRemoteAnchorMismatch")
		if comC.State == nil || comC.State.Kind() != fsm.TransferKindAborted || rig.pool.Stats().ActiveHandles != 0 {
			t.Fatalf("CommitTransfer 锚点失配必须转 Aborted 并释放句柄: %+v active=%d", comC, rig.pool.Stats().ActiveHandles)
		}
		requireNoErr(t, rig.scopedFS.WithRoot(rig.localRoot, func(root ports.RootHandle) error {
			_, lErr := root.Lstat(mustLocalDest(t, "stream/c.bin"))
			requireErrIs(t, lErr, ports.ErrNotFound, "提交阻断后本地目标文件不得存在")
			return nil
		}), "verify no local c.bin")
	})
}

func TestResumeTransfer_CanonicalizerStoreErrorAndConcurrentSlotMutex(t *testing.T) {
	defer goleak.VerifyNone(t)
	assertResumeCanonicalizerStoreError(t)
	assertConcurrentResumeSlotMutex(t)
}

func assertResumeCanonicalizerStoreError(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	strictRig := newTransferRig(t, rigOptions{profile: gate.PolicyProfileStrictAgent, approvalThresh: security.RiskDangerous, omitOperatorRead: true})
	defer strictRig.close()
	dest, err := fsm.NewUploadDest(mustRemotePath(t, "/tmp/ioerr.bin"))
	requireNoErr(t, err, "dest")
	tidErr := seedHealthyGen(t, strictRig, dest, 1, 8, seedStageStreaming)
	ioErr := errors.New("journal backend io timeout")
	strictRig.journals.mu.Lock()
	strictRig.journals.loadGenErr = ioErr
	strictRig.journals.mu.Unlock()
	_, err = strictRig.svc.ResumeTransfer(ctx, transfer.ResumeTransferRequest{CallBase: strictRig.callBase(nil), TransferID: tidErr})
	strictRig.journals.mu.Lock()
	strictRig.journals.loadGenErr = nil
	strictRig.journals.mu.Unlock()
	requireErrIs(t, err, ioErr, "Round-2 LoadGenerations 非 ErrNotFound 存储故障必须 Fail-Closed")
}

func assertConcurrentResumeSlotMutex(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	rig := newTransferRig(t, rigOptions{omitOperatorRead: true})
	defer rig.close()
	dest, err := fsm.NewUploadDest(mustRemotePath(t, "/tmp/race.bin"))
	requireNoErr(t, err, "dest")
	tidRace := seedHealthyGen(t, rig, dest, 1, 8, seedStageStreaming)

	var ready atomic.Int32
	goCh := make(chan struct{})
	var resMu sync.Mutex
	var winners []transfer.TransferHandleInfo
	var dupErrs int
	runOne := func(c context.Context) error {
		if ready.Add(1) == 2 {
			close(goCh)
		}
		select {
		case <-goCh:
		case <-c.Done():
			return c.Err()
		}
		info, rErr := rig.svc.ResumeTransfer(c, transfer.ResumeTransferRequest{CallBase: rig.callBase(nil), TransferID: tidRace, StartNextGen: false})
		resMu.Lock()
		defer resMu.Unlock()
		if rErr == nil {
			winners = append(winners, info)
			return nil
		}
		if errors.Is(rErr, ports.ErrAlreadyExists) {
			dupErrs++
			return nil
		}
		return rErr
	}
	requireNoErr(t, conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		for range 2 {
			if gErr := n.Go(runOne); gErr != nil {
				return gErr
			}
		}
		return nil
	}), "concurrent ResumeTransfer race")
	if len(winners) != 1 || dupErrs != 1 || rig.pool.Stats().ActiveHandles != 1 {
		t.Fatalf("并发同代 ResumeTransfer 互斥异常: winners=%d dupErrs=%d active=%d", len(winners), dupErrs, rig.pool.Stats().ActiveHandles)
	}
	requireNoErr(t, rig.svc.AbortTransfer(ctx, transfer.AbortTransferRequest{CallBase: rig.callBase(nil), Handle: winners[0].Handle, Reason: "cleanup"}), "cleanup winner")
}

func TestInspectTransfer_CrossPlanHandleAndActiveBindingRejection(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	denyRule, err := security.NewNodeOverrideRuleWithFloor("node-denied", security.RiskSafe, security.DecisionKindDeny)
	requireNoErr(t, err, "NewNodeOverrideRuleWithFloor")
	overrides, err := security.NewNodeOverrides(denyRule)
	requireNoErr(t, err, "NewNodeOverrides")

	rig := newTransferRig(t, rigOptions{
		profile:          gate.PolicyProfileStrictAgent,
		approvalThresh:   security.RiskDangerous,
		nodeOverrides:    algebraic.Some(overrides),
		omitOperatorRead: true,
	})
	defer rig.close()

	planA := mustTestPlanForNode(t, "node-allowed", "198.51.100.42")
	planB := mustTestPlanForNode(t, "node-other", "198.51.100.99")
	planDenied := mustTestPlanForNode(t, "node-denied", "198.51.100.100")
	baseA := transfer.CallBase{Plan: planA, NodeID: "node-allowed"}
	baseB := transfer.CallBase{Plan: planB, NodeID: "node-other"}
	baseDenied := transfer.CallBase{Plan: planDenied, NodeID: "node-denied"}

	requireNoErr(t, rig.remoteFS.MkdirAll(ctx, mustRemotePath(t, "/srv"), 0o755), "MkdirAll /srv")
	destB, err := fsm.NewUploadDest(mustRemotePath(t, "/srv/b-cross.bin"))
	requireNoErr(t, err, "NewUploadDest")
	infoB, err := rig.svc.StartTransfer(ctx, transfer.StartTransferRequest{
		CallBase: baseB, Dest: destB, TotalBytes: 16,
	})
	requireNoErr(t, err, "StartTransfer node-other")
	defer func() {
		_ = rig.svc.AbortTransfer(ctx, transfer.AbortTransferRequest{CallBase: baseB, Handle: infoB.Handle, Reason: "cleanup"})
	}()

	t.Run("explicit_cross_plan_handle_rejected_before_gate", func(t *testing.T) {
		beforeAudit := len(rig.auditClust.Entries())
		_, err := rig.svc.InspectTransfer(ctx, transfer.InspectTransferRequest{
			CallBase: baseA, TransferID: infoB.TransferID, Handle: algebraic.Some(infoB.Handle),
		})
		requireErrIs(t, err, transfer.ErrTransferHandleMismatch, "显式跨 Plan 句柄必须在 Gate 前返回 ErrTransferHandleMismatch")
		if len(rig.auditClust.Entries()) != beforeAudit {
			t.Fatalf("Gate 前拦截跨 Plan 句柄不得产生审计记录: before=%d after=%d", beforeAudit, len(rig.auditClust.Entries()))
		}
	})

	t.Run("omitted_handle_cross_plan_active_transfer_rejected", func(t *testing.T) {
		_, err := rig.svc.InspectTransfer(ctx, transfer.InspectTransferRequest{
			CallBase: baseA, TransferID: infoB.TransferID,
		})
		requireErrIs(t, err, transfer.ErrTransferHandleMismatch, "活跃句柄跨 Plan InspectTransfer 必须返回 ErrTransferHandleMismatch")
	})

	t.Run("inv_e5_denied_node_unknown_id_rejected_by_gate_first", func(t *testing.T) {
		unknownID, err := security.ParseOperationID("op-unknown-inspect-inv-e5")
		requireNoErr(t, err, "ParseOperationID")
		_, err = rig.svc.InspectTransfer(ctx, transfer.InspectTransferRequest{
			CallBase: baseDenied, TransferID: unknownID,
		})
		requireErrIs(t, err, gate.ErrAuthorizationDenied, "INV-E5: 策略拒绝节点查询未知 ID 必须先由 Gate 拒绝")
	})
}

func TestResumeTransfer_StartNextGenSerializesAgainstInFlightCommit(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	t.Run("reject_during_verify_before_commit_started_wal", func(t *testing.T) {
		assertStartNextGenBlockedDuringVerify(t, ctx)
	})
	t.Run("reject_during_rename_atomic_after_commit_started_wal", func(t *testing.T) {
		assertStartNextGenBlockedDuringRename(t, ctx)
	})
	t.Run("concurrent_commit_vs_start_next_gen_zero_split_brain", func(t *testing.T) {
		assertConcurrentCommitVsStartNextGenZeroSplitBrain(t, ctx)
	})
}

func assertStartNextGenBlockedDuringVerify(t *testing.T, ctx context.Context) {
	t.Helper()
	rig := newTransferRig(t, rigOptions{omitOperatorRead: true})
	defer rig.close()
	requireNoErr(t, rig.remoteFS.MkdirAll(ctx, mustRemotePath(t, "/race"), 0o755), "MkdirAll /race")
	dest, err := fsm.NewUploadDest(mustRemotePath(t, "/race/verify.bin"))
	requireNoErr(t, err, "dest")
	payload := []byte("verify-barrier-payload")
	info1, err := rig.svc.StartTransfer(ctx, transfer.StartTransferRequest{
		CallBase: rig.callBase(nil), Dest: dest, TotalBytes: uint64(len(payload)), ExpectedDigest: algebraic.Some(security.DigestBytes(payload)),
	})
	requireNoErr(t, err, "StartTransfer")
	_, err = rig.svc.WriteTransferChunk(ctx, transfer.WriteTransferChunkRequest{
		CallBase: rig.callBase(nil), Handle: info1.Handle, Offset: 0, Data: payload,
	})
	requireNoErr(t, err, "WriteTransferChunk")
	// 退掉旧连接并同代恢复，使 CommitTransfer 在 VerifyStagedDigest 阶段触发远端 ReadChunk（此时 CommitStarted 尚未落盘）。
	hopDig, _ := rig.plan.HopDigestAt(0)
	requireNoErr(t, rig.pool.RetireHop(hopDig), "RetireHop")
	resumed, err := rig.svc.ResumeTransfer(ctx, transfer.ResumeTransferRequest{
		CallBase: rig.callBase(nil), TransferID: info1.TransferID, StartNextGen: false,
	})
	requireNoErr(t, err, "ResumeTransfer same gen")

	enteredCh := make(chan struct{})
	releaseCh := make(chan struct{})
	var enterOnce sync.Once
	rig.dialer.mu.Lock()
	rig.dialer.onReadChunk = func(c context.Context, _ pathalg.RemotePath, _, _ int64) error {
		enterOnce.Do(func() { close(enteredCh) })
		select {
		case <-releaseCh:
			return nil
		case <-c.Done():
			return c.Err()
		}
	}
	rig.dialer.mu.Unlock()
	defer func() {
		rig.dialer.mu.Lock()
		rig.dialer.onReadChunk = nil
		rig.dialer.mu.Unlock()
	}()

	var comRes transfer.CommitTransferResult
	var comErr error
	requireNoErr(t, conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(c context.Context) error {
			comRes, comErr = rig.svc.CommitTransfer(c, transfer.CommitTransferRequest{CallBase: rig.callBase(nil), Handle: resumed.Handle})
			return nil
		}); gErr != nil {
			return gErr
		}
		<-enteredCh
		_, nextErr := rig.svc.ResumeTransfer(ctx, transfer.ResumeTransferRequest{
			CallBase: rig.callBase(nil), TransferID: info1.TransferID, StartNextGen: true,
		})
		close(releaseCh)
		if !errors.Is(nextErr, fsm.ErrIllegalTransition) {
			t.Errorf("在途 CommitTransfer(Verifying) 期间 StartNextGen 必须返回 ErrIllegalTransition，实际=%v", nextErr)
		}
		return nil
	}), "run verify barrier")
	requireNoErr(t, comErr, "CommitTransfer must complete cleanly")
	if comRes.State == nil || comRes.State.Kind() != fsm.TransferKindCommitted {
		t.Fatalf("Gen 1 应正常提交完成，实际=%+v", comRes)
	}
	snaps, err := rig.journals.LoadGenerations(ctx, info1.TransferID)
	requireNoErr(t, err, "LoadGenerations")
	if len(snaps) != 1 || snaps[0].Generation() != 1 {
		t.Fatalf("不得生成 Gen 2 WAL（防止脑裂），实际 generations=%d", len(snaps))
	}
}

func assertStartNextGenBlockedDuringRename(t *testing.T, ctx context.Context) {
	t.Helper()
	rig := newTransferRig(t, rigOptions{omitOperatorRead: true})
	defer rig.close()
	requireNoErr(t, rig.remoteFS.MkdirAll(ctx, mustRemotePath(t, "/race"), 0o755), "MkdirAll /race")
	dest, err := fsm.NewUploadDest(mustRemotePath(t, "/race/rename.bin"))
	requireNoErr(t, err, "dest")
	payload := []byte("rename-barrier-payload")
	info1, err := rig.svc.StartTransfer(ctx, transfer.StartTransferRequest{
		CallBase: rig.callBase(nil), Dest: dest, TotalBytes: uint64(len(payload)),
	})
	requireNoErr(t, err, "StartTransfer")
	_, err = rig.svc.WriteTransferChunk(ctx, transfer.WriteTransferChunkRequest{
		CallBase: rig.callBase(nil), Handle: info1.Handle, Offset: 0, Data: payload,
	})
	requireNoErr(t, err, "WriteTransferChunk")

	enteredCh := make(chan struct{})
	releaseCh := make(chan struct{})
	var enterOnce sync.Once
	rig.dialer.mu.Lock()
	rig.dialer.onBeforeRenameAtomic = func(c context.Context, _, _ pathalg.RemotePath) error {
		enterOnce.Do(func() { close(enteredCh) })
		select {
		case <-releaseCh:
			return nil
		case <-c.Done():
			return c.Err()
		}
	}
	rig.dialer.mu.Unlock()
	defer func() {
		rig.dialer.mu.Lock()
		rig.dialer.onBeforeRenameAtomic = nil
		rig.dialer.mu.Unlock()
	}()

	var comRes transfer.CommitTransferResult
	var comErr error
	requireNoErr(t, conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(c context.Context) error {
			comRes, comErr = rig.svc.CommitTransfer(c, transfer.CommitTransferRequest{CallBase: rig.callBase(nil), Handle: info1.Handle})
			return nil
		}); gErr != nil {
			return gErr
		}
		<-enteredCh
		_, nextErr := rig.svc.ResumeTransfer(ctx, transfer.ResumeTransferRequest{
			CallBase: rig.callBase(nil), TransferID: info1.TransferID, StartNextGen: true,
		})
		close(releaseCh)
		if !errors.Is(nextErr, transfer.ErrUncertainCommit) && !errors.Is(nextErr, fsm.ErrIllegalTransition) {
			t.Errorf("RenameAtomic 在途期间 StartNextGen 必须拒绝，实际=%v", nextErr)
		}
		return nil
	}), "run rename barrier")
	requireNoErr(t, comErr, "CommitTransfer must complete cleanly")
	if comRes.State == nil || comRes.State.Kind() != fsm.TransferKindCommitted {
		t.Fatalf("Gen 1 应正常提交完成，实际=%+v", comRes)
	}
	snaps, err := rig.journals.LoadGenerations(ctx, info1.TransferID)
	requireNoErr(t, err, "LoadGenerations")
	if len(snaps) != 1 || snaps[0].Generation() != 1 {
		t.Fatalf("RenameAtomic 在途期间不得生成 Gen 2 WAL，实际 generations=%d", len(snaps))
	}
}

func assertConcurrentCommitVsStartNextGenZeroSplitBrain(t *testing.T, ctx context.Context) {
	t.Helper()
	rig := newTransferRig(t, rigOptions{omitOperatorRead: true})
	defer rig.close()
	requireNoErr(t, rig.remoteFS.MkdirAll(ctx, mustRemotePath(t, "/race"), 0o755), "MkdirAll /race")

	for round := range 24 {
		dest, err := fsm.NewUploadDest(mustRemotePath(t, "/race/stress-"+strconv.Itoa(round)+".bin"))
		requireNoErr(t, err, "dest")
		payload := []byte("stress-payload-data")
		info1, err := rig.svc.StartTransfer(ctx, transfer.StartTransferRequest{
			CallBase: rig.callBase(nil), Dest: dest, TotalBytes: uint64(len(payload)),
		})
		requireNoErr(t, err, "StartTransfer")
		_, err = rig.svc.WriteTransferChunk(ctx, transfer.WriteTransferChunkRequest{
			CallBase: rig.callBase(nil), Handle: info1.Handle, Offset: 0, Data: payload,
		})
		requireNoErr(t, err, "WriteTransferChunk")

		startCh := make(chan struct{})
		var comErr, nextErr error
		var nextInfo transfer.TransferHandleInfo
		requireNoErr(t, conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
			if gErr := n.Go(func(c context.Context) error {
				<-startCh
				_, comErr = rig.svc.CommitTransfer(c, transfer.CommitTransferRequest{CallBase: rig.callBase(nil), Handle: info1.Handle})
				return nil
			}); gErr != nil {
				return gErr
			}
			if gErr := n.Go(func(c context.Context) error {
				<-startCh
				nextInfo, nextErr = rig.svc.ResumeTransfer(c, transfer.ResumeTransferRequest{
					CallBase: rig.callBase(nil), TransferID: info1.TransferID, StartNextGen: true,
				})
				return nil
			}); gErr != nil {
				return gErr
			}
			close(startCh)
			return nil
		}), "stress round")

		if comErr == nil && nextErr == nil {
			t.Fatalf("round %d: CommitTransfer 与 StartNextGen 严禁同时成功（发生双代脑裂！）", round)
		}
		if comErr != nil && nextErr != nil {
			t.Fatalf("round %d: 至少应有一方胜出，实际 comErr=%v nextErr=%v", round, comErr, nextErr)
		}
		rec, recErr := rig.svc.RecoverTransfer(ctx, transfer.RecoverTransferRequest{CallBase: rig.callBase(nil), TransferID: info1.TransferID})
		requireNoErr(t, recErr, "RecoverTransfer after race must not see split-brain or corrupt WAL")
		if comErr == nil {
			if rec.SelectedGen != 1 || rec.State.Kind() != fsm.TransferKindCommitted {
				t.Fatalf("round %d: Gen 1 胜出后恢复状态异常: %+v", round, rec)
			}
			continue
		}
		if rec.SelectedGen != 2 || rec.State.Kind() != fsm.TransferKindStreaming {
			t.Fatalf("round %d: Gen 2 胜出后恢复状态异常: %+v", round, rec)
		}
		_, err = rig.svc.WriteTransferChunk(ctx, transfer.WriteTransferChunkRequest{
			CallBase: rig.callBase(nil), Handle: nextInfo.Handle, Offset: 0, Data: payload,
		})
		requireNoErr(t, err, "write gen 2")
		com2, err := rig.svc.CommitTransfer(ctx, transfer.CommitTransferRequest{CallBase: rig.callBase(nil), Handle: nextInfo.Handle})
		requireNoErr(t, err, "commit gen 2")
		if com2.State == nil || com2.State.Kind() != fsm.TransferKindCommitted {
			t.Fatalf("round %d: Gen 2 提交结果异常: %+v", round, com2)
		}
	}
}

func TestResumeTransfer_PostInitialWALReadBarrierAgainstCommitAndAbort(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	t.Run("commit_completes_after_initial_wal_read_zero_split_brain_or_double_commit", func(t *testing.T) {
		assertResumeAfterInitialWALReadBlockedByCommit(t, ctx, true)
		assertResumeAfterInitialWALReadBlockedByCommit(t, ctx, false)
	})
	t.Run("abort_completes_after_initial_wal_read_zero_post_abort_resurrection", func(t *testing.T) {
		assertResumeAfterInitialWALReadBlockedByAbort(t, ctx, true)
		assertResumeAfterInitialWALReadBlockedByAbort(t, ctx, false)
	})
	t.Run("direct_operator_fences_old_handle_before_wal_read", func(t *testing.T) {
		assertDirectResumeFencesOldHandleBeforeWALRead(t, ctx)
	})
	t.Run("invalid_next_gen_resume_preserves_live_handle_and_revoked_handle_consistency", func(t *testing.T) {
		assertInvalidResumePreservesLiveHandleAndRevokedConsistency(t, ctx)
	})
}

func assertResumeAfterInitialWALReadBlockedByCommit(t *testing.T, ctx context.Context, startNextGen bool) {
	t.Helper()
	rig := newTransferRig(t, rigOptions{
		profile:          gate.PolicyProfileStrictAgent,
		approvalThresh:   security.RiskDangerous,
		omitOperatorRead: true,
	})
	defer rig.close()
	requireNoErr(t, rig.remoteFS.MkdirAll(ctx, mustRemotePath(t, "/race"), 0o755), "MkdirAll /race")
	dest, err := fsm.NewUploadDest(mustRemotePath(t, "/race/wal-commit-"+strconv.FormatBool(startNextGen)+".bin"))
	requireNoErr(t, err, "dest")
	payload := []byte("wal-barrier-commit-payload")
	info1, err := rig.svc.StartTransfer(ctx, transfer.StartTransferRequest{
		CallBase: rig.callBase(nil), Dest: dest, TotalBytes: uint64(len(payload)),
	})
	requireNoErr(t, err, "StartTransfer")
	_, err = rig.svc.WriteTransferChunk(ctx, transfer.WriteTransferChunkRequest{
		CallBase: rig.callBase(nil), Handle: info1.Handle, Offset: 0, Data: payload,
	})
	requireNoErr(t, err, "WriteTransferChunk")

	loadsBefore := rig.journals.loadGenCalls.Load()
	enteredCh := make(chan struct{})
	releaseCh := make(chan struct{})
	var enterOnce sync.Once
	rig.journals.mu.Lock()
	rig.journals.onAfterLoadGenerations = func(c context.Context, id security.OperationID, callNum int64) {
		if !id.Equal(info1.TransferID) || callNum != loadsBefore+1 {
			return
		}
		enterOnce.Do(func() { close(enteredCh) })
		select {
		case <-releaseCh:
		case <-c.Done():
		}
	}
	rig.journals.mu.Unlock()
	defer func() {
		rig.journals.mu.Lock()
		rig.journals.onAfterLoadGenerations = nil
		rig.journals.mu.Unlock()
	}()

	var resErr error
	resBase := rig.callBase(nil)
	resBase.Approver = newTransferApprover(ports.ApprovalDecisionApproved)
	requireNoErr(t, conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(c context.Context) error {
			_, resErr = rig.svc.ResumeTransfer(c, transfer.ResumeTransferRequest{
				CallBase: resBase, TransferID: info1.TransferID, StartNextGen: startNextGen,
			})
			return nil
		}); gErr != nil {
			return gErr
		}
		<-enteredCh
		comRes, comErr := rig.svc.CommitTransfer(ctx, transfer.CommitTransferRequest{
			CallBase: rig.callBase(nil), Handle: info1.Handle,
		})
		close(releaseCh)
		if comErr != nil || comRes.State == nil || comRes.State.Kind() != fsm.TransferKindCommitted {
			t.Errorf("CommitTransfer 必须成功落盘并释放旧句柄: res=%+v err=%v", comRes, comErr)
		}
		return nil
	}), "run commit barrier")

	requireErrIs(t, resErr, fsm.ErrIllegalTransition, "CommitTransfer 完成后 ResumeTransfer 必须重读 WAL 并拒绝终态")
	if rig.journals.loadGenCalls.Load() < loadsBefore+2 {
		t.Fatalf("ResumeTransfer 必须在 handleExistingLiveTransfer 后再次读取 WAL: before=%d after=%d", loadsBefore, rig.journals.loadGenCalls.Load())
	}
	if rig.pool.Stats().ActiveHandles != 0 {
		t.Fatalf("不得残留活跃句柄，实际=%d", rig.pool.Stats().ActiveHandles)
	}
	snaps, err := rig.journals.inner.LoadGenerations(ctx, info1.TransferID)
	requireNoErr(t, err, "LoadGenerations")
	if len(snaps) != 1 || snaps[0].Generation() != 1 {
		t.Fatalf("严禁生成 Gen 2 WAL（双代脑裂/双提交），实际 generations=%d", len(snaps))
	}
	rec, err := rig.svc.RecoverTransfer(ctx, transfer.RecoverTransferRequest{CallBase: rig.callBase(nil), TransferID: info1.TransferID})
	requireNoErr(t, err, "RecoverTransfer")
	if rec.SelectedGen != 1 || rec.State.Kind() != fsm.TransferKindCommitted {
		t.Fatalf("终态必须保持 Gen 1 Committed，实际=%+v", rec)
	}
}

func assertResumeAfterInitialWALReadBlockedByAbort(t *testing.T, ctx context.Context, startNextGen bool) {
	t.Helper()
	rig := newTransferRig(t, rigOptions{
		profile:          gate.PolicyProfileStrictAgent,
		approvalThresh:   security.RiskDangerous,
		omitOperatorRead: true,
	})
	defer rig.close()
	requireNoErr(t, rig.remoteFS.MkdirAll(ctx, mustRemotePath(t, "/race"), 0o755), "MkdirAll /race")
	dest, err := fsm.NewUploadDest(mustRemotePath(t, "/race/wal-abort-"+strconv.FormatBool(startNextGen)+".bin"))
	requireNoErr(t, err, "dest")
	info1, err := rig.svc.StartTransfer(ctx, transfer.StartTransferRequest{
		CallBase: rig.callBase(nil), Dest: dest, TotalBytes: 16,
	})
	requireNoErr(t, err, "StartTransfer")
	_, err = rig.svc.WriteTransferChunk(ctx, transfer.WriteTransferChunkRequest{
		CallBase: rig.callBase(nil), Handle: info1.Handle, Offset: 0, Data: []byte("12345678"),
	})
	requireNoErr(t, err, "WriteTransferChunk")

	loadsBefore := rig.journals.loadGenCalls.Load()
	enteredCh := make(chan struct{})
	releaseCh := make(chan struct{})
	var enterOnce sync.Once
	rig.journals.mu.Lock()
	rig.journals.onAfterLoadGenerations = func(c context.Context, id security.OperationID, callNum int64) {
		if !id.Equal(info1.TransferID) || callNum != loadsBefore+1 {
			return
		}
		enterOnce.Do(func() { close(enteredCh) })
		select {
		case <-releaseCh:
		case <-c.Done():
		}
	}
	rig.journals.mu.Unlock()
	defer func() {
		rig.journals.mu.Lock()
		rig.journals.onAfterLoadGenerations = nil
		rig.journals.mu.Unlock()
	}()

	var resErr error
	resBase := rig.callBase(nil)
	resBase.Approver = newTransferApprover(ports.ApprovalDecisionApproved)
	requireNoErr(t, conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(c context.Context) error {
			_, resErr = rig.svc.ResumeTransfer(c, transfer.ResumeTransferRequest{
				CallBase: resBase, TransferID: info1.TransferID, StartNextGen: startNextGen,
			})
			return nil
		}); gErr != nil {
			return gErr
		}
		<-enteredCh
		abErr := rig.svc.AbortTransfer(ctx, transfer.AbortTransferRequest{
			CallBase: rig.callBase(nil), Handle: info1.Handle, Reason: "concurrent abort",
		})
		close(releaseCh)
		if abErr != nil {
			t.Errorf("AbortTransfer 必须成功中止并释放旧句柄: %v", abErr)
		}
		return nil
	}), "run abort barrier")

	requireErrIs(t, resErr, fsm.ErrIllegalTransition, "AbortTransfer 完成后 ResumeTransfer 严禁复活已中止任务")
	if rig.pool.Stats().ActiveHandles != 0 {
		t.Fatalf("不得残留复活句柄，实际=%d", rig.pool.Stats().ActiveHandles)
	}
	snaps, err := rig.journals.inner.LoadGenerations(ctx, info1.TransferID)
	requireNoErr(t, err, "LoadGenerations")
	if len(snaps) != 1 || snaps[0].Generation() != 1 {
		t.Fatalf("中止后严禁生成 Gen 2 WAL，实际 generations=%d", len(snaps))
	}
	rec, err := rig.svc.RecoverTransfer(ctx, transfer.RecoverTransferRequest{CallBase: rig.callBase(nil), TransferID: info1.TransferID})
	requireNoErr(t, err, "RecoverTransfer")
	if rec.SelectedGen != 1 || rec.State.Kind() != fsm.TransferKindAborted {
		t.Fatalf("终态必须保持 Gen 1 Aborted，实际=%+v", rec)
	}
}

func assertDirectResumeFencesOldHandleBeforeWALRead(t *testing.T, ctx context.Context) {
	t.Helper()
	rig := newTransferRig(t, rigOptions{omitOperatorRead: true})
	defer rig.close()
	requireNoErr(t, rig.remoteFS.MkdirAll(ctx, mustRemotePath(t, "/race"), 0o755), "MkdirAll /race")
	dest, err := fsm.NewUploadDest(mustRemotePath(t, "/race/fence-before-wal.bin"))
	requireNoErr(t, err, "dest")
	payload := []byte("fence-before-wal-payload")
	info1, err := rig.svc.StartTransfer(ctx, transfer.StartTransferRequest{
		CallBase: rig.callBase(nil), Dest: dest, TotalBytes: uint64(len(payload)),
	})
	requireNoErr(t, err, "StartTransfer")
	_, err = rig.svc.WriteTransferChunk(ctx, transfer.WriteTransferChunkRequest{
		CallBase: rig.callBase(nil), Handle: info1.Handle, Offset: 0, Data: payload,
	})
	requireNoErr(t, err, "WriteTransferChunk")

	loadsBefore := rig.journals.loadGenCalls.Load()
	enteredCh := make(chan struct{})
	releaseCh := make(chan struct{})
	var enterOnce sync.Once
	rig.journals.mu.Lock()
	rig.journals.onAfterLoadGenerations = func(c context.Context, id security.OperationID, callNum int64) {
		if !id.Equal(info1.TransferID) || callNum != loadsBefore+1 {
			return
		}
		enterOnce.Do(func() { close(enteredCh) })
		select {
		case <-releaseCh:
		case <-c.Done():
		}
	}
	rig.journals.mu.Unlock()
	defer func() {
		rig.journals.mu.Lock()
		rig.journals.onAfterLoadGenerations = nil
		rig.journals.mu.Unlock()
	}()

	var g2Info transfer.TransferHandleInfo
	var resErr error
	requireNoErr(t, conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(c context.Context) error {
			g2Info, resErr = rig.svc.ResumeTransfer(c, transfer.ResumeTransferRequest{
				CallBase: rig.callBase(nil), TransferID: info1.TransferID, StartNextGen: true,
			})
			return nil
		}); gErr != nil {
			return gErr
		}
		<-enteredCh
		// 此时 ResumeTransfer 已完成 fenceAndDropLiveTransfer，旧句柄必须已被吊销，迟到的 Commit/Abort 均不得成功。
		_, comErr := rig.svc.CommitTransfer(ctx, transfer.CommitTransferRequest{CallBase: rig.callBase(nil), Handle: info1.Handle})
		abErr := rig.svc.AbortTransfer(ctx, transfer.AbortTransferRequest{CallBase: rig.callBase(nil), Handle: info1.Handle, Reason: "late abort"})
		close(releaseCh)
		if !errors.Is(comErr, pool.ErrHandleNotFound) && !errors.Is(comErr, pool.ErrHandleRevoked) {
			t.Errorf("WAL 读取阶段旧句柄应已被吊销，CommitTransfer 实际=%v", comErr)
		}
		if !errors.Is(abErr, pool.ErrHandleNotFound) && !errors.Is(abErr, pool.ErrHandleRevoked) {
			t.Errorf("WAL 读取阶段旧句柄应已被吊销，AbortTransfer 实际=%v", abErr)
		}
		return nil
	}), "run post-fence barrier")

	requireNoErr(t, resErr, "ResumeTransfer(StartNextGen=true) 应干净启动 Gen 2")
	if g2Info.Meta.Generation() != 2 {
		t.Fatalf("期望 Gen 2，实际=%d", g2Info.Meta.Generation())
	}
	_, err = rig.svc.WriteTransferChunk(ctx, transfer.WriteTransferChunkRequest{
		CallBase: rig.callBase(nil), Handle: g2Info.Handle, Offset: 0, Data: payload,
	})
	requireNoErr(t, err, "write gen 2")
	com2, err := rig.svc.CommitTransfer(ctx, transfer.CommitTransferRequest{CallBase: rig.callBase(nil), Handle: g2Info.Handle})
	requireNoErr(t, err, "commit gen 2")
	if com2.State == nil || com2.State.Kind() != fsm.TransferKindCommitted {
		t.Fatalf("Gen 2 应正常提交完成，实际=%+v", com2)
	}
}

func assertInvalidResumePreservesLiveHandleAndRevokedConsistency(t *testing.T, ctx context.Context) {
	t.Helper()
	rig := newTransferRig(t, rigOptions{omitOperatorRead: true})
	defer rig.close()
	requireNoErr(t, rig.remoteFS.MkdirAll(ctx, mustRemotePath(t, "/race"), 0o755), "MkdirAll /race")
	dest, err := fsm.NewUploadDest(mustRemotePath(t, "/race/invalid-and-revoked.bin"))
	requireNoErr(t, err, "dest")
	payload := []byte("preserve-live-payload")
	info1, err := rig.svc.StartTransfer(ctx, transfer.StartTransferRequest{
		CallBase: rig.callBase(nil), Dest: dest, TotalBytes: uint64(len(payload)),
	})
	requireNoErr(t, err, "StartTransfer")
	_, err = rig.svc.WriteTransferChunk(ctx, transfer.WriteTransferChunkRequest{
		CallBase: rig.callBase(nil), Handle: info1.Handle, Offset: 0, Data: payload,
	})
	requireNoErr(t, err, "WriteTransferChunk")

	// 非法 Perm 的 StartNextGen 请求必须在 MarkSuperseded 前拒绝，不得误杀活跃的 Gen 1 会话。
	_, err = rig.svc.ResumeTransfer(ctx, transfer.ResumeTransferRequest{
		CallBase:               rig.callBase(nil),
		TransferID:             info1.TransferID,
		StartNextGen:           true,
		TransferSessionOptions: transfer.TransferSessionOptions{Perm: algebraic.Some(fs.FileMode(0o7777))},
	})
	requireErrIs(t, err, transfer.ErrInvalidRequest, "非法 Perm 必须拒绝")
	if rig.pool.Stats().ActiveHandles != 1 {
		t.Fatalf("非法 StartNextGen 请求不得误删活跃 Gen 1 句柄，实际=%d", rig.pool.Stats().ActiveHandles)
	}

	// 吊销活跃句柄后，无显式 Handle 的 InspectTransfer 与同代 ResumeTransfer 须自动清理失活句柄并回落到 WAL。
	_ = rig.pool.RevokeHandlesByPlan(rig.plan.PlanDigest())
	snap, err := rig.svc.InspectTransfer(ctx, transfer.InspectTransferRequest{
		CallBase: rig.callBase(nil), TransferID: info1.TransferID,
	})
	requireNoErr(t, err, "InspectTransfer 在句柄吊销后必须回落 WAL")
	if snap.LiveHandle || snap.StateKind != fsm.TransferKindVerifying {
		t.Fatalf("期望非活跃 WAL 快照 Verifying，实际=%+v", snap)
	}
	_, err = rig.svc.InspectTransfer(ctx, transfer.InspectTransferRequest{
		CallBase: rig.callBase(nil), TransferID: info1.TransferID, Handle: algebraic.Some(info1.Handle),
	})
	if !errors.Is(err, pool.ErrHandleNotFound) && !errors.Is(err, pool.ErrHandleRevoked) {
		t.Fatalf("显式传入已吊销 Handle 的 InspectTransfer 必须返回句柄失活错误，实际=%v", err)
	}
	resumed, err := rig.svc.ResumeTransfer(ctx, transfer.ResumeTransferRequest{
		CallBase: rig.callBase(nil), TransferID: info1.TransferID, StartNextGen: false,
	})
	requireNoErr(t, err, "句柄吊销后同代 ResumeTransfer 应成功重建")
	comRes, err := rig.svc.CommitTransfer(ctx, transfer.CommitTransferRequest{CallBase: rig.callBase(nil), Handle: resumed.Handle})
	requireNoErr(t, err, "CommitTransfer after resume")
	if comRes.State == nil || comRes.State.Kind() != fsm.TransferKindCommitted {
		t.Fatalf("恢复后提交状态异常: %+v", comRes)
	}
}

func TestResumeTransfer_ExternalPoolRevocationFencesInFlightCommit(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	t.Run("revoked_before_commit_started_wal_fences_and_zero_split_brain", func(t *testing.T) {
		assertExternalRevokeBeforeCommitWALFencesNextGen(t, ctx)
	})
	t.Run("revoked_after_commit_started_before_rename_returns_uncertain_zero_double_commit", func(t *testing.T) {
		assertExternalRevokeAfterCommitStartedBeforeRename(t, ctx)
	})
	t.Run("inspect_transfer_returns_pool_closed_and_halted_without_wal_fallback", func(t *testing.T) {
		assertInspectReturnsPoolErrorWithoutWALFallback(t, ctx, false)
		assertInspectReturnsPoolErrorWithoutWALFallback(t, ctx, true)
	})
}

func assertExternalRevokeBeforeCommitWALFencesNextGen(t *testing.T, ctx context.Context) {
	t.Helper()
	rig := newTransferRig(t, rigOptions{omitOperatorRead: true})
	defer rig.close()
	requireNoErr(t, rig.remoteFS.MkdirAll(ctx, mustRemotePath(t, "/race"), 0o755), "MkdirAll /race")
	dest, err := fsm.NewUploadDest(mustRemotePath(t, "/race/ext-revoke-pre-wal.bin"))
	requireNoErr(t, err, "dest")
	payload := []byte("ext-revoke-pre-wal-payload")
	info1, err := rig.svc.StartTransfer(ctx, transfer.StartTransferRequest{
		CallBase: rig.callBase(nil), Dest: dest, TotalBytes: uint64(len(payload)), ExpectedDigest: algebraic.Some(security.DigestBytes(payload)),
	})
	requireNoErr(t, err, "StartTransfer")
	_, err = rig.svc.WriteTransferChunk(ctx, transfer.WriteTransferChunkRequest{
		CallBase: rig.callBase(nil), Handle: info1.Handle, Offset: 0, Data: payload,
	})
	requireNoErr(t, err, "WriteTransferChunk")
	// 退掉旧连接并同代恢复，使 CommitTransfer 在 VerifyStagedDigest 阶段触发远端 ReadChunk（位于 CommitStarted WAL 写入之前）。
	hopDig, _ := rig.plan.HopDigestAt(0)
	requireNoErr(t, rig.pool.RetireHop(hopDig), "RetireHop")
	resumed, err := rig.svc.ResumeTransfer(ctx, transfer.ResumeTransferRequest{
		CallBase: rig.callBase(nil), TransferID: info1.TransferID, StartNextGen: false,
	})
	requireNoErr(t, err, "ResumeTransfer same gen")

	commitPausedCh := make(chan struct{})
	releaseCommitCh := make(chan struct{})
	resumeDoneCh := make(chan struct{})
	var pauseOnce sync.Once
	var commitReleased atomic.Bool
	var walReadBeforeRelease atomic.Bool
	var renameCalls atomic.Int64

	rig.dialer.mu.Lock()
	rig.dialer.onReadChunk = func(_ context.Context, _ pathalg.RemotePath, _, _ int64) error {
		pauseOnce.Do(func() { close(commitPausedCh) })
		// 故意忽略 ctx.Done()，确保在外部 RevokeHandlesByPlan 后仍持有 sess.Mu() 并返回 nil，
		// 同步验证 HandleTable.Fence.Mu() 阻塞等待与 DriveCommit 同步 checkNotRevoked() 防线。
		<-releaseCommitCh
		return nil
	}
	rig.dialer.onBeforeRenameAtomic = func(_ context.Context, _, _ pathalg.RemotePath) error {
		renameCalls.Add(1)
		return nil
	}
	rig.dialer.mu.Unlock()
	defer func() {
		rig.dialer.mu.Lock()
		rig.dialer.onReadChunk = nil
		rig.dialer.onBeforeRenameAtomic = nil
		rig.dialer.mu.Unlock()
	}()

	rig.journals.mu.Lock()
	rig.journals.onAfterLoadGenerations = func(_ context.Context, id security.OperationID, _ int64) {
		if id.Equal(info1.TransferID) && !commitReleased.Load() {
			walReadBeforeRelease.Store(true)
		}
	}
	rig.journals.mu.Unlock()
	defer func() {
		rig.journals.mu.Lock()
		rig.journals.onAfterLoadGenerations = nil
		rig.journals.mu.Unlock()
	}()

	var comErr, resErr error
	var g2Info transfer.TransferHandleInfo
	requireNoErr(t, conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(c context.Context) error {
			_, comErr = rig.svc.CommitTransfer(c, transfer.CommitTransferRequest{
				CallBase: rig.callBase(nil), Handle: resumed.Handle,
			})
			return nil
		}); gErr != nil {
			return gErr
		}
		<-commitPausedCh
		if revoked := rig.pool.RevokeHandlesByPlan(rig.plan.PlanDigest()); revoked != 1 {
			t.Errorf("期望外部吊销 1 个句柄，实际=%d", revoked)
		}
		if gErr := n.Go(func(c context.Context) error {
			defer close(resumeDoneCh)
			g2Info, resErr = rig.svc.ResumeTransfer(c, transfer.ResumeTransferRequest{
				CallBase: rig.callBase(nil), TransferID: info1.TransferID, StartNextGen: true,
			})
			return nil
		}); gErr != nil {
			return gErr
		}
		select {
		case <-resumeDoneCh:
			t.Errorf("在途 DriveCommit 释放 sess.Mu() 前 ResumeTransfer(StartNextGen=true) 不得绕过围栏完成")
		case <-time.After(25 * time.Millisecond):
		}
		commitReleased.Store(true)
		close(releaseCommitCh)
		return nil
	}), "run external revoke pre-wal race")

	if walReadBeforeRelease.Load() {
		t.Fatalf("ResumeTransfer 不得在旧会话 DriveCommit 退出前读取 WAL")
	}
	requireErrIs(t, comErr, pool.ErrHandleRevoked, "被外部吊销的 DriveCommit 必须同步失败于 WAL/Commit 之前")
	if renameCalls.Load() != 0 {
		t.Fatalf("被外部吊销的 Gen 1 不得执行 RenameAtomic，实际=%d", renameCalls.Load())
	}
	requireNoErr(t, resErr, "等待旧会话退出后 ResumeTransfer(StartNextGen=true) 应干净启动 Gen 2")
	if g2Info.Meta.Generation() != 2 {
		t.Fatalf("期望 Gen 2，实际=%d", g2Info.Meta.Generation())
	}
	assertGen1UncommittedAndFinishGen2(t, ctx, rig, info1.TransferID, g2Info.Handle, payload, &renameCalls)
}

func assertGen1UncommittedAndFinishGen2(
	t *testing.T,
	ctx context.Context,
	rig *transferTestRig,
	transferID security.OperationID,
	g2Handle plan.ManagedHandle[plan.KindTransfer],
	payload []byte,
	renameCalls *atomic.Int64,
) {
	t.Helper()
	snaps, err := rig.journals.inner.LoadGenerations(ctx, transferID)
	requireNoErr(t, err, "LoadGenerations")
	for _, snap := range snaps {
		if snap.Generation() != 1 {
			continue
		}
		for _, rec := range snap.Records() {
			if rec.Kind() == fsm.JournalRecordCommitStarted || rec.Kind() == fsm.JournalRecordCommitted {
				t.Fatalf("被外部吊销的 Gen 1 不得写入 %s 记录", rec.Kind())
			}
		}
	}
	_, err = rig.svc.WriteTransferChunk(ctx, transfer.WriteTransferChunkRequest{
		CallBase: rig.callBase(nil), Handle: g2Handle, Offset: 0, Data: payload,
	})
	requireNoErr(t, err, "write gen 2")
	com2, err := rig.svc.CommitTransfer(ctx, transfer.CommitTransferRequest{CallBase: rig.callBase(nil), Handle: g2Handle})
	requireNoErr(t, err, "commit gen 2")
	if com2.State == nil || com2.State.Kind() != fsm.TransferKindCommitted || renameCalls.Load() != 1 {
		t.Fatalf("Gen 2 应唯一提交成功（零双提交），state=%+v renames=%d", com2.State, renameCalls.Load())
	}
	rec, err := rig.svc.RecoverTransfer(ctx, transfer.RecoverTransferRequest{CallBase: rig.callBase(nil), TransferID: transferID})
	requireNoErr(t, err, "RecoverTransfer")
	if rec.SelectedGen != 2 || rec.State.Kind() != fsm.TransferKindCommitted {
		t.Fatalf("最终恢复状态应为 Gen 2 Committed，实际=%+v", rec)
	}
}

func assertExternalRevokeAfterCommitStartedBeforeRename(t *testing.T, ctx context.Context) {
	t.Helper()
	rig := newTransferRig(t, rigOptions{omitOperatorRead: true})
	defer rig.close()
	requireNoErr(t, rig.remoteFS.MkdirAll(ctx, mustRemotePath(t, "/race"), 0o755), "MkdirAll /race")
	dest, err := fsm.NewUploadDest(mustRemotePath(t, "/race/ext-revoke-post-commit-start.bin"))
	requireNoErr(t, err, "dest")
	payload := []byte("ext-revoke-post-commit-started")
	info1, err := rig.svc.StartTransfer(ctx, transfer.StartTransferRequest{
		CallBase: rig.callBase(nil), Dest: dest, TotalBytes: uint64(len(payload)),
	})
	requireNoErr(t, err, "StartTransfer")
	_, err = rig.svc.WriteTransferChunk(ctx, transfer.WriteTransferChunkRequest{
		CallBase: rig.callBase(nil), Handle: info1.Handle, Offset: 0, Data: payload,
	})
	requireNoErr(t, err, "WriteTransferChunk")

	commitPausedCh := make(chan struct{})
	releaseCommitCh := make(chan struct{})
	resumeDoneCh := make(chan struct{})
	var pauseOnce sync.Once
	var renameCalls atomic.Int64

	rig.journals.mu.Lock()
	rig.journals.onAfterAppend = func(_ context.Context, rec fsm.TransferJournalRecord) {
		if rec.TransferID().Equal(info1.TransferID) && rec.Kind() == fsm.JournalRecordCommitStarted {
			pauseOnce.Do(func() { close(commitPausedCh) })
			<-releaseCommitCh
		}
	}
	rig.journals.mu.Unlock()
	defer func() {
		rig.journals.mu.Lock()
		rig.journals.onAfterAppend = nil
		rig.journals.mu.Unlock()
	}()

	rig.dialer.mu.Lock()
	rig.dialer.onBeforeRenameAtomic = func(_ context.Context, _, _ pathalg.RemotePath) error {
		renameCalls.Add(1)
		return nil
	}
	rig.dialer.mu.Unlock()
	defer func() {
		rig.dialer.mu.Lock()
		rig.dialer.onBeforeRenameAtomic = nil
		rig.dialer.mu.Unlock()
	}()

	var comErr, resErr error
	requireNoErr(t, conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(c context.Context) error {
			_, comErr = rig.svc.CommitTransfer(c, transfer.CommitTransferRequest{
				CallBase: rig.callBase(nil), Handle: info1.Handle,
			})
			return nil
		}); gErr != nil {
			return gErr
		}
		<-commitPausedCh
		if revoked := rig.pool.RevokeHandlesByPlan(rig.plan.PlanDigest()); revoked != 1 {
			t.Errorf("期望外部吊销 1 个句柄，实际=%d", revoked)
		}
		if gErr := n.Go(func(c context.Context) error {
			defer close(resumeDoneCh)
			_, resErr = rig.svc.ResumeTransfer(c, transfer.ResumeTransferRequest{
				CallBase: rig.callBase(nil), TransferID: info1.TransferID, StartNextGen: true,
			})
			return nil
		}); gErr != nil {
			return gErr
		}
		select {
		case <-resumeDoneCh:
			t.Errorf("在途 DriveCommit 退出前 ResumeTransfer 不得提前返回")
		case <-time.After(25 * time.Millisecond):
		}
		close(releaseCommitCh)
		return nil
	}), "run external revoke post-commit-started race")

	requireErrIs(t, comErr, transfer.ErrUncertainCommit, "CommitStarted 已落盘后被外部吊销必须返回 ErrUncertainCommit")
	requireErrIs(t, comErr, pool.ErrHandleRevoked, "ErrUncertainCommit 须保留底层 ErrHandleRevoked 根因")
	if renameCalls.Load() != 0 {
		t.Fatalf("同步 checkNotRevoked 拦截后严禁执行 commitFn/RenameAtomic，实际=%d", renameCalls.Load())
	}
	requireErrIs(t, resErr, transfer.ErrUncertainCommit, "ResumeTransfer 须感知 UncertainCommit 并拒绝开启 Gen 2")
	snaps, err := rig.journals.inner.LoadGenerations(ctx, info1.TransferID)
	requireNoErr(t, err, "LoadGenerations")
	if len(snaps) != 1 || snaps[0].Generation() != 1 {
		t.Fatalf("UncertainCommit 后严禁产生 Gen 2 WAL，实际 generations=%d", len(snaps))
	}
	rec, recErr := rig.svc.RecoverTransfer(ctx, transfer.RecoverTransferRequest{CallBase: rig.callBase(nil), TransferID: info1.TransferID})
	requireErrIs(t, recErr, transfer.ErrUncertainCommit, "RecoverTransfer 必须保持 UncertainCommit Fail-Closed")
	if !rec.UncertainCommit {
		t.Fatalf("期望 UncertainCommit=true，实际=%+v", rec)
	}
}

func assertInspectReturnsPoolErrorWithoutWALFallback(t *testing.T, ctx context.Context, haltPool bool) {
	t.Helper()
	rig := newTransferRig(t, rigOptions{omitOperatorRead: true})
	defer rig.close()
	requireNoErr(t, rig.remoteFS.MkdirAll(ctx, mustRemotePath(t, "/race"), 0o755), "MkdirAll /race")
	dest, err := fsm.NewUploadDest(mustRemotePath(t, "/race/inspect-pool-err-"+strconv.FormatBool(haltPool)+".bin"))
	requireNoErr(t, err, "dest")
	payload := []byte("inspect-pool-err-payload")
	info1, err := rig.svc.StartTransfer(ctx, transfer.StartTransferRequest{
		CallBase: rig.callBase(nil), Dest: dest, TotalBytes: uint64(len(payload)),
	})
	requireNoErr(t, err, "StartTransfer")
	_, err = rig.svc.WriteTransferChunk(ctx, transfer.WriteTransferChunkRequest{
		CallBase: rig.callBase(nil), Handle: info1.Handle, Offset: 0, Data: payload,
	})
	requireNoErr(t, err, "WriteTransferChunk")
	hopDig, _ := rig.plan.HopDigestAt(0)
	requireNoErr(t, rig.pool.RetireHop(hopDig), "RetireHop")
	resumed, err := rig.svc.ResumeTransfer(ctx, transfer.ResumeTransferRequest{
		CallBase: rig.callBase(nil), TransferID: info1.TransferID, StartNextGen: false,
	})
	requireNoErr(t, err, "ResumeTransfer same gen")

	commitPausedCh := make(chan struct{})
	releaseCommitCh := make(chan struct{})
	var pauseOnce sync.Once
	rig.dialer.mu.Lock()
	rig.dialer.onReadChunk = func(_ context.Context, _ pathalg.RemotePath, _, _ int64) error {
		pauseOnce.Do(func() { close(commitPausedCh) })
		<-releaseCommitCh
		return nil
	}
	rig.dialer.mu.Unlock()
	defer func() {
		rig.dialer.mu.Lock()
		rig.dialer.onReadChunk = nil
		rig.dialer.mu.Unlock()
	}()

	var inspectErr error
	requireNoErr(t, conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(c context.Context) error {
			_, _ = rig.svc.CommitTransfer(c, transfer.CommitTransferRequest{
				CallBase: rig.callBase(nil), Handle: resumed.Handle,
			})
			return nil
		}); gErr != nil {
			return gErr
		}
		<-commitPausedCh
		inspectDoneCh := make(chan struct{})
		if gErr := n.Go(func(c context.Context) error {
			defer close(inspectDoneCh)
			_, inspectErr = rig.svc.InspectTransfer(c, transfer.InspectTransferRequest{
				CallBase: rig.callBase(nil), TransferID: info1.TransferID,
			})
			return nil
		}); gErr != nil {
			return gErr
		}
		time.Sleep(15 * time.Millisecond)
		if haltPool {
			rig.pool.GateHalted(pool.ErrGateHalted)
		} else {
			_ = rig.pool.Close()
		}
		<-inspectDoneCh
		close(releaseCommitCh)
		return nil
	}), "run inspect pool terminal error race")

	wantErr := pool.ErrPoolClosed
	if haltPool {
		wantErr = pool.ErrGateHalted
	}
	requireErrIs(t, inspectErr, wantErr, "池关闭/熔断期间 InspectTransfer 严禁将 context.Canceled 误判为陈旧句柄而静默回落 WAL")
}

type postRenameFaultScopedFS struct {
	ports.ScopedRootFS
	finalDest           pathalg.LocalRootedDest
	closeErrAfterRename error
}

//xops:syncclosure
//xops:borrowed
func (f *postRenameFaultScopedFS) WithRoot(dir pathalg.LocalDir, fn func(root ports.RootHandle) error) error {
	var existedBefore bool
	_ = f.ScopedRootFS.WithRoot(dir, func(root ports.RootHandle) error {
		_, sErr := root.Stat(f.finalDest)
		existedBefore = sErr == nil
		return nil
	})
	err := f.ScopedRootFS.WithRoot(dir, func(root ports.RootHandle) error { return fn(root) })
	if err == nil && !existedBefore && f.closeErrAfterRename != nil {
		var existsAfter bool
		_ = f.ScopedRootFS.WithRoot(dir, func(root ports.RootHandle) error {
			_, sErr := root.Stat(f.finalDest)
			existsAfter = sErr == nil
			return nil
		})
		if existsAfter {
			return f.closeErrAfterRename
		}
	}
	return err
}

func TestCommitLocalScoped_PostRenameErrorNeverMisclassifiedAsNotApplied(t *testing.T) {
	defer goleak.VerifyNone(t)
	rig := newTransferRig(t, rigOptions{omitOperatorRead: true})
	defer rig.close()
	ctx := context.Background()

	finalLocalDest := mustLocalDest(t, "stream/post-rename.bin")
	faultFS := &postRenameFaultScopedFS{
		ScopedRootFS:        rig.scopedFS,
		finalDest:           finalLocalDest,
		closeErrAfterRename: ports.ErrPermissionDenied,
	}
	svc, err := transfer.NewService(transfer.ServiceConfig{
		Gate: rig.gate, Pool: rig.pool, Clock: rig.clock, Entropy: rig.rng,
		SystemBus: rig.bus, ScopedFS: faultFS, Journals: rig.journals,
		DefaultChunkSize: 4096, DefaultConcurrency: 4,
	})
	requireNoErr(t, err, "NewService with postRenameFaultScopedFS")

	payload := []byte("durable-download-payload")
	mustWriteRemote(t, rig.remoteFS, "/srv/post-rename.bin", payload)
	dlDest, err := fsm.NewDownloadDest(mustLocalDest(t, "stream/post-rename.bin"))
	requireNoErr(t, err, "NewDownloadDest")
	info, err := svc.StartTransfer(ctx, transfer.StartTransferRequest{
		CallBase: rig.callBase(nil), Dest: dlDest,
		TransferSessionOptions: transfer.TransferSessionOptions{
			LocalRoot:    algebraic.Some(rig.localRoot),
			RemoteSource: algebraic.Some(mustRemotePath(t, "/srv/post-rename.bin")),
		},
	})
	requireNoErr(t, err, "StartTransfer")
	pRes, err := svc.PullTransferChunk(ctx, transfer.PullTransferChunkRequest{
		CallBase: rig.callBase(nil), Handle: info.Handle, MaxChunkBytes: 4096,
	})
	requireNoErr(t, err, "PullTransferChunk")
	if pRes.StateKind != fsm.TransferKindVerifying {
		t.Fatalf("expected Verifying, got %v", pRes.StateKind)
	}

	comRes, err := svc.CommitTransfer(ctx, transfer.CommitTransferRequest{
		CallBase: rig.callBase(nil), Handle: info.Handle,
	})
	requireErrIs(t, err, transfer.ErrUncertainCommit, "post-rename WithRoot/sync error matching ErrPermissionDenied must NEVER become DurabilityNotApplied")
	if comRes.State == nil || comRes.State.Kind() != fsm.TransferKindUncertainCommit {
		t.Fatalf("expected TransferUncertainCommit, got %+v", comRes.State)
	}
	assertAuditContainsUnknownOutcome(t, rig.auditClust.Entries())
	if !bytes.Equal(mustReadLocal(t, rig.scopedFS, rig.localRoot, "stream/post-rename.bin"), payload) {
		t.Fatalf("applied destination payload must remain intact on disk")
	}
	snaps, err := rig.journals.LoadGenerations(ctx, info.TransferID)
	requireNoErr(t, err, "LoadGenerations")
	if len(snaps) != 1 || snaps[0].Records()[len(snaps[0].Records())-1].Kind() != fsm.JournalRecordCommitStarted {
		t.Fatalf("WAL must stay at CommitStarted (never Aborted) after post-rename error: %+v", snaps)
	}
}

func TestRecoverTransfer_PruneTOCTOUAndActiveHandleGuardrails(t *testing.T) {
	defer goleak.VerifyNone(t)
	rig := newTransferRig(t, rigOptions{omitOperatorRead: true})
	defer rig.close()
	ctx := context.Background()
	requireNoErr(t, rig.remoteFS.MkdirAll(ctx, mustRemotePath(t, "/toctou"), 0o755), "MkdirAll")

	t.Run("stale_lower_commit_started_during_prune_aborts_fail_closed", func(t *testing.T) {
		dest, err := fsm.NewUploadDest(mustRemotePath(t, "/toctou/uncertain.bin"))
		requireNoErr(t, err, "dest")
		id := mustOpID(t, rig)
		seedGenWithID(t, rig, id, dest, 1, 8, seedStageStreaming)
		seedGenWithID(t, rig, id, dest, 2, 8, seedStageStreaming)

		var injected atomic.Bool
		rig.journals.mu.Lock()
		rig.journals.onAfterLoadGenerations = func(c context.Context, tid security.OperationID, _ int64) {
			if tid.Equal(id) && injected.CompareAndSwap(false, true) {
				// Simulate a stale peer appending Chunk(2) -> Verified -> CommitStarted to gen 1 after LoadGenerations!
				snaps, _ := rig.journals.inner.LoadGenerations(c, id)
				st, _, _, _ := fsm.RecoverTransferFromJournal(snaps[0].Records())
				cIn, _ := fsm.TransferInputChunk(4, 4, security.DigestBytes(make([]byte, 4)))
				st2, eff1, _, _ := fsm.TransitionTransfer(st, cIn)
				appendTestEffs(t, rig, eff1)
				vIn, _ := fsm.TransferInputVerifyResult(true, security.DigestBytes(make([]byte, 8)), "")
				_, eff2, _, _ := fsm.TransitionTransfer(st2, vIn)
				appendTestEffs(t, rig, eff2)
			}
		}
		rig.journals.mu.Unlock()
		defer func() {
			rig.journals.mu.Lock()
			rig.journals.onAfterLoadGenerations = nil
			rig.journals.mu.Unlock()
		}()

		p0, d0 := rig.journals.mutationCounts()
		res, err := rig.svc.RecoverTransfer(ctx, transfer.RecoverTransferRequest{
			CallBase: rig.callBase(nil), TransferID: id, PruneSuperseded: true,
		})
		requireErrIs(t, err, transfer.ErrUncertainCommit, "interleaved lower CommitStarted must abort prune with ErrUncertainCommit")
		if !res.UncertainCommit || len(res.PrunedGenerations) != 0 {
			t.Fatalf("expected UncertainCommit=true and zero pruned gens, got %+v", res)
		}
		assertZeroJournalMutations(t, rig.journals, p0, d0, "prune TOCTOU CommitStarted")
	})

	t.Run("stale_lower_committed_during_prune_aborts_fail_closed", func(t *testing.T) {
		dest, err := fsm.NewUploadDest(mustRemotePath(t, "/toctou/split.bin"))
		requireNoErr(t, err, "dest")
		id := mustOpID(t, rig)
		seedGenWithID(t, rig, id, dest, 1, 8, seedStageStreaming)
		seedGenWithID(t, rig, id, dest, 2, 8, seedStageStreaming)

		var injected atomic.Bool
		rig.journals.mu.Lock()
		rig.journals.onAfterLoadGenerations = func(c context.Context, tid security.OperationID, _ int64) {
			if tid.Equal(id) && injected.CompareAndSwap(false, true) {
				snaps, _ := rig.journals.inner.LoadGenerations(c, id)
				st, _, _, _ := fsm.RecoverTransferFromJournal(snaps[0].Records())
				cIn, _ := fsm.TransferInputChunk(4, 4, security.DigestBytes(make([]byte, 4)))
				st2, eff1, _, _ := fsm.TransitionTransfer(st, cIn)
				appendTestEffs(t, rig, eff1)
				vIn, _ := fsm.TransferInputVerifyResult(true, security.DigestBytes(make([]byte, 8)), "")
				st3, eff2, _, _ := fsm.TransitionTransfer(st2, vIn)
				appendTestEffs(t, rig, eff2)
				comIn, _ := fsm.TransferInputCommitResult(fsm.DurabilityCommitted, "stale peer committed")
				_, eff3, _, _ := fsm.TransitionTransfer(st3, comIn)
				appendTestEffs(t, rig, eff3)
			}
		}
		rig.journals.mu.Unlock()
		defer func() {
			rig.journals.mu.Lock()
			rig.journals.onAfterLoadGenerations = nil
			rig.journals.mu.Unlock()
		}()

		p0, d0 := rig.journals.mutationCounts()
		res, err := rig.svc.RecoverTransfer(ctx, transfer.RecoverTransferRequest{
			CallBase: rig.callBase(nil), TransferID: id, PruneSuperseded: true,
		})
		requireErrIs(t, err, transfer.ErrCorruptJournal, "interleaved lower Committed split-brain must abort prune with ErrCorruptJournal")
		if len(res.PrunedGenerations) != 0 {
			t.Fatalf("expected zero pruned gens, got %+v", res)
		}
		assertZeroJournalMutations(t, rig.journals, p0, d0, "prune TOCTOU Committed")
	})

	t.Run("active_live_handle_prevents_pruning_until_handle_releases", func(t *testing.T) {
		dest, err := fsm.NewUploadDest(mustRemotePath(t, "/toctou/live-guard.bin"))
		requireNoErr(t, err, "dest")
		g1, err := rig.svc.StartTransfer(ctx, transfer.StartTransferRequest{
			CallBase: rig.callBase(nil), Dest: dest, TotalBytes: 4,
		})
		requireNoErr(t, err, "start g1")
		g2, err := rig.svc.ResumeTransfer(ctx, transfer.ResumeTransferRequest{
			CallBase: rig.callBase(nil), TransferID: g1.TransferID, StartNextGen: true,
		})
		requireNoErr(t, err, "start g2")

		p0, d0 := rig.journals.mutationCounts()
		recLive, err := rig.svc.RecoverTransfer(ctx, transfer.RecoverTransferRequest{
			CallBase: rig.callBase(nil), TransferID: g1.TransferID, PruneSuperseded: true,
		})
		requireNoErr(t, err, "RecoverTransfer while g2 handle live")
		if len(recLive.PrunedGenerations) != 0 {
			t.Fatalf("RecoverTransfer must NOT prune while live handle exists: %+v", recLive)
		}
		assertZeroJournalMutations(t, rig.journals, p0, d0, "live handle active")

		_, err = rig.svc.WriteTransferChunk(ctx, transfer.WriteTransferChunkRequest{
			CallBase: rig.callBase(nil), Handle: g2.Handle, Offset: 0, Data: []byte("done"),
		})
		requireNoErr(t, err, "write g2")
		_, err = rig.svc.CommitTransfer(ctx, transfer.CommitTransferRequest{
			CallBase: rig.callBase(nil), Handle: g2.Handle,
		})
		requireNoErr(t, err, "commit g2")

		recAfter, err := rig.svc.RecoverTransfer(ctx, transfer.RecoverTransferRequest{
			CallBase: rig.callBase(nil), TransferID: g1.TransferID, PruneSuperseded: true,
		})
		requireNoErr(t, err, "RecoverTransfer after g2 handle released")
		if len(recAfter.PrunedGenerations) != 1 || recAfter.PrunedGenerations[0] != 1 {
			t.Fatalf("after handle release gen 1 should prune cleanly: %+v", recAfter)
		}
	})
}

func TestApplyChunk_WALAppendFailureFencesAndDropsHandle(t *testing.T) {
	defer goleak.VerifyNone(t)
	rig := newTransferRig(t, rigOptions{omitOperatorRead: true})
	defer rig.close()
	ctx := context.Background()
	requireNoErr(t, rig.remoteFS.MkdirAll(ctx, mustRemotePath(t, "/chunkwal"), 0o755), "MkdirAll")

	dest, err := fsm.NewUploadDest(mustRemotePath(t, "/chunkwal/fail.bin"))
	requireNoErr(t, err, "dest")
	info, err := rig.svc.StartTransfer(ctx, transfer.StartTransferRequest{
		CallBase: rig.callBase(nil), Dest: dest, TotalBytes: 8,
	})
	requireNoErr(t, err, "StartTransfer")

	rig.journals.mu.Lock()
	rig.journals.failOnAppendKind = fsm.JournalRecordChunk
	rig.journals.appendErr = errors.New("enospc on chunk WAL")
	rig.journals.mu.Unlock()
	_, err = rig.svc.WriteTransferChunk(ctx, transfer.WriteTransferChunkRequest{
		CallBase: rig.callBase(nil), Handle: info.Handle, Offset: 0, Data: []byte("1234"),
	})
	rig.journals.mu.Lock()
	rig.journals.appendErr = nil
	rig.journals.mu.Unlock()
	if err == nil {
		t.Fatal("expected WriteTransferChunk to fail on WAL append error")
	}
	if rig.pool.Stats().ActiveHandles != 0 {
		t.Fatalf("failed chunk WAL append must drop/release active handle immediately, got active=%d", rig.pool.Stats().ActiveHandles)
	}
	_, retryErr := rig.svc.WriteTransferChunk(ctx, transfer.WriteTransferChunkRequest{
		CallBase: rig.callBase(nil), Handle: info.Handle, Offset: 0, Data: []byte("1234"),
	})
	requireErrIs(t, retryErr, pool.ErrHandleNotFound, "poisoned handle must not silently keep appending after WAL failure")

	resumed, err := rig.svc.ResumeTransfer(ctx, transfer.ResumeTransferRequest{
		CallBase: rig.callBase(nil), TransferID: info.TransferID,
	})
	requireNoErr(t, err, "ResumeTransfer after WAL failure")
	_, err = rig.svc.WriteTransferChunk(ctx, transfer.WriteTransferChunkRequest{
		CallBase: rig.callBase(nil), Handle: resumed.Handle, Offset: 0, Data: []byte("12345678"),
	})
	requireNoErr(t, err, "WriteTransferChunk on resumed handle")
	comRes, err := rig.svc.CommitTransfer(ctx, transfer.CommitTransferRequest{
		CallBase: rig.callBase(nil), Handle: resumed.Handle,
	})
	requireNoErr(t, err, "CommitTransfer after resume")
	if comRes.State == nil || comRes.State.Kind() != fsm.TransferKindCommitted {
		t.Fatalf("expected Committed after clean resume, got %+v", comRes.State)
	}
}

func TestAuditFixes_RecoverySplitBrainMissingInitBitrotAndLivelock(t *testing.T) {
	defer goleak.VerifyNone(t)
	rig := newTransferRig(t, rigOptions{omitOperatorRead: true})
	defer rig.close()
	ctx := context.Background()
	dest, err := fsm.NewUploadDest(mustRemotePath(t, "/audit/target.bin"))
	requireNoErr(t, err, "dest")

	t.Run("missing_init_recreated_wal_with_commit_started_triggers_uncertain_commit", func(t *testing.T) {
		id := mustOpID(t, rig)
		seedGenWithID(t, rig, id, dest, 2, 8, seedStageStreaming)
		orphanCommit, err := fsm.NewTransferJournalRecord(fsm.TransferJournalRecordSpec{
			Version: fsm.JournalVersionV2, Generation: 1, Seq: 4, Kind: fsm.JournalRecordCommitStarted,
			TransferID: id, TotalBytes: 8, PrevDigest: algebraic.Some(security.DigestBytes([]byte("verified"))),
		})
		requireNoErr(t, err, "orphanCommit")
		requireNoErr(t, rig.journals.inner.Append(ctx, orphanCommit), "append orphanCommit")
		p0, d0 := rig.journals.mutationCounts()
		res, recErr := rig.svc.RecoverTransfer(ctx, transfer.RecoverTransferRequest{CallBase: rig.callBase(nil), TransferID: id, PruneSuperseded: true})
		requireErrIs(t, recErr, transfer.ErrUncertainCommit, "missing-Init CommitStarted must trigger ErrUncertainCommit")
		if !res.UncertainCommit || res.SelectedGen != 1 {
			t.Fatalf("expected UncertainCommit on gen 1, got %+v", res)
		}
		assertZeroJournalMutations(t, rig.journals, p0, d0, "missing-init CommitStarted")
	})

	t.Run("dual_committed_split_brain_fails_closed", func(t *testing.T) {
		id := mustOpID(t, rig)
		seedGenWithID(t, rig, id, dest, 1, 8, seedStageCommitted)
		seedGenWithID(t, rig, id, dest, 2, 8, seedStageCommitted)
		p0, d0 := rig.journals.mutationCounts()
		_, recErr := rig.svc.RecoverTransfer(ctx, transfer.RecoverTransferRequest{CallBase: rig.callBase(nil), TransferID: id, PruneSuperseded: true})
		requireErrIs(t, recErr, transfer.ErrCorruptJournal, "dual Committed split-brain must fail closed")
		assertZeroJournalMutations(t, rig.journals, p0, d0, "dual Committed split-brain")
	})

	t.Run("bitrot_on_lower_commit_started_after_verified_fails_closed_uncertain", func(t *testing.T) {
		id := mustOpID(t, rig)
		meta1, _ := fsm.NewTransferMeta(fsm.TransferMetaSpec{TransferID: id, Dest: dest, TotalBytes: 8, JournalVersion: fsm.JournalVersionV2, Generation: 1})
		initSt, _ := fsm.NewTransferState(meta1)
		st, eff1, _, _ := fsm.TransitionTransfer(initSt, fsm.TransferInputStart())
		appendTestEffs(t, rig, eff1)
		cIn, _ := fsm.TransferInputChunk(0, 8, security.DigestBytes(make([]byte, 8)))
		st, eff2, _, _ := fsm.TransitionTransfer(st, cIn)
		appendTestEffs(t, rig, eff2)
		vIn, _ := fsm.TransferInputVerifyResult(true, security.DigestBytes(make([]byte, 8)), "")
		_, eff3, _, _ := fsm.TransitionTransfer(st, vIn)
		// Persist ONLY Verified (simulating CommitStarted bit-rotted into unreadable tail).
		appendTestEffs(t, rig, eff3[:1])
		rig.journals.inner.CorruptGeneration(id, 1, errors.New("bitrot on line 4 CommitStarted"))
		seedGenWithID(t, rig, id, dest, 2, 8, seedStageStreaming)

		p0, d0 := rig.journals.mutationCounts()
		res, recErr := rig.svc.RecoverTransfer(ctx, transfer.RecoverTransferRequest{CallBase: rig.callBase(nil), TransferID: id, PruneSuperseded: true})
		requireErrIs(t, recErr, transfer.ErrUncertainCommit, "corrupt tail after Verified must fail closed as ErrUncertainCommit")
		if !res.UncertainCommit || res.SelectedGen != 1 {
			t.Fatalf("expected UncertainCommit on gen 1, got %+v", res)
		}
		assertZeroJournalMutations(t, rig.journals, p0, d0, "bitrot on lower CommitStarted")
	})

	t.Run("lower_commit_started_then_aborted_recovers_without_livelock_and_preserves_evidence", func(t *testing.T) {
		id := mustOpID(t, rig)
		meta1, _ := fsm.NewTransferMeta(fsm.TransferMetaSpec{TransferID: id, Dest: dest, TotalBytes: 8, JournalVersion: fsm.JournalVersionV2, Generation: 1})
		initSt, _ := fsm.NewTransferState(meta1)
		st, eff1, _, _ := fsm.TransitionTransfer(initSt, fsm.TransferInputStart())
		appendTestEffs(t, rig, eff1)
		cIn, _ := fsm.TransferInputChunk(0, 8, security.DigestBytes(make([]byte, 8)))
		st, eff2, _, _ := fsm.TransitionTransfer(st, cIn)
		appendTestEffs(t, rig, eff2)
		vIn, _ := fsm.TransferInputVerifyResult(true, security.DigestBytes(make([]byte, 8)), "")
		st, eff3, _, _ := fsm.TransitionTransfer(st, vIn)
		appendTestEffs(t, rig, eff3)
		abIn, _ := fsm.TransferInputCommitResult(fsm.DurabilityNotApplied, "not_applied")
		_, eff4, _, _ := fsm.TransitionTransfer(st, abIn)
		appendTestEffs(t, rig, eff4)
		seedGenWithID(t, rig, id, dest, 2, 8, seedStageCommitted)

		p0, d0 := rig.journals.mutationCounts()
		res, recErr := rig.svc.RecoverTransfer(ctx, transfer.RecoverTransferRequest{CallBase: rig.callBase(nil), TransferID: id, PruneSuperseded: true})
		requireNoErr(t, recErr, "lower [CommitStarted, Aborted] must not livelock with ErrRevisionConflict")
		if res.SelectedGen != 2 || res.State.Kind() != fsm.TransferKindCommitted || len(res.PrunedGenerations) != 0 {
			t.Fatalf("expected gen 2 Committed with gen 1 preserved unpruned, got %+v", res)
		}
		assertZeroJournalMutations(t, rig.journals, p0, d0, "preserve lower CommitStarted->Aborted")
	})

	t.Run("framing_intact_logically_corrupt_lower_gen_fails_closed_before_prune", func(t *testing.T) {
		id := mustOpID(t, rig)
		seedGenWithID(t, rig, id, dest, 1, 8, seedStageStreaming)
		badRec, err := fsm.NewTransferJournalRecord(fsm.TransferJournalRecordSpec{
			Version: fsm.JournalVersionV2, Generation: 1, Seq: 3, Kind: fsm.JournalRecordChunk,
			TransferID: id, Offset: 4, Length: 4, TotalBytes: 8,
			Digest: algebraic.Some(security.DigestBytes([]byte("5678"))), PrevDigest: algebraic.Some(security.DigestBytes([]byte("bad-prev"))),
		})
		requireNoErr(t, err, "badRec")
		requireNoErr(t, rig.journals.inner.Append(ctx, badRec), "append badRec")
		seedGenWithID(t, rig, id, dest, 2, 8, seedStageCommitted)

		p0, d0 := rig.journals.mutationCounts()
		_, recErr := rig.svc.RecoverTransfer(ctx, transfer.RecoverTransferRequest{CallBase: rig.callBase(nil), TransferID: id, PruneSuperseded: true})
		requireErrIs(t, recErr, transfer.ErrCorruptJournal, "framing-intact logically corrupt lower gen must fail closed")
		assertZeroJournalMutations(t, rig.journals, p0, d0, "logically corrupt lower gen")
	})
}

func TestAdvanceTransferFSM_WALFailureMarksSupersededBeforeUnlock(t *testing.T) {
	defer goleak.VerifyNone(t)
	rig := newTransferRig(t, rigOptions{omitOperatorRead: true})
	defer rig.close()
	ctx := context.Background()
	requireNoErr(t, rig.remoteFS.MkdirAll(ctx, mustRemotePath(t, "/fenceabort"), 0o755), "MkdirAll")

	dest, err := fsm.NewUploadDest(mustRemotePath(t, "/fenceabort/file.bin"))
	requireNoErr(t, err, "dest")
	info, err := rig.svc.StartTransfer(ctx, transfer.StartTransferRequest{
		CallBase: rig.callBase(nil), Dest: dest, TotalBytes: 8,
	})
	requireNoErr(t, err, "StartTransfer")

	abortInAppend := make(chan struct{})
	releaseAbortAppend := make(chan struct{})
	rig.journals.mu.Lock()
	rig.journals.onBeforeAppend = func(_ context.Context, rec fsm.TransferJournalRecord) error {
		if rec.Kind() == fsm.JournalRecordAborted {
			close(abortInAppend)
			<-releaseAbortAppend
			return errors.New("enospc on abort WAL")
		}
		return nil
	}
	rig.journals.mu.Unlock()
	defer func() {
		rig.journals.mu.Lock()
		rig.journals.onBeforeAppend = nil
		rig.journals.mu.Unlock()
	}()

	var abortErr, chunkErr error
	err = conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(c context.Context) error {
			abortErr = rig.svc.AbortTransfer(c, transfer.AbortTransferRequest{
				CallBase: rig.callBase(nil), Handle: info.Handle, Reason: "cancel",
			})
			return nil
		}); gErr != nil {
			return gErr
		}
		if gErr := n.Go(func(context.Context) error {
			<-abortInAppend
			time.Sleep(15 * time.Millisecond)
			close(releaseAbortAppend)
			return nil
		}); gErr != nil {
			return gErr
		}
		return n.Go(func(c context.Context) error {
			<-abortInAppend
			_, chunkErr = rig.svc.WriteTransferChunk(c, transfer.WriteTransferChunkRequest{
				CallBase: rig.callBase(nil), Handle: info.Handle, Offset: 0, Data: []byte("1234"),
			})
			return nil
		})
	})
	requireNoErr(t, err, "RunWait")
	if abortErr == nil {
		t.Fatal("expected AbortTransfer to fail on WAL append error")
	}
	if chunkErr == nil || (!errors.Is(chunkErr, pool.ErrHandleRevoked) && !errors.Is(chunkErr, pool.ErrHandleNotFound)) {
		t.Fatalf("concurrent waiter after failed advanceTransferFSM must be fenced with ErrHandleRevoked/ErrHandleNotFound, got %v", chunkErr)
	}
	snaps, lErr := rig.journals.inner.LoadGenerations(ctx, info.TransferID)
	requireNoErr(t, lErr, "LoadGenerations")
	if len(snaps) != 1 || len(snaps[0].Records()) != 1 {
		t.Fatalf("concurrent waiter must NOT append duplicate seq after failed Abort WAL: snaps=%+v", snaps)
	}
}

func assertSingleTransferAudit(
	t *testing.T,
	entries []ports.AuditEntry,
	wantAction string,
	wantOutcome ports.AuditOutcome,
	wantCode string,
) {
	t.Helper()
	var matched []ports.AuditEntry
	for _, e := range entries {
		if e.Phase() == ports.AuditPhaseFinalized && e.Binding().Tool() == "transfer" && e.Binding().Action() == wantAction {
			matched = append(matched, e)
		}
	}
	if len(matched) != 1 {
		t.Fatalf("transfer/%s finalized audit count = %d, want 1", wantAction, len(matched))
	}
	got := matched[0]
	if got.Outcome() != wantOutcome || got.ErrorCode() != wantCode {
		t.Fatalf("transfer/%s finalized audit = (outcome=%v, code=%q), want (outcome=%v, code=%q)",
			wantAction, got.Outcome(), got.ErrorCode(), wantOutcome, wantCode)
	}
}

func setSpyLoadGenErr(rig *transferTestRig, err error) {
	rig.journals.mu.Lock()
	rig.journals.loadGenErr = err
	rig.journals.mu.Unlock()
}

func TestInspectTransfer_AuditOutcomeUnknownAndCorruptJournalMatrix(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	dest, err := fsm.NewUploadDest(mustRemotePath(t, "/srv/inspect-audit.bin"))
	requireNoErr(t, err, "NewUploadDest")

	t.Run("inspect_healthy_and_missing", func(t *testing.T) {
		assertInspectHealthyAndMissingAudit(t, ctx, dest)
	})
	t.Run("inspect_corrupt_journal", func(t *testing.T) {
		assertInspectCorruptJournalAudit(t, ctx, dest)
	})
	t.Run("inspect_uncertain_commit", func(t *testing.T) {
		assertInspectUncertainCommitAudit(t, ctx, dest)
	})
	t.Run("inspect_load_corrupt_data", func(t *testing.T) {
		assertInspectLoadErrAudit(t, ctx, dest, ports.ErrCorruptData)
	})
	t.Run("inspect_load_revision_conflict", func(t *testing.T) {
		assertInspectLoadErrAudit(t, ctx, dest, ports.ErrRevisionConflict)
	})
	t.Run("corrupt_journal_recover_recover_all_resume", func(t *testing.T) {
		assertCorruptJournalAuditAcrossRecoveryOps(t, ctx, dest)
	})
}

func assertInspectHealthyAndMissingAudit(t *testing.T, ctx context.Context, dest fsm.TransferDest) {
	t.Helper()
	rig := newTransferRig(t, rigOptions{omitOperatorRead: true})
	defer rig.close()

	idOK := seedHealthyGen(t, rig, dest, 1, 8, seedStageStreaming)
	before := len(rig.auditClust.Entries())
	snap, err := rig.svc.InspectTransfer(ctx, transfer.InspectTransferRequest{CallBase: rig.callBase(nil), TransferID: idOK})
	requireNoErr(t, err, "InspectTransfer healthy")
	if snap.StateKind != fsm.TransferKindStreaming {
		t.Fatalf("healthy snap.StateKind = %v, want Streaming", snap.StateKind)
	}
	assertSingleTransferAudit(t, rig.auditClust.Entries()[before:], "inspect", ports.AuditOutcomeSucceeded, "")

	before = len(rig.auditClust.Entries())
	_, err = rig.svc.InspectTransfer(ctx, transfer.InspectTransferRequest{CallBase: rig.callBase(nil), TransferID: mustOpID(t, rig)})
	requireErrIs(t, err, transfer.ErrTransferNotFound, "InspectTransfer missing")
	assertSingleTransferAudit(t, rig.auditClust.Entries()[before:], "inspect", ports.AuditOutcomeFailed, "operation_failed")
}

func assertInspectCorruptJournalAudit(t *testing.T, ctx context.Context, dest fsm.TransferDest) {
	t.Helper()
	rig := newTransferRig(t, rigOptions{omitOperatorRead: true})
	defer rig.close()

	id := seedHealthyGen(t, rig, dest, 1, 8, seedStageStreaming)
	rig.journals.inner.CorruptGeneration(id, 1, errors.New("corrupt tail"))
	before := len(rig.auditClust.Entries())
	_, err := rig.svc.InspectTransfer(ctx, transfer.InspectTransferRequest{CallBase: rig.callBase(nil), TransferID: id})
	requireErrIs(t, err, transfer.ErrCorruptJournal, "InspectTransfer corrupt journal")
	assertSingleTransferAudit(t, rig.auditClust.Entries()[before:], "inspect", ports.AuditOutcomeUnknown, "transfer_uncertain_commit")
}

func assertInspectUncertainCommitAudit(t *testing.T, ctx context.Context, dest fsm.TransferDest) {
	t.Helper()
	rig := newTransferRig(t, rigOptions{omitOperatorRead: true})
	defer rig.close()

	id := seedHealthyGen(t, rig, dest, 1, 8, seedStageCommitStarted)
	before := len(rig.auditClust.Entries())
	snap, err := rig.svc.InspectTransfer(ctx, transfer.InspectTransferRequest{CallBase: rig.callBase(nil), TransferID: id})
	requireErrIs(t, err, transfer.ErrUncertainCommit, "InspectTransfer uncertain commit")
	if snap.StateKind != fsm.TransferKindUncertainCommit {
		t.Fatalf("uncertain snap.StateKind = %v, want UncertainCommit", snap.StateKind)
	}
	assertSingleTransferAudit(t, rig.auditClust.Entries()[before:], "inspect", ports.AuditOutcomeUnknown, "transfer_uncertain_commit")
}

func assertInspectLoadErrAudit(t *testing.T, ctx context.Context, dest fsm.TransferDest, injectedErr error) {
	t.Helper()
	rig := newTransferRig(t, rigOptions{omitOperatorRead: true})
	defer rig.close()

	id := seedHealthyGen(t, rig, dest, 1, 8, seedStageStreaming)
	setSpyLoadGenErr(rig, injectedErr)
	defer setSpyLoadGenErr(rig, nil)
	before := len(rig.auditClust.Entries())
	_, err := rig.svc.InspectTransfer(ctx, transfer.InspectTransferRequest{CallBase: rig.callBase(nil), TransferID: id})
	requireErrIs(t, err, injectedErr, "InspectTransfer injected LoadGenerations error")
	assertSingleTransferAudit(t, rig.auditClust.Entries()[before:], "inspect", ports.AuditOutcomeUnknown, "transfer_uncertain_commit")
}

func assertCorruptJournalAuditAcrossRecoveryOps(t *testing.T, ctx context.Context, dest fsm.TransferDest) {
	t.Helper()
	rig := newTransferRig(t, rigOptions{omitOperatorRead: true})
	defer rig.close()

	id := seedHealthyGen(t, rig, dest, 1, 8, seedStageStreaming)
	rig.journals.inner.CorruptGeneration(id, 1, errors.New("corrupt tail"))

	before := len(rig.auditClust.Entries())
	_, err := rig.svc.RecoverTransfer(ctx, transfer.RecoverTransferRequest{CallBase: rig.callBase(nil), TransferID: id})
	requireErrIs(t, err, transfer.ErrCorruptJournal, "RecoverTransfer corrupt journal")
	assertSingleTransferAudit(t, rig.auditClust.Entries()[before:], "recover", ports.AuditOutcomeUnknown, "transfer_uncertain_commit")

	before = len(rig.auditClust.Entries())
	allRes, err := rig.svc.RecoverAllTransfersAuthorized(ctx, transfer.RecoverAllAuthorizedRequest{})
	requireNoErr(t, err, "RecoverAllTransfersAuthorized corrupt journal")
	if len(allRes.Entries) != 1 || !errors.Is(allRes.Entries[0].Err, transfer.ErrCorruptJournal) {
		t.Fatalf("RecoverAllTransfersAuthorized entries = %+v, want 1 ErrCorruptJournal", allRes.Entries)
	}
	assertSingleTransferAudit(t, rig.auditClust.Entries()[before:], "recover_all", ports.AuditOutcomeUnknown, "transfer_uncertain_commit")

	before = len(rig.auditClust.Entries())
	_, err = rig.svc.ResumeTransfer(ctx, transfer.ResumeTransferRequest{CallBase: rig.callBase(nil), TransferID: id})
	requireErrIs(t, err, transfer.ErrCorruptJournal, "ResumeTransfer corrupt journal")
	assertSingleTransferAudit(t, rig.auditClust.Entries()[before:], "resume", ports.AuditOutcomeUnknown, "transfer_uncertain_commit")
}
