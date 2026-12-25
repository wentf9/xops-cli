package fsm

import (
	"bytes"
	jsonv2 "encoding/json/v2"
	"errors"
	"strings"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
)

func mustUploadDest(t *testing.T, raw string) TransferDest {
	t.Helper()
	p, err := pathalg.ParseRemotePath(raw)
	if err != nil {
		t.Fatalf("ParseRemotePath(%q) 失败: %v", raw, err)
	}
	d, err := NewUploadDest(p)
	if err != nil {
		t.Fatalf("NewUploadDest(%q) 失败: %v", raw, err)
	}
	return d
}

func mustDownloadDest(t *testing.T, raw string) TransferDest {
	t.Helper()
	p, err := pathalg.ParseLocalRootedDest(raw)
	if err != nil {
		t.Fatalf("ParseLocalRootedDest(%q) 失败: %v", raw, err)
	}
	d, err := NewDownloadDest(p)
	if err != nil {
		t.Fatalf("NewDownloadDest(%q) 失败: %v", raw, err)
	}
	return d
}

func mustTransferMeta(t *testing.T, total uint64, ver JournalVersion, gen uint64) TransferMeta {
	t.Helper()
	m, err := NewTransferMeta(TransferMetaSpec{
		TransferID:     testOpID(20),
		Dest:           mustUploadDest(t, "/var/data/archive.tar.zst"),
		TotalBytes:     total,
		ExpectedDigest: algebraic.Some(testDigest("full-payload")),
		JournalVersion: ver,
		Generation:     gen,
	})
	if err != nil {
		t.Fatalf("NewTransferMeta 失败: %v", err)
	}
	return m
}

func collectJournalEffects(t *testing.T, effs []TransferEffect, out *[]TransferJournalRecord) {
	t.Helper()
	for _, e := range effs {
		if e.Kind() != TransferEffectWriteJournal {
			continue
		}
		rec, ok := e.Record().Get()
		if !ok || !rec.IsValid() {
			t.Fatalf("WriteJournal 副作用必须携带有效记录")
		}
		*out = append(*out, rec)
	}
}

func mustStepTransfer(t *testing.T, st TransferState, in TransferInput, journal *[]TransferJournalRecord) (TransferState, []TransferEffect) {
	t.Helper()
	next, effs, _, err := TransitionTransfer(st, in)
	if err != nil {
		t.Fatalf("TransitionTransfer 失败: %v", err)
	}
	collectJournalEffects(t, effs, journal)
	return next, effs
}

func driveTransferAndCollectJournal(t *testing.T, meta TransferMeta, chunks []uint64, commitDur DurabilityStatus) (TransferState, []TransferJournalRecord, []TransferEffect) {
	t.Helper()
	initSt, err := NewTransferState(meta)
	if err != nil {
		t.Fatalf("NewTransferState 失败: %v", err)
	}
	var st TransferState = initSt
	var journal []TransferJournalRecord
	st, _ = mustStepTransfer(t, st, TransferInputStart(), &journal)
	var offset uint64
	for _, n := range chunks {
		inC, err := TransferInputChunk(offset, n, testDigest("chunk"))
		if err != nil {
			t.Fatalf("TransferInputChunk 失败: %v", err)
		}
		st, _ = mustStepTransfer(t, st, inC, &journal)
		offset += n
	}
	verifyDigest := meta.ExpectedDigest().OrElse(testDigest("computed-actual"))
	inVer, _ := TransferInputVerifyResult(true, verifyDigest, "")
	st, _ = mustStepTransfer(t, st, inVer, &journal)
	inCom, _ := TransferInputCommitResult(commitDur, "commit_status")
	st, effs := mustStepTransfer(t, st, inCom, &journal)
	return st, journal, effs
}

func TestTransfer10GiBAndZeroByteBoundaries(t *testing.T) {
	if _, err := NewTransferMeta(TransferMetaSpec{
		TransferID: testOpID(21), Dest: mustUploadDest(t, "/data/big.bin"), TotalBytes: MaxTransferBytes + 1,
		ExpectedDigest: algebraic.Some(testDigest("over")), JournalVersion: JournalVersionV2, Generation: 1,
	}); !errors.Is(err, ErrTransferSizeExceeded) {
		t.Fatalf("超过 10 GiB 必须返回 ErrTransferSizeExceeded，实际 %v", err)
	}

	meta10G := mustTransferMeta(t, MaxTransferBytes, JournalVersionV2, 1)
	chunks10G := make([]uint64, MaxTransferBytes/MaxTransferChunkBytes)
	for i := range chunks10G {
		chunks10G[i] = MaxTransferChunkBytes
	}
	st, journalV2, _ := driveTransferAndCollectJournal(t, meta10G, chunks10G, DurabilityCommitted)
	if st.Kind() != TransferKindCommitted || len(journalV2) != len(chunks10G)+4 {
		t.Fatalf("10 GiB 传输终态或 Journal 长度异常: kind=%v len=%d", st.Kind(), len(journalV2))
	}

	meta0 := mustTransferMeta(t, 0, JournalVersionV1, 1)
	st0, journalV1, _ := driveTransferAndCollectJournal(t, meta0, nil, DurabilityCommitted)
	if st0.Kind() != TransferKindCommitted || len(journalV1) != 4 {
		t.Fatalf("0 字节传输失败: kind=%v len=%d", st0.Kind(), len(journalV1))
	}
}

func TestTransferJournalJSONRoundTripAndChunkGuards(t *testing.T) {
	_, journalV1, _ := driveTransferAndCollectJournal(t, mustTransferMeta(t, 0, JournalVersionV1, 1), nil, DurabilityCommitted)
	_, journalV2, _ := driveTransferAndCollectJournal(t, mustTransferMeta(t, 512, JournalVersionV2, 1), []uint64{512}, DurabilityCommitted)
	for _, rec := range []TransferJournalRecord{journalV1[0], journalV2[0], journalV2[1], journalV2[len(journalV2)-1]} {
		assertJournalRoundTrip(t, rec)
	}

	initSt, _ := NewTransferState(mustTransferMeta(t, 1024, JournalVersionV2, 1))
	streamSt, _, _, _ := TransitionTransfer(initSt, TransferInputStart())
	badOff, _ := TransferInputChunk(16, 16, testDigest("c"))
	if _, _, _, err := TransitionTransfer(streamSt, badOff); !errors.Is(err, ErrInvalidChunkOffset) {
		t.Fatalf("非连续偏移必须返回 ErrInvalidChunkOffset: %v", err)
	}
	overLen, _ := TransferInputChunk(0, 2048, testDigest("c"))
	if _, _, _, err := TransitionTransfer(streamSt, overLen); !errors.Is(err, ErrTransferSizeExceeded) {
		t.Fatalf("超长分片必须返回 ErrTransferSizeExceeded: %v", err)
	}

	for _, dur := range []DurabilityStatus{DurabilityAppliedNotDurable, DurabilityOutcomeUnknown} {
		endSt, _, effs := driveTransferAndCollectJournal(t, mustTransferMeta(t, 512, JournalVersionV2, 2), []uint64{512}, dur)
		if endSt.Kind() != TransferKindUncertainCommit || !endSt.IsTerminal() || len(effs) != 0 {
			t.Fatalf("dur=%v 必须停机于 TransferUncertainCommit 且 0 副作用: st=%v effs=%v", dur, endSt.Kind(), effs)
		}
	}
}

func assertJournalRoundTrip(t *testing.T, rec TransferJournalRecord) {
	t.Helper()
	raw1, err := jsonv2.Marshal(rec, jsonv2.Deterministic(true))
	if err != nil {
		t.Fatalf("Journal Marshal 失败: %v", err)
	}
	raw2, _ := jsonv2.Marshal(rec, jsonv2.Deterministic(true))
	if !bytes.Equal(raw1, raw2) {
		t.Fatalf("Journal JSON 编码不满足确定性")
	}
	var rt TransferJournalRecord
	if err := jsonv2.Unmarshal(raw1, &rt); err != nil || !rec.Equal(rt) {
		t.Fatalf("Journal JSON 往返不一致: err=%v", err)
	}
	tampered := strings.Replace(string(raw1), rec.RecordDigest().String(), "sha256:"+strings.Repeat("f", 64), 1)
	var bad TransferJournalRecord
	if err := jsonv2.Unmarshal([]byte(tampered), &bad); !errors.Is(err, ErrCorruptJournal) || bad.IsValid() {
		t.Fatalf("篡改 record_digest 必须返回 ErrCorruptJournal: %v", err)
	}
}

func TestTransferSingleJournalCrashRecovery(t *testing.T) {
	_, fullG1, _ := driveTransferAndCollectJournal(t, mustTransferMeta(t, 1000, JournalVersionV2, 1), []uint64{400, 600}, DurabilityCommitted)
	if len(fullG1) != 6 {
		t.Fatalf("期望 6 条记录，实际 %d", len(fullG1))
	}
	cases := []struct {
		name     string
		prefix   []TransferJournalRecord
		wantKind TransferStateKind
		wantEff  int
	}{
		{"crash_after_init", fullG1[:1], TransferKindStreaming, 0},
		{"crash_mid_stream", fullG1[:2], TransferKindStreaming, 0},
		{"crash_after_last_chunk", fullG1[:3], TransferKindVerifying, 1},
		{"crash_after_verified", fullG1[:4], TransferKindVerifying, 1},
		{"crash_after_commit_started", fullG1[:5], TransferKindUncertainCommit, 0},
		{"crash_after_committed", fullG1[:6], TransferKindCommitted, 0},
	}
	for _, tc := range cases {
		st, effs, _, err := RecoverTransferFromJournal(tc.prefix)
		if err != nil || st.Kind() != tc.wantKind || len(effs) != tc.wantEff {
			t.Fatalf("%s: got=(%v, effs=%d, err=%v) want=(%v, effs=%d)", tc.name, st, len(effs), err, tc.wantKind, tc.wantEff)
		}
	}
	brokenPre := []TransferJournalRecord{fullG1[0], fullG1[2]}
	if st, effs, _, err := RecoverTransferFromJournal(brokenPre); !errors.Is(err, ErrCorruptJournal) ||
		st.Kind() != TransferKindAborted || len(effs) != 1 || effs[0].Kind() != TransferEffectCleanupStaging {
		t.Fatalf("提交前 Journal 损坏应失败关闭至 Aborted+Cleanup: st=%v effs=%v err=%v", st, effs, err)
	}
	brokenPost := []TransferJournalRecord{fullG1[0], fullG1[1], fullG1[2], fullG1[3], fullG1[4], fullG1[1]}
	if st, effs, _, err := RecoverTransferFromJournal(brokenPost); !errors.Is(err, ErrCorruptJournal) || st.Kind() != TransferKindUncertainCommit || len(effs) != 0 {
		t.Fatalf("CommitStarted 后损坏必须停机于 UncertainCommit 且 0 副作用: st=%v effs=%v err=%v", st, effs, err)
	}
}

func TestTransferDualGenerationCrashRecovery(t *testing.T) {
	_, fullG1, _ := driveTransferAndCollectJournal(t, mustTransferMeta(t, 1000, JournalVersionV2, 1), []uint64{400, 600}, DurabilityCommitted)
	_, fullG2, _ := driveTransferAndCollectJournal(t, mustTransferMeta(t, 1000, JournalVersionV2, 2), []uint64{1000}, DurabilityCommitted)
	brokenG2 := []TransferJournalRecord{fullG2[0], fullG2[2]}

	if st, _, _, err := RecoverTransferFromDualJournal(fullG1[:2], fullG2[:4]); err != nil || st.Kind() != TransferKindUncertainCommit {
		t.Fatalf("任一代在 CommitStarted 悬停时必须优先返回 UncertainCommit: st=%v err=%v", st, err)
	}
	if st, _, _, err := RecoverTransferFromDualJournal(fullG1[:2], fullG2[:2]); err != nil || TransferMetaOf(st).Generation() != 2 {
		t.Fatalf("双代均完好时应选择更高世代 gen=2: st=%v err=%v", st, err)
	}
	if st, effs, _, err := RecoverTransferFromDualJournal(fullG1[:2], brokenG2); !errors.Is(err, ErrCorruptJournal) || st != nil || len(effs) != 0 {
		t.Fatalf("高世代 staging(gen=2) 损坏严禁回退至低世代 active(gen=1): st=%v effs=%v err=%v", st, effs, err)
	}
	if _, _, _, err := RecoverTransferFromDualJournal(fullG1[:2], fullG1[:3]); !errors.Is(err, ErrCorruptJournal) {
		t.Fatalf("同世代重复双代 Journal 应失败关闭: %v", err)
	}
	if st, effs, _, err := RecoverTransferFromDualJournal(fullG1, fullG2[:2]); !errors.Is(err, ErrCorruptJournal) || st != nil || len(effs) != 0 {
		t.Fatalf("低世代 Committed 与高世代 Streaming 脑裂必须失败关闭: st=%v effs=%v err=%v", st, effs, err)
	}
	if st, effs, _, err := RecoverTransferFromDualJournal(fullG1, fullG2); !errors.Is(err, ErrCorruptJournal) || st != nil || len(effs) != 0 {
		t.Fatalf("双世代同为 Committed 脑裂必须失败关闭: st=%v effs=%v err=%v", st, effs, err)
	}
	if st, effs, _, err := RecoverTransferFromDualJournal(fullG2, fullG1); !errors.Is(err, ErrCorruptJournal) || st != nil || len(effs) != 0 {
		t.Fatalf("逆序传入双世代同为 Committed 脑裂必须失败关闭: st=%v effs=%v err=%v", st, effs, err)
	}
	if st, effs, _, err := RecoverTransferFromDualJournal(brokenG2, fullG1[:2]); !errors.Is(err, ErrCorruptJournal) || st != nil || len(effs) != 0 {
		t.Fatalf("高世代 active 损坏严禁回退至低世代 staging: st=%v effs=%v err=%v", st, effs, err)
	}
}

func TestTransferVerifiedResumeBisimulationAndCommitNotApplied(t *testing.T) {
	meta := mustTransferMeta(t, 1000, JournalVersionV2, 1)
	_, full, _ := driveTransferAndCollectJournal(t, meta, []uint64{400, 600}, DurabilityCommitted)
	recVer, _, _, err := RecoverTransferFromJournal(full[:4])
	if err != nil || recVer.Kind() != TransferKindVerifying {
		t.Fatalf("Verified(4) 后崩溃应恢复为 Verifying: st=%v err=%v", recVer, err)
	}
	resumedLog := append([]TransferJournalRecord(nil), full[:4]...)
	inVer, _ := TransferInputVerifyResult(true, meta.ExpectedDigest().OrElse(testDigest("full-payload")), "")
	commSt, _ := mustStepTransfer(t, recVer, inVer, &resumedLog)
	if st, effs, _, err := RecoverTransferFromJournal(resumedLog); err != nil || st.Kind() != TransferKindUncertainCommit || len(effs) != 0 {
		t.Fatalf("复验后于 CommitStarted 崩溃必须恢复为 UncertainCommit(0 副作用): st=%v effs=%v err=%v", st, effs, err)
	}
	inCom, _ := TransferInputCommitResult(DurabilityCommitted, "")
	_, _ = mustStepTransfer(t, commSt, inCom, &resumedLog)
	if st, effs, _, err := RecoverTransferFromJournal(resumedLog); err != nil || st.Kind() != TransferKindCommitted || len(effs) != 0 {
		t.Fatalf("复验后提交完成必须恢复为 Committed: st=%v effs=%v err=%v", st, effs, err)
	}

	metaAbort := mustTransferMeta(t, 512, JournalVersionV2, 3)
	abSt, abLog, abEffs := driveTransferAndCollectJournal(t, metaAbort, []uint64{512}, DurabilityNotApplied)
	if abSt.Kind() != TransferKindAborted || len(abEffs) != 2 || abEffs[0].Kind() != TransferEffectWriteJournal || abEffs[1].Kind() != TransferEffectCleanupStaging {
		t.Fatalf("DurabilityNotApplied 应产出 WriteJournal(Aborted)+CleanupStaging: st=%v effs=%v", abSt, abEffs)
	}
	if st, effs, _, err := RecoverTransferFromJournal(abLog); err != nil || st.Kind() != TransferKindAborted || len(effs) != 1 {
		t.Fatalf("CommitStarted->Aborted 日志应干净恢复为 Aborted: st=%v effs=%v err=%v", st, effs, err)
	}
	tailWithCommit := []TransferJournalRecord{full[0], full[2], full[4]}
	if st, effs, _, err := RecoverTransferFromJournal(tailWithCommit); !errors.Is(err, ErrCorruptJournal) || st.Kind() != TransferKindUncertainCommit || len(effs) != 0 {
		t.Fatalf("损坏记录后存在 CommitStarted 必须进入 UncertainCommit(0 副作用): st=%v effs=%v err=%v", st, effs, err)
	}
}

func TestTransferJournalFieldBoundsAndTerminalFailClosed(t *testing.T) {
	if _, err := NewTransferJournalRecord(TransferJournalRecordSpec{
		Version: JournalVersionV1, Generation: 1, Seq: 2, Kind: JournalRecordChunk,
		TransferID: testOpID(25), Offset: 500, Length: 600, TotalBytes: 1000, Digest: algebraic.Some(testDigest("c")),
	}); !errors.Is(err, ErrInvalidJournal) {
		t.Fatalf("超出 total_bytes 的分片记录必须拒绝: %v", err)
	}
	if _, err := NewTransferJournalRecord(TransferJournalRecordSpec{
		Version: JournalVersionV1, Generation: 1, Seq: 2, Kind: JournalRecordVerified,
		TransferID: testOpID(25), Offset: 10, Length: 0, TotalBytes: 1000, Digest: algebraic.Some(testDigest("v")),
	}); !errors.Is(err, ErrInvalidJournal) {
		t.Fatalf("verified 记录携带非零 offset 必须拒绝: %v", err)
	}
	var (
		nilCom *TransferCommitted
		nilAb  *TransferAborted
		nilUnc *TransferUncertainCommit
	)
	for _, st := range []TransferState{nilCom, nilAb, nilUnc, &TransferCommitted{}, &TransferAborted{}, &TransferUncertainCommit{}} {
		if st.IsTerminal() || st.IsValid() {
			t.Fatalf("零值或 typed-nil 终态变体 %T 的 IsTerminal/IsValid 必须返回 false", st)
		}
	}
	meta1 := mustTransferMeta(t, 1000, JournalVersionV1, 1)
	init1, _ := testBuildInitRecord(meta1)
	badTotalChunk, _ := NewTransferJournalRecord(TransferJournalRecordSpec{
		Version: JournalVersionV1, Generation: 1, Seq: 2, Kind: JournalRecordChunk,
		TransferID: meta1.TransferID(), Offset: 0, Length: 100, TotalBytes: 2000, Digest: algebraic.Some(testDigest("c")),
	})
	if _, _, _, err := RecoverTransferFromJournal([]TransferJournalRecord{init1, badTotalChunk}); !errors.Is(err, ErrCorruptJournal) {
		t.Fatalf("回放中 total_bytes 漂移必须返回 ErrCorruptJournal: %v", err)
	}
	metaOther, _ := NewTransferMeta(TransferMetaSpec{
		TransferID: meta1.TransferID(), Dest: mustUploadDest(t, "/var/data/other.bin"), TotalBytes: 1000, ExpectedDigest: meta1.ExpectedDigest(), JournalVersion: JournalVersionV1, Generation: 2,
	})
	initOther, _ := testBuildInitRecord(metaOther)
	if _, _, _, err := RecoverTransferFromDualJournal([]TransferJournalRecord{init1}, []TransferJournalRecord{initOther, badTotalChunk}); !errors.Is(err, ErrCorruptJournal) {
		t.Fatalf("双代 Dest 不一致即使单侧尾损坏也必须拒绝: %v", err)
	}
}

func testBuildInitRecord(m TransferMeta) (TransferJournalRecord, error) {
	return NewTransferJournalRecord(TransferJournalRecordSpec{
		Version: m.JournalVersion(), Generation: m.Generation(), Seq: 1, Kind: JournalRecordInit,
		TransferID: m.TransferID(), Dest: algebraic.Some(m.Dest()), TotalBytes: m.TotalBytes(), Digest: m.ExpectedDigest(),
	})
}

func TestTransferInvalidInputsAndTypedNil(t *testing.T) {
	meta := mustTransferMeta(t, 100, JournalVersionV2, 1)
	initSt := &TransferInitialized{tMix(meta, TransferKindInitialized, "")}
	if _, _, _, err := TransitionTransfer(nil, TransferInputStart()); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("nil 状态应返回 ErrInvalidState: %v", err)
	}
	if _, _, _, err := TransitionTransfer(initSt, TransferInput{}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("零值输入应返回 ErrInvalidInput: %v", err)
	}
	var nilStream *TransferStreaming
	if nilStream.IsValid() || nilStream.Offset() != 0 || TransferMetaOf(nilStream).IsValid() {
		t.Fatalf("typed-nil *TransferStreaming 应安全返回零值")
	}
	if _, _, _, err := RecoverTransferFromJournal(nil); !errors.Is(err, ErrCorruptJournal) {
		t.Fatalf("空 Journal 应返回 ErrCorruptJournal: %v", err)
	}
	var zRec TransferJournalRecord
	if _, err := jsonv2.Marshal(zRec); err == nil {
		t.Fatalf("零值 Journal 记录编码必须失败")
	}
	_ = algebraic.None[TransferJournalRecord]()
}

func TestTransferExhaustiveStateInputMatrix(t *testing.T) {
	meta := mustTransferMeta(t, 100, JournalVersionV2, 1)
	dig := testDigest("last")
	states := []TransferState{
		&TransferInitialized{tMix(meta, TransferKindInitialized, "")},
		&TransferStreaming{tProg(meta, TransferKindStreaming, 0, 0, 2, dig)},
		&TransferVerifying{tProg(meta, TransferKindVerifying, 100, 1, 3, dig)},
		&TransferCommitting{tProg(meta, TransferKindCommitting, 100, 1, 5, dig)},
		&TransferCommitted{tMix(meta, TransferKindCommitted, "")},
		&TransferAborted{tMix(meta, TransferKindAborted, "ab")},
		&TransferUncertainCommit{tMix(meta, TransferKindUncertainCommit, "unc")},
	}
	inChunk, _ := TransferInputChunk(0, 50, testDigest("c"))
	inVer, _ := TransferInputVerifyResult(true, meta.ExpectedDigest().OrElse(testDigest("full-payload")), "")
	inCom, _ := TransferInputCommitResult(DurabilityCommitted, "")
	inputs := []TransferInput{TransferInputStart(), inChunk, inVer, inCom, TransferInputAbort("cancel")}
	allowed := map[[2]int]bool{
		{0, 0}: true, {0, 4}: true,
		{1, 1}: true, {1, 4}: true,
		{2, 2}: true, {2, 4}: true,
		{3, 3}: true,
	}
	for i, st := range states {
		for j, in := range inputs {
			next, effs, evs, err := TransitionTransfer(st, in)
			if allowed[[2]int{i, j}] && err != nil {
				t.Fatalf("Transfer 矩阵(%s, %d) 期望合法，实际 %v", st.Kind(), j, err)
			}
			if !allowed[[2]int{i, j}] && (!errors.Is(err, ErrIllegalTransition) || next != st || len(effs) != 0 || len(evs) != 0) {
				t.Fatalf("Transfer 矩阵(%s, %d) 应失败关闭: next=%v err=%v", st.Kind(), j, next, err)
			}
		}
	}
}

func TestTransferDownloadDestAndOptionalExpectedDigest(t *testing.T) {
	dlDest := mustDownloadDest(t, "downloads/2026/report.tar.gz")
	for _, ver := range []JournalVersion{JournalVersionV1, JournalVersionV2} {
		metaNoExp, err := NewTransferMeta(TransferMetaSpec{
			TransferID: testOpID(28), Dest: dlDest, TotalBytes: 768,
			ExpectedDigest: algebraic.None[security.Digest](), JournalVersion: ver, Generation: 1,
		})
		if err != nil || metaNoExp.Direction() != TransferDirectionDownload || !metaNoExp.ExpectedDigest().IsNone() {
			t.Fatalf("下载元数据构造异常(%v): err=%v dir=%v", ver, err, metaNoExp.Direction())
		}
		endSt, journal, _ := driveTransferAndCollectJournal(t, metaNoExp, []uint64{256, 512}, DurabilityCommitted)
		if endSt.Kind() != TransferKindCommitted || len(journal) != 6 {
			t.Fatalf("下载无预期摘要(%v)流转失败: kind=%v len=%d", ver, endSt.Kind(), len(journal))
		}
		assertJournalRoundTrip(t, journal[0])
		assertJournalRoundTrip(t, journal[3])
		if stRec, _, _, err := RecoverTransferFromJournal(journal[:4]); err != nil || stRec.Kind() != TransferKindVerifying {
			t.Fatalf("下载无预期摘要(%v)崩溃恢复失败: st=%v err=%v", ver, stRec, err)
		}
		if stRec, _, _, err := RecoverTransferFromJournal(journal); err != nil || stRec.Kind() != TransferKindCommitted {
			t.Fatalf("下载无预期摘要(%v)完整回放失败: st=%v err=%v", ver, stRec, err)
		}
	}

	assertDownloadDualAndDigestGuards(t, dlDest)
	assertTransferDestCodecs(t, mustUploadDest(t, "/var/data/a.bin"), dlDest)
}

func assertDownloadDualAndDigestGuards(t *testing.T, dlDest TransferDest) {
	t.Helper()
	metaG1, _ := NewTransferMeta(TransferMetaSpec{
		TransferID: testOpID(29), Dest: dlDest, TotalBytes: 512,
		ExpectedDigest: algebraic.None[security.Digest](), JournalVersion: JournalVersionV2, Generation: 1,
	})
	metaG2, _ := NewTransferMeta(TransferMetaSpec{
		TransferID: testOpID(29), Dest: dlDest, TotalBytes: 512,
		ExpectedDigest: algebraic.None[security.Digest](), JournalVersion: JournalVersionV2, Generation: 2,
	})
	_, logG1, _ := driveTransferAndCollectJournal(t, metaG1, []uint64{512}, DurabilityCommitted)
	_, logG2, _ := driveTransferAndCollectJournal(t, metaG2, []uint64{512}, DurabilityCommitted)
	if st, _, _, err := RecoverTransferFromDualJournal(logG1[:2], logG2[:2]); err != nil || TransferMetaOf(st).Generation() != 2 || !TransferMetaOf(st).Dest().Equal(dlDest) {
		t.Fatalf("下载双代恢复异常: st=%v err=%v", st, err)
	}
	verMismatch, err := buildFollowRecord(metaG1, 4, logG1[2].RecordDigest(), JournalRecordVerified, 0, 0, algebraic.Some(testDigest("divergent")))
	if err != nil {
		t.Fatalf("buildFollowRecord 失败: %v", err)
	}
	if _, _, _, err := RecoverTransferFromJournal([]TransferJournalRecord{logG1[0], logG1[1], logG1[2], verMismatch}); !errors.Is(err, ErrCorruptJournal) {
		t.Fatalf("无预期摘要下重复 Verified 摘要不一致期望 ErrCorruptJournal，实际=%v", err)
	}

	metaWithExp, _ := NewTransferMeta(TransferMetaSpec{
		TransferID: testOpID(30), Dest: dlDest, TotalBytes: 0,
		ExpectedDigest: algebraic.Some(testDigest("expected-dl")), JournalVersion: JournalVersionV2, Generation: 1,
	})
	initSt, _ := NewTransferState(metaWithExp)
	verSt, _, _, _ := TransitionTransfer(initSt, TransferInputStart())
	badVer, _ := TransferInputVerifyResult(true, testDigest("wrong-dl"), "")
	abSt, effs, _, err := TransitionTransfer(verSt, badVer)
	if err != nil || abSt.Kind() != TransferKindAborted || len(effs) != 2 {
		t.Fatalf("ExpectedDigest=Some 摘要不匹配必须中止并清理暂存: st=%v effs=%v err=%v", abSt, effs, err)
	}
}

func assertTransferDestCodecs(t *testing.T, up, dl TransferDest) {
	t.Helper()
	for _, d := range []TransferDest{up, dl} {
		raw, err := jsonv2.Marshal(d, jsonv2.Deterministic(true))
		if err != nil {
			t.Fatalf("Marshal TransferDest 失败: %v", err)
		}
		var rt TransferDest
		if err := jsonv2.Unmarshal(raw, &rt); err != nil || !rt.Equal(d) {
			t.Fatalf("TransferDest JSON 往返失败: raw=%s err=%v", raw, err)
		}
	}
	for _, bad := range []string{
		`null`, `{}`, `{"direction":"upload"}`, `{"direction":"download"}`,
		`{"direction":"upload","local":"a.bin"}`, `{"direction":"download","remote":"/a.bin"}`,
		`{"direction":"upload","remote":"/a.bin","local":"a.bin"}`, `{"direction":"upload","remote":"/a.bin","extra":1}`,
	} {
		var dst TransferDest
		if err := jsonv2.Unmarshal([]byte(bad), &dst); err == nil || dst.IsValid() {
			t.Fatalf("非法 TransferDest JSON %s 必须拒绝", bad)
		}
	}
}

func TestTransferDualJournalSymmetryAndNoRollback(t *testing.T) {
	metaG1 := mustTransferMeta(t, 1000, JournalVersionV2, 1)
	metaG2 := mustTransferMeta(t, 1000, JournalVersionV2, 2)
	_, fullG1, _ := driveTransferAndCollectJournal(t, metaG1, []uint64{400, 600}, DurabilityCommitted)
	_, fullG2, _ := driveTransferAndCollectJournal(t, metaG2, []uint64{1000}, DurabilityCommitted)
	brokenG1Stream := []TransferJournalRecord{fullG1[0], fullG1[2]}
	brokenG2Stream := []TransferJournalRecord{fullG2[0], fullG2[2]}
	brokenG1Verifying := []TransferJournalRecord{fullG1[0], fullG1[1], fullG1[2], fullG1[3], fullG1[1]}
	noHeadG2 := []TransferJournalRecord{fullG2[1]}

	// 1. Symmetric no-rollback when higher generation is corrupt.
	for _, pair := range [][2][]TransferJournalRecord{
		{fullG1[:2], brokenG2Stream},
		{brokenG2Stream, fullG1[:2]},
		{fullG1[:2], noHeadG2},
		{noHeadG2, fullG1[:2]},
	} {
		if st, effs, _, err := RecoverTransferFromDualJournal(pair[0], pair[1]); !errors.Is(err, ErrCorruptJournal) || st != nil || len(effs) != 0 {
			t.Fatalf("corrupt higher/unknown-head gen must fail closed symmetrically: st=%v effs=%v err=%v", st, effs, err)
		}
	}

	// 2. Corrupt lower gen with Streaming prefix (not proven pre-commit Aborted) must fail closed symmetrically.
	for _, pair := range [][2][]TransferJournalRecord{
		{brokenG1Stream, fullG2[:2]},
		{fullG2[:2], brokenG1Stream},
	} {
		if st, effs, _, err := RecoverTransferFromDualJournal(pair[0], pair[1]); !errors.Is(err, ErrCorruptJournal) || st != nil || len(effs) != 0 {
			t.Fatalf("non-aborted corrupt lower gen must not be superseded: st=%v effs=%v err=%v", st, effs, err)
		}
	}

	// 3. Corrupt lower gen whose intact prefix reached Verifying/Verified must yield UncertainCommit symmetrically.
	for _, pair := range [][2][]TransferJournalRecord{
		{brokenG1Verifying, fullG2[:2]},
		{fullG2[:2], brokenG1Verifying},
	} {
		if st, effs, _, err := RecoverTransferFromDualJournal(pair[0], pair[1]); !errors.Is(err, ErrCorruptJournal) || st == nil || st.Kind() != TransferKindUncertainCommit || len(effs) != 0 {
			t.Fatalf("corrupt verifying-prefix gen must dominate as UncertainCommit: st=%v effs=%v err=%v", st, effs, err)
		}
	}

	// 4. Corrupt lower gen whose intact prefix proves pre-commit Aborted may be superseded symmetrically.
	abRec, err := buildFollowRecord(metaG1, 2, fullG1[0].RecordDigest(), JournalRecordAborted, 0, 0, algebraic.None[security.Digest]())
	if err != nil {
		t.Fatal(err)
	}
	corruptAfterAbortG1 := []TransferJournalRecord{fullG1[0], abRec, fullG1[2]}
	for _, pair := range [][2][]TransferJournalRecord{
		{corruptAfterAbortG1, fullG2[:2]},
		{fullG2[:2], corruptAfterAbortG1},
	} {
		if st, _, _, err := RecoverTransferFromDualJournal(pair[0], pair[1]); err != nil || st == nil || TransferMetaOf(st).Generation() != 2 {
			t.Fatalf("proven pre-commit Aborted corrupt lower gen should allow healthy higher gen: st=%v err=%v", st, err)
		}
	}

	// 5. Dual UncertainCommit selects the same higher generation in both argument orders.
	stAB, _, _, errAB := RecoverTransferFromDualJournal(fullG1[:5], fullG2[:4])
	stBA, _, _, errBA := RecoverTransferFromDualJournal(fullG2[:4], fullG1[:5])
	if errAB != nil || errBA != nil || stAB.Kind() != TransferKindUncertainCommit || stBA.Kind() != TransferKindUncertainCommit ||
		TransferMetaOf(stAB).Generation() != 2 || TransferMetaOf(stBA).Generation() != 2 {
		t.Fatalf("dual UncertainCommit must symmetrically pick gen=2: AB=(%v,%v) BA=(%v,%v)", stAB, errAB, stBA, errBA)
	}
}

func TestTransferMaxJournalRecordsHeadroomAndVariantIsValid(t *testing.T) {
	meta := mustTransferMeta(t, 100, JournalVersionV2, 1)
	dig := testDigest("last")

	// 1. NewTransferJournalRecord rejects Seq > MaxJournalRecords.
	if _, err := NewTransferJournalRecord(TransferJournalRecordSpec{
		Version: JournalVersionV2, Generation: 1, Seq: MaxJournalRecords + 1, Kind: JournalRecordAborted,
		TransferID: meta.TransferID(), TotalBytes: 100, PrevDigest: algebraic.Some(dig),
	}); !errors.Is(err, ErrInvalidJournal) {
		t.Fatalf("Seq > MaxJournalRecords must return ErrInvalidJournal, got %v", err)
	}

	// 2. Streaming headroom: nextSeq == MaxJournalRecords-3 rejects non-final chunk (needs +4), accepts final chunk (+3) & Abort.
	stStreamNear := &TransferStreaming{tProg(meta, TransferKindStreaming, 50, 1, MaxJournalRecords-3, dig)}
	nonFinalIn, _ := TransferInputChunk(50, 10, testDigest("c1"))
	if _, _, _, err := TransitionTransfer(stStreamNear, nonFinalIn); !errors.Is(err, ErrInvalidJournal) {
		t.Fatalf("non-final chunk at MaxJournalRecords-3 must fail with ErrInvalidJournal, got %v", err)
	}
	finalIn, _ := TransferInputChunk(50, 50, testDigest("c2"))
	if verSt, _, _, err := TransitionTransfer(stStreamNear, finalIn); err != nil || verSt.Kind() != TransferKindVerifying {
		t.Fatalf("final chunk at MaxJournalRecords-3 must succeed: st=%v err=%v", verSt, err)
	}
	if abSt, _, _, err := TransitionTransfer(stStreamNear, TransferInputAbort("limit")); err != nil || abSt.Kind() != TransferKindAborted {
		t.Fatalf("Abort at MaxJournalRecords-3 must succeed: st=%v err=%v", abSt, err)
	}

	// 3. Verifying headroom: nextSeq == MaxJournalRecords-1 rejects VerifyResult(ok=true) (needs +2 for Verified+CommitStarted+Committed),
	//    while Abort still succeeds and nextSeq == MaxJournalRecords-2 completes through Committed at MaxJournalRecords.
	verDigest := meta.ExpectedDigest().OrElse(testDigest("full-payload"))
	verIn, _ := TransferInputVerifyResult(true, verDigest, "")
	stVerAtCap := &TransferVerifying{tProg(meta, TransferKindVerifying, 100, 1, MaxJournalRecords-1, dig)}
	if _, _, _, err := TransitionTransfer(stVerAtCap, verIn); !errors.Is(err, ErrInvalidJournal) {
		t.Fatalf("VerifyResult(ok) at MaxJournalRecords-1 must fail with ErrInvalidJournal, got %v", err)
	}
	if abSt, _, _, err := TransitionTransfer(stVerAtCap, TransferInputAbort("limit")); err != nil || abSt.Kind() != TransferKindAborted {
		t.Fatalf("Abort at MaxJournalRecords-1 must succeed: st=%v err=%v", abSt, err)
	}
	stVerExact := &TransferVerifying{tProg(meta, TransferKindVerifying, 100, 1, MaxJournalRecords-2, dig)}
	comSt, _, _, err := TransitionTransfer(stVerExact, verIn)
	if err != nil || comSt.Kind() != TransferKindCommitting {
		t.Fatalf("VerifyResult(ok) at MaxJournalRecords-2 must succeed: st=%v err=%v", comSt, err)
	}
	comIn, _ := TransferInputCommitResult(DurabilityCommitted, "")
	if doneSt, _, _, err := TransitionTransfer(comSt, comIn); err != nil || doneSt.Kind() != TransferKindCommitted {
		t.Fatalf("CommitResult(Committed) at MaxJournalRecords must succeed: st=%v err=%v", doneSt, err)
	}

	// 4. Variant IsValid() offset invariants.
	badVer := &TransferVerifying{tProg(meta, TransferKindVerifying, 50, 1, 3, dig)}
	if badVer.IsValid() {
		t.Fatal("TransferVerifying with offset != totalBytes must be invalid")
	}
	if _, _, _, err := TransitionTransfer(badVer, verIn); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("TransitionTransfer(invalid TransferVerifying) = %v, want ErrInvalidState", err)
	}
	badCom := &TransferCommitting{tProg(meta, TransferKindCommitting, 50, 1, 5, dig)}
	if badCom.IsValid() {
		t.Fatal("TransferCommitting with offset != totalBytes must be invalid")
	}
	badStream := &TransferStreaming{tProg(meta, TransferKindStreaming, 100, 1, 3, dig)}
	if badStream.IsValid() {
		t.Fatal("TransferStreaming with offset == totalBytes must be invalid")
	}
}
