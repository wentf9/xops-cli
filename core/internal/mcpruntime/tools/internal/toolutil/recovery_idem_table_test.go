package toolutil_test

import (
	"context"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools/internal/toolutil"
	"github.com/wentf9/xops-cli/core/internal/sim"
	ucobs "github.com/wentf9/xops-cli/core/internal/usecase/observability"
	uctrans "github.com/wentf9/xops-cli/core/internal/usecase/transfer"
	"github.com/wentf9/xops-cli/core/ports"
)

func mustBuildUploadStreamingState(t *testing.T, opID string, remotePath string, totalBytes, chunkLen uint64) (security.OperationID, fsm.TransferState) {
	t.Helper()
	tid, err := security.ParseOperationID(opID)
	if err != nil {
		t.Fatalf("ParseOperationID: %v", err)
	}
	rp, err := pathalg.ParseRemotePath(remotePath)
	if err != nil {
		t.Fatalf("ParseRemotePath: %v", err)
	}
	dest, err := fsm.NewUploadDest(rp)
	if err != nil {
		t.Fatalf("NewUploadDest: %v", err)
	}
	meta, err := fsm.NewTransferMeta(fsm.TransferMetaSpec{
		TransferID: tid, Dest: dest, TotalBytes: totalBytes, JournalVersion: fsm.JournalVersionV2, Generation: 1,
	})
	if err != nil {
		t.Fatalf("NewTransferMeta: %v", err)
	}
	initSt, err := fsm.NewTransferState(meta)
	if err != nil {
		t.Fatalf("NewTransferState: %v", err)
	}
	st, _, _, err := fsm.TransitionTransfer(initSt, fsm.TransferInputStart())
	if err != nil {
		t.Fatalf("TransitionTransfer(Start): %v", err)
	}
	if chunkLen > 0 {
		inChunk, err := fsm.TransferInputChunk(0, chunkLen, security.DigestBytes([]byte("chunk")))
		if err != nil {
			t.Fatalf("TransferInputChunk: %v", err)
		}
		st, _, _, err = fsm.TransitionTransfer(st, inChunk)
		if err != nil {
			t.Fatalf("TransitionTransfer(Chunk): %v", err)
		}
	}
	return tid, st
}

func mustBuildDownloadCommittedState(t *testing.T, opID, localRel string, totalBytes uint64) (security.OperationID, fsm.TransferState) {
	t.Helper()
	tid, _ := security.ParseOperationID(opID)
	ld, err := pathalg.ParseLocalRootedDest(localRel)
	if err != nil {
		t.Fatalf("ParseLocalRootedDest: %v", err)
	}
	dest, err := fsm.NewDownloadDest(ld)
	if err != nil {
		t.Fatalf("NewDownloadDest: %v", err)
	}
	meta, err := fsm.NewTransferMeta(fsm.TransferMetaSpec{
		TransferID: tid, Dest: dest, TotalBytes: totalBytes, JournalVersion: fsm.JournalVersionV2, Generation: 2,
	})
	if err != nil {
		t.Fatalf("NewTransferMeta: %v", err)
	}
	initSt, _ := fsm.NewTransferState(meta)
	st, _, _, err := fsm.TransitionTransfer(initSt, fsm.TransferInputStart())
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if totalBytes > 0 {
		inChunk, _ := fsm.TransferInputChunk(0, totalBytes, security.DigestBytes([]byte("full")))
		st, _, _, err = fsm.TransitionTransfer(st, inChunk)
		if err != nil {
			t.Fatalf("Chunk: %v", err)
		}
	}
	verIn, _ := fsm.TransferInputVerifyResult(true, security.DigestBytes([]byte("full")), "")
	st, _, _, err = fsm.TransitionTransfer(st, verIn)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	comIn, _ := fsm.TransferInputCommitResult(fsm.DurabilityCommitted, "")
	st, _, _, err = fsm.TransitionTransfer(st, comIn)
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}
	return tid, st
}

func mustEncodeRecoverAllMap(t *testing.T, res uctrans.RecoverAllResult, activeOnly bool) map[string]any {
	t.Helper()
	callRes, err := toolutil.EncodeRecoverAllResult(res, activeOnly)
	if err != nil {
		t.Fatalf("EncodeRecoverAllResult(activeOnly=%v): %v", activeOnly, err)
	}
	var m map[string]any
	if err := jsonv2.Unmarshal(callRes.StructuredContent, &m); err != nil {
		t.Fatalf("Unmarshal StructuredContent: %v", err)
	}
	return m
}

func TestTransferRecoveryMetadataProjection(t *testing.T) {
	defer goleak.VerifyNone(t)
	tidUp, stStream := mustBuildUploadStreamingState(t, "op-rec-up-1", "/srv/release.tar.gz", 4096, 512)
	tidDown, stCommitted := mustBuildDownloadCommittedState(t, "op-rec-dl-2", "downloads/out.bin", 256)
	tidZero, stZero := mustBuildUploadStreamingState(t, "op-rec-zero-3", "/srv/empty.txt", 0, 0)
	tidBad, _ := security.ParseOperationID("op-rec-bad-4")

	dto := toolutil.TransferRecoveryDTO(uctrans.TransferRecoveryResult{
		TransferID: tidUp, State: stStream, SelectedGen: 1,
	})
	rawSingle, err := protocol.MarshalCanonical(dto)
	if err != nil {
		t.Fatalf("MarshalCanonical single: %v", err)
	}
	var mSingle map[string]any
	if err := jsonv2.Unmarshal(rawSingle, &mSingle); err != nil {
		t.Fatalf("Unmarshal single: %v", err)
	}
	if mSingle["direction"] != "upload" || mSingle["target"] != "upload:/srv/release.tar.gz" ||
		mSingle["total_bytes"] != float64(4096) || mSingle["offset"] != float64(512) || mSingle["state_kind"] != "streaming" {
		t.Fatalf("单条 recover 投影失配: %+v", mSingle)
	}

	mAll := mustEncodeRecoverAllMap(t, uctrans.RecoverAllResult{
		Entries: []uctrans.TransferRecoveryEntry{
			{TransferID: tidUp, Result: uctrans.TransferRecoveryResult{TransferID: tidUp, State: stStream, SelectedGen: 1}},
			{TransferID: tidDown, Result: uctrans.TransferRecoveryResult{TransferID: tidDown, State: stCommitted, SelectedGen: 2}},
			{TransferID: tidZero, Result: uctrans.TransferRecoveryResult{TransferID: tidZero, State: stZero, SelectedGen: 1}},
			{TransferID: tidBad, Err: ports.ErrNotFound},
		},
	}, false)
	if _, hasOmitted := mAll["omitted_terminal_count"]; hasOmitted {
		t.Fatalf("active_only=false 不应包含 omitted_terminal_count: %+v", mAll)
	}
	assertRecoverAllProjectedEntries(t, mAll["entries"].([]any))
}

func assertRecoverAllProjectedEntries(t *testing.T, entries []any) {
	t.Helper()
	eDown := entries[1].(map[string]any)
	if eDown["direction"] != "download" || eDown["target"] != "download:downloads/out.bin" ||
		eDown["total_bytes"] != float64(256) || eDown["offset"] != float64(256) {
		t.Fatalf("Committed 下载条目投影失配: %+v", eDown)
	}
	eZero := entries[2].(map[string]any)
	if eZero["total_bytes"] != float64(0) || eZero["offset"] != float64(0) || eZero["target"] != "upload:/srv/empty.txt" {
		t.Fatalf("0 字节有效条目不得误省略 total_bytes/offset: %+v", eZero)
	}
	eBad := entries[3].(map[string]any)
	for _, omit := range []string{"direction", "target", "total_bytes", "offset", "state_kind"} {
		if _, exists := eBad[omit]; exists {
			t.Fatalf("无效状态错误条目应省略 %q: %+v", omit, eBad)
		}
	}
	if eBad["error"] == nil || eBad["error"] == "" {
		t.Fatalf("错误条目应保留脱敏 error: %+v", eBad)
	}
}

func TestSharedIdemTableValidationAndTTLTimer(t *testing.T) {
	defer goleak.VerifyNone(t)
	assertRequestIDAndTTLValidation(t)
	assertGUISpecDigestSensitivity(t)
	assertHandleIdemTableLifecycle(t)
	assertScheduleTTLTimerLifecycle(t)
}

func assertRequestIDAndTTLValidation(t *testing.T) {
	t.Helper()
	if id, err := toolutil.ValidateRequestID(""); err != nil || id != "" {
		t.Fatalf("空 request_id 期望放行: (%q, %v)", id, err)
	}
	if id, err := toolutil.ValidateRequestID("req-gui-001"); err != nil || id != "req-gui-001" {
		t.Fatalf("合法 request_id 失败: (%q, %v)", id, err)
	}
	for _, bad := range []string{" lead", "trail ", "a\nb", strings.Repeat("x", 129)} {
		if _, err := toolutil.ValidateRequestID(bad); !errors.Is(err, protocol.ErrInvalidParams) {
			t.Fatalf("非法 request_id %q 期望 ErrInvalidParams，实际=%v", bad, err)
		}
	}
	if ttl, err := toolutil.ValidateTTLSeconds(algebraic.None[uint64](), false); err != nil || ttl != 0 {
		t.Fatalf("缺省 ttl_seconds 期望 (0,nil)，实际=(%d,%v)", ttl, err)
	}
	if ttl, err := toolutil.ValidateTTLSeconds(algebraic.Some(uint64(60)), true); err != nil || ttl != 60 {
		t.Fatalf("合法 ttl_seconds=60 失败: (%d,%v)", ttl, err)
	}
	for _, bad := range []uint64{0, 86401} {
		if _, err := toolutil.ValidateTTLSeconds(algebraic.Some(bad), true); !errors.Is(err, protocol.ErrInvalidParams) {
			t.Fatalf("越界 ttl_seconds=%d 期望 ErrInvalidParams，实际=%v", bad, err)
		}
	}
	if _, err := toolutil.ValidateTTLSeconds(algebraic.Some(uint64(30)), false); err == nil {
		t.Fatal("缺少 Clock 时启用 ttl_seconds 必须报错")
	}
}

func assertGUISpecDigestSensitivity(t *testing.T) {
	t.Helper()
	rawDig := security.DigestBytes([]byte("plan-gui-1"))
	pDig1, _ := plan.ParsePlanDigest(rawDig.String())
	pDig2, _ := plan.ParsePlanDigest(security.DigestBytes([]byte("plan-gui-2")).String())
	base := ucobs.GUISessionSpec{Kind: ucobs.GUISessionVNC, DisplayNum: 1, LocalBindHost: "127.0.0.1", LocalBindPort: 5901}
	d0 := toolutil.ComputeGUISessionSpecDigest("n1", pDig1, base, 60)
	if d0 == toolutil.ComputeGUISessionSpecDigest("n2", pDig1, base, 60) ||
		d0 == toolutil.ComputeGUISessionSpecDigest("n1", pDig2, base, 60) ||
		d0 == toolutil.ComputeGUISessionSpecDigest("n1", pDig1, base, 120) ||
		d0 == toolutil.ComputeGUISessionSpecDigest("n1", pDig1, ucobs.GUISessionSpec{Kind: ucobs.GUISessionX11, DisplayNum: 1, LocalBindHost: "127.0.0.1", LocalBindPort: 5901}, 60) ||
		d0 == toolutil.ComputeGUISessionSpecDigest("n1", pDig1, ucobs.GUISessionSpec{Kind: ucobs.GUISessionVNC, DisplayNum: 2, LocalBindHost: "127.0.0.1", LocalBindPort: 5901}, 60) {
		t.Fatal("ComputeGUISessionSpecDigest 必须对 target/PlanDigest/kind/display/ttl 任意变化敏感")
	}
}

func runIdemAcquireOnce(ctx context.Context, tbl *toolutil.HandleIdemTable, mu *sync.Mutex, creates *atomic.Int32) error {
	_, hit, l, err := tbl.Acquire(ctx, mu, "r-retry", "d1", protocol.ErrHandleNotFound)
	if err != nil || hit {
		return err
	}
	defer l.AbortIfPending()
	creates.Add(1)
	res, _ := protocol.NewToolSuccessResult(map[string]any{"ok": true})
	mu.Lock()
	l.CommitLocked("tok-1", res)
	mu.Unlock()
	return nil
}

func assertHandleIdemTableLifecycle(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	var mu sync.Mutex
	tbl := toolutil.NewHandleIdemTable(2)

	_, hit, leaseAbort, err := tbl.Acquire(ctx, &mu, "r-retry", "d1", protocol.ErrHandleNotFound)
	if err != nil || hit || leaseAbort == nil {
		t.Fatalf("首获取失败: hit=%v err=%v", hit, err)
	}
	leaseAbort.AbortIfPending()

	var creates atomic.Int32
	if err := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		for range 6 {
			if gErr := n.Go(func(gCtx context.Context) error {
				return runIdemAcquireOnce(gCtx, tbl, &mu, &creates)
			}); gErr != nil {
				return gErr
			}
		}
		return nil
	}); err != nil || creates.Load() != 1 {
		t.Fatalf("并发幂等槽位异常: creates=%d err=%v", creates.Load(), err)
	}

	assertIdemDriftAndClosedWording(t, ctx, tbl, &mu, "r-retry", "d1", "d-drift", "tok-1", "tunnel", "GUI session")

	guiTbl := toolutil.NewHandleIdemTableWithMessages(2, toolutil.GUIRequestIDDriftMsg, toolutil.GUIRequestIDClosedMsg)
	_, hitG, leaseG, errG := guiTbl.Acquire(ctx, &mu, "r-gui", "dg1", protocol.ErrHandleNotFound)
	if errG != nil || hitG || leaseG == nil {
		t.Fatalf("GUI 表首获取失败: hit=%v err=%v", hitG, errG)
	}
	resG, _ := protocol.NewToolSuccessResult(map[string]any{"ok": true})
	mu.Lock()
	leaseG.CommitLocked("gui-tok-1", resG)
	mu.Unlock()
	assertIdemDriftAndClosedWording(t, ctx, guiTbl, &mu, "r-gui", "dg1", "dg-drift", "gui-tok-1", "GUI session", "tunnel")
}

func assertIdemDriftAndClosedWording(
	t *testing.T,
	ctx context.Context,
	tbl *toolutil.HandleIdemTable,
	mu *sync.Mutex,
	reqID, origDig, driftDig, tok, wantSubstr, forbidSubstr string,
) {
	t.Helper()
	_, _, _, driftErr := tbl.Acquire(ctx, mu, reqID, driftDig, protocol.ErrHandleNotFound)
	if !errors.Is(driftErr, protocol.ErrInvalidParams) || !strings.Contains(driftErr.Error(), wantSubstr) || strings.Contains(driftErr.Error(), forbidSubstr) {
		t.Fatalf("规格漂移期望 ErrInvalidParams 含 %q 且不含 %q，实际=%v", wantSubstr, forbidSubstr, driftErr)
	}
	mu.Lock()
	tbl.MarkClosedLocked(reqID, tok)
	mu.Unlock()
	_, _, _, closedErr := tbl.Acquire(ctx, mu, reqID, origDig, protocol.ErrHandleNotFound)
	if !errors.Is(closedErr, protocol.ErrHandleNotFound) || !strings.Contains(closedErr.Error(), wantSubstr) || strings.Contains(closedErr.Error(), forbidSubstr) {
		t.Fatalf("终态关闭期望 ErrHandleNotFound 含 %q 且不含 %q，实际=%v", wantSubstr, forbidSubstr, closedErr)
	}
}

func assertScheduleTTLTimerLifecycle(t *testing.T) {
	t.Helper()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	var nursery *conc.Nursery
	fired := make(chan struct{}, 1)
	var cancelFired atomic.Bool

	s1, err := toolutil.ScheduleTTLTimer(&nursery, clk, 10, func(context.Context) {
		fired <- struct{}{}
	})
	if err != nil || s1 == nil {
		t.Fatalf("ScheduleTTLTimer 1: %v", err)
	}
	s2, err := toolutil.ScheduleTTLTimer(&nursery, clk, 20, func(context.Context) {
		cancelFired.Store(true)
	})
	if err != nil || s2 == nil {
		t.Fatalf("ScheduleTTLTimer 2: %v", err)
	}
	s2.Cancel()
	clk.Advance(11 * time.Second)
	select {
	case <-fired:
	case <-time.After(time.Second):
		t.Fatal("ScheduleTTLTimer 到期未触发回调")
	}
	clk.Advance(15 * time.Second)
	if err := nursery.Close(); err != nil {
		t.Fatalf("nursery.Close: %v", err)
	}
	if cancelFired.Load() {
		t.Fatal("已取消的 TTL 定时器不应触发回调")
	}
}

func mustBuildUploadTerminalVariant(t *testing.T, opID, remotePath string, abort bool) (security.OperationID, fsm.TransferState) {
	t.Helper()
	tid, st := mustBuildUploadStreamingState(t, opID, remotePath, 1024, 1024)
	if abort {
		stAb, _, _, err := fsm.TransitionTransfer(st, fsm.TransferInputAbort("operator canceled"))
		if err != nil {
			t.Fatalf("TransitionTransfer(Abort): %v", err)
		}
		return tid, stAb
	}
	verIn, _ := fsm.TransferInputVerifyResult(true, security.DigestBytes([]byte("chunk")), "")
	stV, _, _, err := fsm.TransitionTransfer(st, verIn)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	comIn, _ := fsm.TransferInputCommitResult(fsm.DurabilityOutcomeUnknown, "network lost")
	stU, _, _, err := fsm.TransitionTransfer(stV, comIn)
	if err != nil {
		t.Fatalf("Commit(Uncertain): %v", err)
	}
	return tid, stU
}

func TestRecoverAll_ActiveOnlyFilter(t *testing.T) {
	defer goleak.VerifyNone(t)

	decoded, err := toolutil.DecodeToolArgs[toolutil.TransferArgs](jsontext.Value(`{"action":"recover","all":true,"active_only":true}`))
	if err != nil || !decoded.All || !decoded.ActiveOnly {
		t.Fatalf("TransferArgs 解码 active_only 失配: args=%+v err=%v", decoded, err)
	}

	tidStream, stStream := mustBuildUploadStreamingState(t, "op-w3-stream", "/srv/a.bin", 2048, 512)
	tidVerify, stVerify := mustBuildUploadStreamingState(t, "op-w3-verify", "/srv/b.bin", 1024, 1024)
	tidCommit, stCommit := mustBuildDownloadCommittedState(t, "op-w3-commit", "dl/c.bin", 512)
	tidAbort, stAbort := mustBuildUploadTerminalVariant(t, "op-w3-abort", "/srv/d.bin", true)
	tidUncert, stUncert := mustBuildUploadTerminalVariant(t, "op-w3-uncert", "/srv/e.bin", false)
	tidErr, _ := security.ParseOperationID("op-w3-err")

	mixed := uctrans.RecoverAllResult{
		Entries: []uctrans.TransferRecoveryEntry{
			{TransferID: tidStream, Result: uctrans.TransferRecoveryResult{TransferID: tidStream, State: stStream, SelectedGen: 1}},
			{TransferID: tidVerify, Result: uctrans.TransferRecoveryResult{TransferID: tidVerify, State: stVerify, SelectedGen: 1}},
			{TransferID: tidCommit, Result: uctrans.TransferRecoveryResult{TransferID: tidCommit, State: stCommit, SelectedGen: 2}},
			{TransferID: tidAbort, Result: uctrans.TransferRecoveryResult{TransferID: tidAbort, State: stAbort, SelectedGen: 1}},
			{TransferID: tidUncert, Result: uctrans.TransferRecoveryResult{TransferID: tidUncert, State: stUncert, SelectedGen: 1, UncertainCommit: true}},
			{TransferID: tidErr, Err: ports.ErrNotFound},
		},
	}

	mAll := mustEncodeRecoverAllMap(t, mixed, false)
	if len(mAll["entries"].([]any)) != 6 {
		t.Fatalf("active_only=false 期望 6 条，实际=%d", len(mAll["entries"].([]any)))
	}
	if _, hasOmitted := mAll["omitted_terminal_count"]; hasOmitted {
		t.Fatalf("active_only=false 不得输出 omitted_terminal_count: %+v", mAll)
	}

	mAct := mustEncodeRecoverAllMap(t, mixed, true)
	actEntries := mAct["entries"].([]any)
	if len(actEntries) != 4 || mAct["omitted_terminal_count"] != float64(2) {
		t.Fatalf("active_only=true 过滤失配: len=%d omitted=%v", len(actEntries), mAct["omitted_terminal_count"])
	}
	wantIDs := []string{tidStream.String(), tidVerify.String(), tidUncert.String(), tidErr.String()}
	for i, want := range wantIDs {
		if got := actEntries[i].(map[string]any)["transfer_id"].(string); got != want {
			t.Fatalf("active_only=true entry[%d] 失配: got=%q want=%q", i, got, want)
		}
	}

	assertRecoverAllActiveOnlyEdgeCases(t, tidStream, stStream, tidCommit, stCommit, tidAbort, stAbort)
}

func assertRecoverAllActiveOnlyEdgeCases(
	t *testing.T,
	tidStream security.OperationID, stStream fsm.TransferState,
	tidCommit security.OperationID, stCommit fsm.TransferState,
	tidAbort security.OperationID, stAbort fsm.TransferState,
) {
	t.Helper()
	mEmpty := mustEncodeRecoverAllMap(t, uctrans.RecoverAllResult{
		Entries: []uctrans.TransferRecoveryEntry{
			{TransferID: tidCommit, Result: uctrans.TransferRecoveryResult{TransferID: tidCommit, State: stCommit, SelectedGen: 2}},
			{TransferID: tidAbort, Result: uctrans.TransferRecoveryResult{TransferID: tidAbort, State: stAbort, SelectedGen: 1}},
		},
	}, true)
	emptyArr, okArr := mEmpty["entries"].([]any)
	if !okArr || len(emptyArr) != 0 || mEmpty["omitted_terminal_count"] != float64(2) {
		t.Fatalf("全终态过滤期望 entries=[] 且 omitted_terminal_count=2，实际=%+v", mEmpty)
	}

	mZero := mustEncodeRecoverAllMap(t, uctrans.RecoverAllResult{
		Entries: []uctrans.TransferRecoveryEntry{
			{TransferID: tidStream, Result: uctrans.TransferRecoveryResult{TransferID: tidStream, State: stStream, SelectedGen: 1}},
		},
	}, true)
	if v, ok := mZero["omitted_terminal_count"]; !ok || v != float64(0) {
		t.Fatalf("active_only=true 且无省略时期望显式 omitted_terminal_count=0，实际=%+v", mZero)
	}
}
