package transfer_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestStreamTransfer_SingleApprovalHandleLifecycleAndSafetyGuards(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	rig := newTransferRig(t, rigOptions{
		profile:        gate.PolicyProfileStrictAgent,
		approvalThresh: security.RiskModerate,
	})
	defer rig.close()

	dir := mustRemotePath(t, "/uploads")
	requireNoErr(t, rig.remoteFS.MkdirAll(ctx, dir, 0o755), "MkdirAll(/uploads)")

	remoteDest := mustRemotePath(t, "/uploads/multi.bin")
	dest, err := fsm.NewUploadDest(remoteDest)
	requireNoErr(t, err, "NewUploadDest")
	chunks := [][]byte{[]byte("chunk-one-"), []byte("chunk-two-"), []byte("chunk-three")}
	fullPayload := bytes.Join(chunks, nil)
	wantDig := security.DigestBytes(fullPayload)

	startReq := transfer.StartTransferRequest{
		CallBase:       rig.callBase(nil),
		Dest:           dest,
		TotalBytes:     uint64(len(fullPayload)),
		ExpectedDigest: algebraic.Some(wantDig),
	}
	_, chErr := rig.svc.StartTransfer(ctx, startReq)
	if !errors.Is(chErr, gate.ErrApprovalRequired) || !errors.Is(chErr, ports.ErrApprovalChannelUnavailable) {
		t.Fatalf("无 Approver 期望 ErrApprovalRequired+ErrApprovalChannelUnavailable，实际=%v", chErr)
	}
	appr := newTransferApprover(ports.ApprovalDecisionApproved)
	startReq.Approver = appr
	info, err := rig.svc.StartTransfer(ctx, startReq)
	requireNoErr(t, err, "StartTransfer(approved)")
	if appr.PromptCount() != 1 {
		t.Fatalf("StartTransfer 期望恰好触发 1 次审批，实际=%d", appr.PromptCount())
	}

	var off uint64
	for i, chunk := range chunks {
		wRes, wErr := rig.svc.WriteTransferChunk(ctx, transfer.WriteTransferChunkRequest{
			CallBase: rig.callBase(nil),
			Handle:   info.Handle,
			Offset:   off,
			Data:     chunk,
		})
		requireNoErr(t, wErr, "WriteTransferChunk(no extra approval)")
		off += uint64(len(chunk))
		if wRes.NextOffset != off {
			t.Fatalf("chunk %d NextOffset=%d, want %d", i, wRes.NextOffset, off)
		}
	}
	comRes, err := rig.svc.CommitTransfer(ctx, transfer.CommitTransferRequest{
		CallBase: rig.callBase(nil),
		Handle:   info.Handle,
	})
	requireNoErr(t, err, "CommitTransfer(no extra approval)")
	if comRes.State.Kind() != fsm.TransferKindCommitted {
		t.Fatalf("CommitTransfer 期望 Committed，实际=%s", comRes.State.Kind())
	}
	limits, lErr := ports.NewReadLimits(1 << 20)
	requireNoErr(t, lErr, "NewReadLimits")
	var gotBytes []byte
	requireNoErr(t, rig.remoteFS.WithReadFile(ctx, remoteDest, limits, func(r io.Reader, _ int64) error {
		var rErr error
		gotBytes, rErr = io.ReadAll(r)
		return rErr
	}), "WithReadFile")
	if !bytes.Equal(gotBytes, fullPayload) {
		t.Fatalf("提交产物字节失配: got=%q want=%q", gotBytes, fullPayload)
	}

	assertTransferActionAudited(t, rig.auditClust.Entries(), "write_chunk", info.TransferID.String(), "upload", dest.String(), 3)
	assertTransferActionAudited(t, rig.auditClust.Entries(), "commit", info.TransferID.String(), "upload", dest.String(), 1)

	abortDestPath := mustRemotePath(t, "/uploads/abort.bin")
	abortDest, err := fsm.NewUploadDest(abortDestPath)
	requireNoErr(t, err, "NewUploadDest(abort)")
	abortStart := transfer.StartTransferRequest{
		CallBase:   rig.callBase(nil),
		Dest:       abortDest,
		TotalBytes: 8,
	}
	abortStart.Approver = newTransferApprover(ports.ApprovalDecisionApproved)
	abortInfo, err := rig.svc.StartTransfer(ctx, abortStart)
	requireNoErr(t, err, "StartTransfer(abort approved)")
	requireNoErr(t, rig.svc.AbortTransfer(ctx, transfer.AbortTransferRequest{
		CallBase: rig.callBase(nil), Handle: abortInfo.Handle, Reason: "user_cancelled",
	}), "AbortTransfer(no extra approval)")
	assertTransferActionAudited(t, rig.auditClust.Entries(), "abort", abortInfo.TransferID.String(), "upload", abortDest.String(), 1)

	haltDest, err := fsm.NewUploadDest(mustRemotePath(t, "/uploads/halt.bin"))
	requireNoErr(t, err, "NewUploadDest(halt)")
	haltStart := transfer.StartTransferRequest{CallBase: rig.callBase(nil), Dest: haltDest, TotalBytes: 4}
	haltStart.Approver = newTransferApprover(ports.ApprovalDecisionApproved)
	haltInfo, err := rig.svc.StartTransfer(ctx, haltStart)
	requireNoErr(t, err, "StartTransfer(halt approved)")
	rig.gate.Halt("audit_post_write", ports.ErrAuditPostWrite)
	_, err = rig.svc.WriteTransferChunk(ctx, transfer.WriteTransferChunkRequest{
		CallBase: rig.callBase(nil), Handle: haltInfo.Handle, Offset: 0, Data: []byte("abcd"),
	})
	requireErrIs(t, err, gate.ErrGateHalted, "Halt 后 WriteTransferChunk 必须返回 ErrGateHalted")
	_, err = rig.svc.CommitTransfer(ctx, transfer.CommitTransferRequest{
		CallBase: rig.callBase(nil), Handle: haltInfo.Handle,
	})
	requireErrIs(t, err, gate.ErrGateHalted, "Halt 后 CommitTransfer 必须返回 ErrGateHalted")

	assertNodeOverrideDenyBlocksTransferHandleOps(t, ctx)
}

func assertNodeOverrideDenyBlocksTransferHandleOps(t *testing.T, ctx context.Context) {
	t.Helper()
	rig := newTransferRig(t, rigOptions{
		profile:        gate.PolicyProfileStrictAgent,
		approvalThresh: security.RiskModerate,
	})
	defer rig.close()
	requireNoErr(t, rig.remoteFS.MkdirAll(ctx, mustRemotePath(t, "/uploads"), 0o755), "MkdirAll")
	dest, err := fsm.NewUploadDest(mustRemotePath(t, "/uploads/override.bin"))
	requireNoErr(t, err, "NewUploadDest(override)")
	startReq := transfer.StartTransferRequest{CallBase: rig.callBase(nil), Dest: dest, TotalBytes: 4}
	startReq.Approver = newTransferApprover(ports.ApprovalDecisionApproved)
	info, err := rig.svc.StartTransfer(ctx, startReq)
	requireNoErr(t, err, "StartTransfer(allowed node)")

	denyRule, err := security.NewNodeOverrideRuleWithFloor("node-transfer-1", security.RiskSafe, security.DecisionKindDeny)
	requireNoErr(t, err, "NewNodeOverrideRuleWithFloor(deny)")
	denyOV, err := security.NewNodeOverrides(denyRule)
	requireNoErr(t, err, "NewNodeOverrides(deny)")
	denySvc := newTransferServiceWithOverride(t, rig, denyOV)
	_, err = denySvc.WriteTransferChunk(ctx, transfer.WriteTransferChunkRequest{
		CallBase: rig.callBase(nil), Handle: info.Handle, Offset: 0, Data: []byte("abcd"),
	})
	requireErrIs(t, err, gate.ErrAuthorizationDenied, "node_overrides Deny 必须阻断 WriteTransferChunk")
	_, err = denySvc.CommitTransfer(ctx, transfer.CommitTransferRequest{
		CallBase: rig.callBase(nil), Handle: info.Handle,
	})
	requireErrIs(t, err, gate.ErrAuthorizationDenied, "node_overrides Deny 必须阻断 CommitTransfer")

	floorRule, err := security.NewNodeOverrideRuleWithFloor("node-transfer-1", security.RiskSafe, security.DecisionKindNeedApproval)
	requireNoErr(t, err, "NewNodeOverrideRuleWithFloor(floor)")
	floorOV, err := security.NewNodeOverrides(floorRule)
	requireNoErr(t, err, "NewNodeOverrides(floor)")
	floorSvc := newTransferServiceWithOverride(t, rig, floorOV)
	_, err = floorSvc.WriteTransferChunk(ctx, transfer.WriteTransferChunkRequest{
		CallBase: rig.callBase(nil), Handle: info.Handle, Offset: 0, Data: []byte("abcd"),
	})
	if !errors.Is(err, gate.ErrApprovalRequired) || !errors.Is(err, ports.ErrApprovalChannelUnavailable) {
		t.Fatalf("node_overrides NeedApproval(RiskSafe) 必须要求 WriteTransferChunk 审批并无通道失败关闭，实际=%v", err)
	}

	requireNoErr(t, rig.svc.AbortTransfer(ctx, transfer.AbortTransferRequest{
		CallBase: rig.callBase(nil), Handle: info.Handle, Reason: "cleanup",
	}), "AbortTransfer(cleanup)")
}

func newTransferServiceWithOverride(t *testing.T, rig *transferTestRig, ov security.NodeOverrides) *transfer.Service {
	t.Helper()
	pol, err := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{
		ApprovalThreshold: security.RiskModerate,
		NodeOverrides:     algebraic.Some(ov),
	})
	requireNoErr(t, err, "NewGuardrailPolicy(override)")
	g, err := gate.NewGate(gate.GateConfig{
		Profile:   gate.PolicyProfileStrictAgent,
		Policy:    pol,
		AuditSink: rig.auditSink,
		Clock:     rig.clock,
		Entropy:   rig.rng,
		SystemBus: rig.bus,
	})
	requireNoErr(t, err, "NewGate(override)")
	svc, err := transfer.NewService(transfer.ServiceConfig{
		Gate: g, Pool: rig.pool, Clock: rig.clock, Entropy: rig.rng, SystemBus: rig.bus,
		ScopedFS: rig.scopedFS, Journals: rig.journals, DefaultChunkSize: 4096, DefaultConcurrency: 4,
	})
	requireNoErr(t, err, "NewService(override)")
	return svc
}

func assertTransferActionAudited(
	t *testing.T,
	entries []ports.AuditEntry,
	action, transferID, direction, target string,
	wantCount int,
) {
	t.Helper()
	got := 0
	for _, e := range entries {
		if e.Phase() != ports.AuditPhaseFinalized || e.Binding().Tool() != "transfer" || e.Binding().Action() != action {
			continue
		}
		params := e.Binding().Parameters()
		if params["transfer_id"] == transferID && params["direction"] == direction && params["target"] == target {
			got++
		}
	}
	if got != wantCount {
		t.Fatalf("transfer %s 审计条数失配: got=%d want=%d (transfer_id=%s direction=%s target=%s)",
			action, got, wantCount, transferID, direction, target)
	}
}

func TestTransfer_MonotonicRiskFloorBlocksSafeDowngrade(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	rig := newTransferRig(t, rigOptions{
		profile:        gate.PolicyProfileStrictAgent,
		approvalThresh: security.RiskModerate,
	})
	defer rig.close()
	requireNoErr(t, rig.remoteFS.MkdirAll(ctx, mustRemotePath(t, "/uploads"), 0o755), "MkdirAll")

	denyAppr := newTransferApprover(ports.ApprovalDecisionDenied)
	safeBase := rig.callBase(nil)
	safeBase.Risk = algebraic.Some(security.RiskSafe)
	safeBase.Approver = denyAppr

	upDest, err := fsm.NewUploadDest(mustRemotePath(t, "/uploads/floor.bin"))
	requireNoErr(t, err, "NewUploadDest")
	_, err = rig.svc.StartTransfer(ctx, transfer.StartTransferRequest{
		CallBase: safeBase, Dest: upDest, TotalBytes: 4,
	})
	assertApprovalPromptRisk(t, err, denyAppr, security.RiskModerate, "StartTransfer(upload)+RiskSafe")

	tid, err := security.NewOperationIDFrom(rig.rng)
	requireNoErr(t, err, "NewOperationIDFrom")
	_, err = rig.svc.ResumeTransfer(ctx, transfer.ResumeTransferRequest{
		CallBase: safeBase, TransferID: tid,
	})
	assertApprovalPromptRisk(t, err, denyAppr, security.RiskModerate, "ResumeTransfer+RiskSafe")

	_, err = rig.svc.WriteFile(ctx, transfer.WriteFileRequest{
		CallBase: safeBase,
		Path:     mustRemotePath(t, "/uploads/atomic.txt"),
		Content:  []byte("hello"),
	})
	assertApprovalPromptRisk(t, err, denyAppr, security.RiskModerate, "WriteFile+RiskSafe")

	highBase := rig.callBase(nil)
	highBase.Risk = algebraic.Some(security.RiskDangerous)
	highBase.Approver = denyAppr
	_, err = rig.svc.WriteFile(ctx, transfer.WriteFileRequest{
		CallBase: highBase,
		Path:     mustRemotePath(t, "/uploads/atomic.txt"),
		Content:  []byte("hello"),
	})
	assertApprovalPromptRisk(t, err, denyAppr, security.RiskDangerous, "WriteFile+RiskDangerous")
}

func assertApprovalPromptRisk(t *testing.T, err error, appr *sim.SimApprovalPort, wantRisk security.RiskLevel, label string) {
	t.Helper()
	if !errors.Is(err, gate.ErrApprovalRejected) {
		t.Fatalf("%s 期望 gate.ErrApprovalRejected，实际=%v", label, err)
	}
	req := appr.LastRequest()
	if !req.IsValid() {
		t.Fatalf("%s 期望审批通道收到有效 ApprovalPromptRequest", label)
	}
	if req.Envelope().Risk() != wantRisk {
		t.Fatalf("%s 期望有效风险 %s，实际=%s", label, wantRisk, req.Envelope().Risk())
	}
}
