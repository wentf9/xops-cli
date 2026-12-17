package audit_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck"
	"github.com/wentf9/xops-cli/internal/host/audit"
	"go.uber.org/goleak"
)

func TestStrictOperatorPostWriteENOSPCNeverDeadlocksStageDrain(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	_, rootDir := newPrivateAuditRoot(t)
	ent := tck.NewDeterministicEntropy(101)
	procID, _ := ports.NewProcessInstanceIDFrom(ent)
	traceID, _ := security.NewTraceIDFrom(ent)
	opRetained, _ := security.NewOperationIDFrom(ent)

	memFS := newLivenessFaultAuditFS()
	sink, err := audit.NewFileSink(audit.SinkSpec{
		ScopedFS:        memFS,
		RootDir:         rootDir,
		ProcessID:       procID,
		MaxLockLogLines: 4,
	})
	if err != nil {
		t.Fatalf("NewFileSink: %v", err)
	}

	mustTriggerRetainedPostWriteENOSPC(t, ctx, memFS, sink, procID, traceID, opRetained)
	mustRunSequentialAuditCycles(t, ctx, sink, procID, traceID, ent, 20)
	mustRunOverlappingStageBatch(t, ctx, sink, ent, 6)

	if sink.LockTruncations() == 0 {
		t.Fatalf("expected retained-preserving lock compaction truncations > 0, got 0")
	}
	lockKey := "run/" + procID.String() + ".lock"
	if lockSize := memFS.fileLen(lockKey); lockSize > 512 {
		t.Fatalf("lock file grew unbounded despite compaction: len=%d", lockSize)
	}
	if err := sink.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if !memFS.hasFile(lockKey) {
		t.Fatal("expected .lock to be preserved on disk for retained opRetained")
	}
	assertReconciledSingleOp(t, ctx, memFS, rootDir, opRetained)
}

func mustTriggerRetainedPostWriteENOSPC(
	t *testing.T,
	ctx context.Context,
	memFS *livenessFaultAuditFS,
	sink *audit.FileSink,
	procID ports.ProcessInstanceID,
	traceID security.TraceID,
	opRetained security.OperationID,
) {
	t.Helper()
	if err := sink.StageOperation(ctx, opRetained); err != nil {
		t.Fatalf("Stage(opRetained): %v", err)
	}
	if err := sink.Record(ctx, tck.MustAuditEntry(t, procID, traceID, opRetained, ports.AuditPhaseAuthorized, ports.AuditOutcomePending)); err != nil {
		t.Fatalf("Record(Authorized opRetained): %v", err)
	}
	memFS.setFailAppendLine(errors.New("simulated ENOSPC on audit.jsonl"))
	if err := sink.Record(ctx, tck.MustAuditEntry(t, procID, traceID, opRetained, ports.AuditPhaseFinalized, ports.AuditOutcomeSucceeded)); !errors.Is(err, ports.ErrAuditPostWrite) {
		t.Fatalf("Record(Finalized opRetained) = %v, want ErrAuditPostWrite", err)
	}
	memFS.setFailAppendLine(nil)
}

func mustRunSequentialAuditCycles(
	t *testing.T,
	ctx context.Context,
	sink *audit.FileSink,
	procID ports.ProcessInstanceID,
	traceID security.TraceID,
	ent *tck.DeterministicEntropy,
	count int,
) {
	t.Helper()
	for i := range count {
		op, _ := security.NewOperationIDFrom(ent)
		if err := sink.StageOperation(ctx, op); err != nil {
			t.Fatalf("iter %d StageOperation deadlocked or failed: %v", i, err)
		}
		if err := sink.Record(ctx, tck.MustAuditEntry(t, procID, traceID, op, ports.AuditPhaseAuthorized, ports.AuditOutcomePending)); err != nil {
			t.Fatalf("iter %d Record(Auth): %v", i, err)
		}
		if err := sink.Record(ctx, tck.MustAuditEntry(t, procID, traceID, op, ports.AuditPhaseFinalized, ports.AuditOutcomeSucceeded)); err != nil {
			t.Fatalf("iter %d Record(Fin): %v", i, err)
		}
		if err := sink.UnstageOperation(ctx, op); err != nil {
			t.Fatalf("iter %d UnstageOperation: %v", i, err)
		}
	}
}

func mustRunOverlappingStageBatch(t *testing.T, ctx context.Context, sink *audit.FileSink, ent *tck.DeterministicEntropy, count int) {
	t.Helper()
	err := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		for range count {
			op, _ := security.NewOperationIDFrom(ent)
			if gErr := n.Go(func(c context.Context) error {
				if sErr := sink.StageOperation(c, op); sErr != nil {
					return sErr
				}
				return sink.UnstageOperation(c, op)
			}); gErr != nil {
				return gErr
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("overlapping batch with retained op failed: %v", err)
	}
}

func TestDrainCompactPostTruncateFailureNeverLeaksActiveOrDeadlocks(t *testing.T) {
	defer goleak.VerifyNone(t)

	for _, tc := range []struct {
		name     string
		failSync bool
	}{
		{"SeekFailureAfterTruncate", false},
		{"SyncFailureAfterTruncate", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			verifyPostTruncateFailureNoLeak(t, tc.failSync)
		})
	}
}

func verifyPostTruncateFailureNoLeak(t *testing.T, failSync bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	_, rootDir := newPrivateAuditRoot(t)
	ent := tck.NewDeterministicEntropy(111)
	procID, _ := ports.NewProcessInstanceIDFrom(ent)
	op1, _ := security.NewOperationIDFrom(ent)

	memFS := newLivenessFaultAuditFS()
	sink, err := audit.NewFileSink(audit.SinkSpec{
		ScopedFS:        memFS,
		RootDir:         rootDir,
		ProcessID:       procID,
		MaxLockLogLines: 4,
	})
	if err != nil {
		t.Fatalf("NewFileSink: %v", err)
	}
	if err := sink.StageOperation(ctx, op1); err != nil {
		t.Fatalf("Stage(op1): %v", err)
	}
	if failSync {
		memFS.armFailSyncAtCall(1)
	} else {
		memFS.armFailSeekStartAtCall(1)
	}
	if err := sink.UnstageOperation(ctx, op1); !errors.Is(err, ports.ErrAuditWriteFailed) {
		t.Fatalf("Unstage(op1) = %v, want ErrAuditWriteFailed", err)
	}
	lockKey := "run/" + procID.String() + ".lock"
	if gotLen := memFS.fileLen(lockKey); gotLen != 0 {
		t.Fatalf("expected truncated lock len=0, got %d", gotLen)
	}

	mustRunStageUnstageCycles(t, ctx, sink, ent, 10)
	if sink.LockTruncations() != 10 {
		t.Fatalf("expected 10 clean empty truncations (no leaked op1), got %d", sink.LockTruncations())
	}
	if err := sink.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if memFS.hasFile(lockKey) {
		t.Fatal("clean Close after all ops unstaged must remove .lock (op1 must not have leaked)")
	}
}

func mustRunStageUnstageCycles(t *testing.T, ctx context.Context, sink *audit.FileSink, ent *tck.DeterministicEntropy, count int) {
	t.Helper()
	for i := range count {
		op, _ := security.NewOperationIDFrom(ent)
		if err := sink.StageOperation(ctx, op); err != nil {
			t.Fatalf("cycle %d Stage: %v", i, err)
		}
		if err := sink.UnstageOperation(ctx, op); err != nil {
			t.Fatalf("cycle %d Unstage: %v", i, err)
		}
	}
}

func TestRetainedCompactionCrashSafetyAtEveryStep(t *testing.T) {
	defer goleak.VerifyNone(t)

	faultCases := []struct {
		name  string
		setup func(f *livenessFaultAuditFS)
	}{
		{"Step1BackupWriteFail", func(f *livenessFaultAuditFS) { f.armFailWriteAtCall(1) }},
		{"Step1BackupSyncFail", func(f *livenessFaultAuditFS) { f.armFailSyncAtCall(1) }},
		{"Step2OverwriteSeekFail", func(f *livenessFaultAuditFS) { f.armFailSeekStartAtCall(1) }},
		{"Step2OverwritePartialWriteFail", func(f *livenessFaultAuditFS) { f.armFailWriteAtCall(2) }},
		{"Step2OverwriteSyncFail", func(f *livenessFaultAuditFS) { f.armFailSyncAtCall(2) }},
		{"Step3TruncateFail", func(f *livenessFaultAuditFS) { f.armFailTruncateAtCall(1) }},
		{"Step3PostTruncateSeekFail", func(f *livenessFaultAuditFS) { f.armFailSeekStartAtCall(2) }},
		{"Step3PostTruncateSyncFail", func(f *livenessFaultAuditFS) { f.armFailSyncAtCall(3) }},
	}

	for idx, tc := range faultCases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			verifySingleCompactionFaultCase(t, ctx, byte(80+idx), tc.setup)
		})
	}
}

func TestUnstageWriteFailureRetainsWithoutDrainDeadlock(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	_, rootDir := newPrivateAuditRoot(t)
	ent := tck.NewDeterministicEntropy(121)
	procID, _ := ports.NewProcessInstanceIDFrom(ent)
	traceID, _ := security.NewTraceIDFrom(ent)
	opStuck, _ := security.NewOperationIDFrom(ent)

	memFS := newLivenessFaultAuditFS()
	sink, err := audit.NewFileSink(audit.SinkSpec{
		ScopedFS:        memFS,
		RootDir:         rootDir,
		ProcessID:       procID,
		MaxLockLogLines: 4,
	})
	if err != nil {
		t.Fatalf("NewFileSink: %v", err)
	}
	if err := sink.StageOperation(ctx, opStuck); err != nil {
		t.Fatalf("Stage(opStuck): %v", err)
	}
	if err := sink.Record(ctx, tck.MustAuditEntry(t, procID, traceID, opStuck, ports.AuditPhaseAuthorized, ports.AuditOutcomePending)); err != nil {
		t.Fatalf("Record(Auth opStuck): %v", err)
	}
	memFS.armFailWriteAtCall(1)
	if err := sink.UnstageOperation(ctx, opStuck); !errors.Is(err, ports.ErrAuditWriteFailed) {
		t.Fatalf("Unstage(opStuck) = %v, want ErrAuditWriteFailed", err)
	}

	// Run 10 more ops beyond MaxLockLogLines=4; must compact preserving opStuck and never deadlock.
	for i := range 10 {
		op, _ := security.NewOperationIDFrom(ent)
		if err := sink.StageOperation(ctx, op); err != nil {
			t.Fatalf("cycle %d Stage: %v", i, err)
		}
		if err := sink.UnstageOperation(ctx, op); err != nil {
			t.Fatalf("cycle %d Unstage: %v", i, err)
		}
	}
	if err := sink.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	rec, err := audit.NewFileReconciler(audit.ReconcilerSpec{ScopedFS: memFS, RootDir: rootDir})
	if err != nil {
		t.Fatalf("NewFileReconciler: %v", err)
	}
	rep, err := rec.ReconcileCrashedAudits(ctx, tck.BaseTime().Add(time.Minute))
	if err != nil {
		t.Fatalf("ReconcileCrashedAudits: %v", err)
	}
	if rep.DeadLocksClaimed() != 1 || len(rep.AbortedOperations()) != 1 || !rep.AbortedOperations()[0].Equal(opStuck) {
		t.Fatalf("expected opStuck reconciled, got dead=%d aborted=%v", rep.DeadLocksClaimed(), rep.AbortedOperations())
	}
}

func verifySingleCompactionFaultCase(t *testing.T, ctx context.Context, seed byte, setup func(*livenessFaultAuditFS)) {
	t.Helper()
	_, rootDir := newPrivateAuditRoot(t)
	ent := tck.NewDeterministicEntropy(seed)
	procID, _ := ports.NewProcessInstanceIDFrom(ent)
	traceID, _ := security.NewTraceIDFrom(ent)
	opDone1, _ := security.NewOperationIDFrom(ent)
	opRetained, _ := security.NewOperationIDFrom(ent)
	opDone2, _ := security.NewOperationIDFrom(ent)
	opNext, _ := security.NewOperationIDFrom(ent)

	memFS := newLivenessFaultAuditFS()
	sink, err := audit.NewFileSink(audit.SinkSpec{
		ScopedFS:        memFS,
		RootDir:         rootDir,
		ProcessID:       procID,
		MaxLockLogLines: 5,
	})
	if err != nil {
		t.Fatalf("NewFileSink: %v", err)
	}
	// Line 1: +opDone1, Line 2: +opRetained, Line 3: -opDone1 (appendedLines=3)
	if err := sink.StageOperation(ctx, opDone1); err != nil {
		t.Fatal(err)
	}
	if err := sink.StageOperation(ctx, opRetained); err != nil {
		t.Fatal(err)
	}
	if err := sink.Record(ctx, tck.MustAuditEntry(t, procID, traceID, opRetained, ports.AuditPhaseAuthorized, ports.AuditOutcomePending)); err != nil {
		t.Fatal(err)
	}
	if err := sink.UnstageOperation(ctx, opDone1); err != nil {
		t.Fatal(err)
	}
	// Line 4: +opDone2, then opRetained fails Finalized (moves to retained), then opDone2 fails?
	// No: Stage(opDone2) -> line 4; fail Finalized(opRetained) -> active={opDone2}, retained={opRetained};
	// Unstage(opDone2) -> line 5 == MaxLockLogLines, active=0 -> triggers compaction!
	// Even cleaner: Stage(opDone2) (line 4), Unstage(opDone2) (line 5) BEFORE opRetained fails Finalized:
	// while opRetained is still active, Unstage(opDone2) leaves len(active)=1, so NO compaction yet!
	if err := sink.StageOperation(ctx, opDone2); err != nil {
		t.Fatal(err)
	}
	if err := sink.UnstageOperation(ctx, opDone2); err != nil {
		t.Fatal(err)
	}
	// Now appendedLines == 5 >= MaxLockLogLines, active == {opRetained}, retained == {}.
	// Fail Finalized(opRetained): moves opRetained to retained -> active == {}, appendedLines == 5!
	memFS.setFailAppendLine(errors.New("simulated ENOSPC"))
	if err := sink.Record(ctx, tck.MustAuditEntry(t, procID, traceID, opRetained, ports.AuditPhaseFinalized, ports.AuditOutcomeSucceeded)); !errors.Is(err, ports.ErrAuditPostWrite) {
		t.Fatalf("Record(Finalized) = %v, want ErrAuditPostWrite", err)
	}
	memFS.setFailAppendLine(nil)

	// Arm exact compaction-step fault and call StageOperation(opNext), which enters compactLockWithRetained!
	memFS.resetCallCounters()
	setup(memFS)
	if err := sink.StageOperation(ctx, opNext); !errors.Is(err, ports.ErrAuditWriteFailed) {
		t.Fatalf("StageOperation(opNext) during compaction fault = %v, want ErrAuditWriteFailed", err)
	}

	// Simulate immediate crash/dirty Close right after the mid-compaction fault!
	memFS.clearFaults()
	if err := sink.Close(); err != nil {
		t.Fatalf("Close after mid-compaction fault: %v", err)
	}

	// Reconciler MUST still recover opRetained (ZERO lost orphans, ZERO resurrected opDone1/opDone2)!
	rec, err := audit.NewFileReconciler(audit.ReconcilerSpec{ScopedFS: memFS, RootDir: rootDir})
	if err != nil {
		t.Fatalf("NewFileReconciler: %v", err)
	}
	rep, err := rec.ReconcileCrashedAudits(ctx, tck.BaseTime().Add(time.Minute))
	if err != nil {
		t.Fatalf("ReconcileCrashedAudits: %v", err)
	}
	if rep.DeadLocksClaimed() != 1 || len(rep.AbortedOperations()) != 1 || !rep.AbortedOperations()[0].Equal(opRetained) {
		t.Fatalf("mid-compaction crash lost or corrupted retained op: dead=%d aborted=%v want=[%s]",
			rep.DeadLocksClaimed(), rep.AbortedOperations(), opRetained)
	}
}

func TestReconcilerRemoveLockFailurePreservesAbortedReport(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	_, rootDir := newPrivateAuditRoot(t)
	ent := tck.NewDeterministicEntropy(133)
	procID, _ := ports.NewProcessInstanceIDFrom(ent)
	traceID, _ := security.NewTraceIDFrom(ent)
	opID, _ := security.NewOperationIDFrom(ent)

	memFS := newLivenessFaultAuditFS()
	sink, err := audit.NewFileSink(audit.SinkSpec{
		ScopedFS:  memFS,
		RootDir:   rootDir,
		ProcessID: procID,
	})
	if err != nil {
		t.Fatalf("NewFileSink: %v", err)
	}
	if err := sink.StageOperation(ctx, opID); err != nil {
		t.Fatalf("Stage: %v", err)
	}
	if err := sink.Record(ctx, tck.MustAuditEntry(t, procID, traceID, opID, ports.AuditPhaseAuthorized, ports.AuditOutcomePending)); err != nil {
		t.Fatalf("Record(Auth): %v", err)
	}
	if err := sink.Close(); err != nil {
		t.Fatalf("dirty Close: %v", err)
	}

	rec, err := audit.NewFileReconciler(audit.ReconcilerSpec{ScopedFS: memFS, RootDir: rootDir})
	if err != nil {
		t.Fatalf("NewFileReconciler: %v", err)
	}

	memFS.setFailRemove(ports.ErrPermissionDenied)
	rep1, err1 := rec.ReconcileCrashedAudits(ctx, tck.BaseTime().Add(time.Minute))
	if !errors.Is(err1, ports.ErrPermissionDenied) {
		t.Fatalf("first Reconcile err = %v, want ErrPermissionDenied", err1)
	}
	if !rep1.IsValid() || rep1.DeadLocksClaimed() != 1 || !slices.ContainsFunc(rep1.AbortedOperations(), opID.Equal) {
		t.Fatalf("RemoveLockedFileSafely failure must preserve reconciled aborted report: valid=%v dead=%d aborted=%v want=[%s]",
			rep1.IsValid(), rep1.DeadLocksClaimed(), rep1.AbortedOperations(), opID)
	}

	// Retry once unlink permission recovers: lock is removed idempotently with 0 duplicate aborts.
	memFS.setFailRemove(nil)
	rep2, err2 := rec.ReconcileCrashedAudits(ctx, tck.BaseTime().Add(2*time.Minute))
	if err2 != nil {
		t.Fatalf("retry Reconcile err = %v", err2)
	}
	if rep2.DeadLocksClaimed() != 1 || len(rep2.AbortedOperations()) != 0 {
		t.Fatalf("retry Reconcile mismatch: dead=%d aborted=%v", rep2.DeadLocksClaimed(), rep2.AbortedOperations())
	}
}

func TestRetainOperationUnblocksCompactionDrainAndReconciles(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	_, rootDir := newPrivateAuditRoot(t)
	ent := tck.NewDeterministicEntropy(141)
	procID, _ := ports.NewProcessInstanceIDFrom(ent)
	traceID, _ := security.NewTraceIDFrom(ent)
	opBuildFail, _ := security.NewOperationIDFrom(ent)
	opNext, _ := security.NewOperationIDFrom(ent)

	memFS := newLivenessFaultAuditFS()
	sink, err := audit.NewFileSink(audit.SinkSpec{
		ScopedFS:        memFS,
		RootDir:         rootDir,
		ProcessID:       procID,
		MaxLockLogLines: 1,
	})
	if err != nil {
		t.Fatalf("NewFileSink: %v", err)
	}
	if err := sink.StageOperation(ctx, opBuildFail); err != nil {
		t.Fatalf("Stage(opBuildFail): %v", err)
	}
	if err := sink.Record(ctx, tck.MustAuditEntry(t, procID, traceID, opBuildFail, ports.AuditPhaseAuthorized, ports.AuditOutcomePending)); err != nil {
		t.Fatalf("Record(Auth): %v", err)
	}

	nextEntered := make(chan struct{})
	nextDone := make(chan error, 1)
	err = conc.RunWait(ctx, func(runCtx context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(c context.Context) error {
			close(nextEntered)
			nextDone <- sink.StageOperation(c, opNext)
			return nil
		}); gErr != nil {
			return gErr
		}
		<-nextEntered
		time.Sleep(10 * time.Millisecond)
		// Simulate finalizeAudit buildErr != nil calling RetainOperation instead of leaving op in active.
		sink.RetainOperation(opBuildFail)
		if sErr := <-nextDone; sErr != nil {
			return sErr
		}
		return sink.UnstageOperation(runCtx, opNext)
	})
	if err != nil {
		t.Fatalf("RetainOperation must unblock compaction drain without deadlock: %v", err)
	}
	if err := sink.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	assertReconciledSingleOp(t, ctx, memFS, rootDir, opBuildFail)
}

func TestDirtyCloseRunsHookBeforeReleasingProcessLock(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	// Clean close must NOT trigger dirty-close hook.
	_, cleanRoot := newPrivateAuditRoot(t)
	fsPort := osfs.NewScopedRootFS()
	ent := tck.NewDeterministicEntropy(145)
	cleanPID, _ := ports.NewProcessInstanceIDFrom(ent)
	cleanSink, err := audit.NewFileSink(audit.SinkSpec{ScopedFS: fsPort, RootDir: cleanRoot, ProcessID: cleanPID})
	if err != nil {
		t.Fatalf("NewFileSink(clean): %v", err)
	}
	var cleanHookFired atomic.Bool
	cleanSink.RegisterBeforeDirtyClose(func() { cleanHookFired.Store(true) })
	if err := cleanSink.Close(); err != nil {
		t.Fatalf("Close(clean): %v", err)
	}
	if cleanHookFired.Load() {
		t.Fatal("clean Close must not fire dirty-close hook")
	}

	// Dirty close with active op MUST invoke hook synchronously BEFORE releasing .lock flock.
	_, dirtyRoot := newPrivateAuditRoot(t)
	dirtyPID, _ := ports.NewProcessInstanceIDFrom(ent)
	traceID, _ := security.NewTraceIDFrom(ent)
	opActive, _ := security.NewOperationIDFrom(ent)
	dirtySink, err := audit.NewFileSink(audit.SinkSpec{ScopedFS: fsPort, RootDir: dirtyRoot, ProcessID: dirtyPID})
	if err != nil {
		t.Fatalf("NewFileSink(dirty): %v", err)
	}
	rec, err := audit.NewFileReconciler(audit.ReconcilerSpec{ScopedFS: fsPort, RootDir: dirtyRoot})
	if err != nil {
		t.Fatalf("NewFileReconciler: %v", err)
	}
	var hookSawLockHeld atomic.Bool
	dirtySink.RegisterBeforeDirtyClose(func() {
		rep, rErr := rec.ReconcileCrashedAudits(ctx, tck.BaseTime().Add(30*time.Second))
		if rErr == nil && rep.LiveLocksSkipped() == 1 && rep.DeadLocksClaimed() == 0 {
			hookSawLockHeld.Store(true)
		}
	})
	if err := dirtySink.StageOperation(ctx, opActive); err != nil {
		t.Fatalf("Stage: %v", err)
	}
	if err := dirtySink.Record(ctx, tck.MustAuditEntry(t, dirtyPID, traceID, opActive, ports.AuditPhaseAuthorized, ports.AuditOutcomePending)); err != nil {
		t.Fatalf("Record(Auth): %v", err)
	}
	if err := dirtySink.Close(); err != nil {
		t.Fatalf("Close(dirty): %v", err)
	}
	if !hookSawLockHeld.Load() {
		t.Fatal("dirty-close hook must run while process .lock flock is still exclusively held")
	}
	rep, err := rec.ReconcileCrashedAudits(ctx, tck.BaseTime().Add(time.Minute))
	if err != nil || rep.DeadLocksClaimed() != 1 || len(rep.AbortedOperations()) != 1 || !rep.AbortedOperations()[0].Equal(opActive) {
		t.Fatalf("post-dirty-close reconcile mismatch: rep=%v err=%v", rep, err)
	}
}

func TestDrainAndCloseWaitsForActiveOpsAndTimeoutFallsBackToDirtyHook(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	fsPort := osfs.NewScopedRootFS()
	ent := tck.NewDeterministicEntropy(149)
	t.Run("CleanDrain", func(t *testing.T) {
		verifyDrainAndCloseClean(t, ctx, fsPort, ent)
	})
	t.Run("TimeoutFallbackToDirtyHook", func(t *testing.T) {
		verifyDrainAndCloseTimeout(t, ctx, fsPort, ent)
	})
	t.Run("CloseHookPanicReleasesLockAndRunsRemainingHooks", func(t *testing.T) {
		verifyCloseHookPanicReleasesLock(t, ctx, fsPort, ent)
	})
	t.Run("DrainAndCloseHonorsCtxWhileWaitingOnSlowClose", func(t *testing.T) {
		verifyDrainAndCloseHonorsCtxOnSlowClose(t, ctx, fsPort, ent)
	})
	t.Run("ConcurrentDrainAndCloseReportsForcedDirtyClose", func(t *testing.T) {
		verifyConcurrentDrainAndCloseReportsDirty(t, ctx, fsPort, ent)
	})
}

func verifyCloseHookPanicReleasesLock(t *testing.T, ctx context.Context, fsPort ports.ScopedRootFS, ent *tck.DeterministicEntropy) {
	t.Helper()
	_, rootDir := newPrivateAuditRoot(t)
	pid, _ := ports.NewProcessInstanceIDFrom(ent)
	opStuck, _ := security.NewOperationIDFrom(ent)
	sink, err := audit.NewFileSink(audit.SinkSpec{ScopedFS: fsPort, RootDir: rootDir, ProcessID: pid})
	if err != nil {
		t.Fatalf("NewFileSink: %v", err)
	}
	if err := sink.StageOperation(ctx, opStuck); err != nil {
		t.Fatalf("Stage: %v", err)
	}
	var secondHookRan atomic.Bool
	sink.RegisterBeforeDirtyClose(func() { panic("boom-dirty-hook") })
	sink.RegisterBeforeDirtyClose(func() { secondHookRan.Store(true) })

	var recovered any
	func() {
		defer func() { recovered = recover() }()
		_ = sink.Close()
	}()
	if recovered != "boom-dirty-hook" {
		t.Fatalf("expected hook panic to propagate, got %v", recovered)
	}
	if !secondHookRan.Load() {
		t.Fatal("remaining dirty-close hook must still run after earlier hook panic")
	}
	// Concurrent/subsequent Close must not deadlock, and the exclusive lock must be released.
	if err := sink.Close(); err != nil {
		t.Fatalf("second Close after panicking hook = %v, want nil", err)
	}
	rec, err := audit.NewFileReconciler(audit.ReconcilerSpec{ScopedFS: fsPort, RootDir: rootDir})
	if err != nil {
		t.Fatalf("NewFileReconciler: %v", err)
	}
	rep, err := rec.ReconcileCrashedAudits(ctx, tck.BaseTime().Add(time.Minute))
	if err != nil || rep.DeadLocksClaimed() != 1 {
		t.Fatalf("expected released dead lock after panicking hook, got rep=%+v err=%v", rep, err)
	}
}

func verifyDrainAndCloseHonorsCtxOnSlowClose(t *testing.T, ctx context.Context, fsPort ports.ScopedRootFS, ent *tck.DeterministicEntropy) {
	t.Helper()
	_, rootDir := newPrivateAuditRoot(t)
	pid, _ := ports.NewProcessInstanceIDFrom(ent)
	opStuck, _ := security.NewOperationIDFrom(ent)
	sink, err := audit.NewFileSink(audit.SinkSpec{ScopedFS: fsPort, RootDir: rootDir, ProcessID: pid})
	if err != nil {
		t.Fatalf("NewFileSink: %v", err)
	}
	if err := sink.StageOperation(ctx, opStuck); err != nil {
		t.Fatalf("Stage: %v", err)
	}
	hookEntered := make(chan struct{})
	releaseHook := make(chan struct{})
	sink.RegisterBeforeDirtyClose(func() {
		close(hookEntered)
		<-releaseHook
	})
	n, err := conc.NewNursery(ctx)
	if err != nil {
		t.Fatalf("NewNursery: %v", err)
	}
	if err := n.Go(func(context.Context) error { return sink.Close() }); err != nil {
		t.Fatalf("Nursery.Go: %v", err)
	}
	<-hookEntered
	shortCtx, shortCancel := context.WithTimeout(ctx, 20*time.Millisecond)
	defer shortCancel()
	if err := sink.DrainAndClose(shortCtx); !errors.Is(err, context.DeadlineExceeded) {
		close(releaseHook)
		_ = n.Wait()
		t.Fatalf("DrainAndClose while winning Close blocked in hook = %v, want DeadlineExceeded", err)
	}
	close(releaseHook)
	if err := n.Wait(); err != nil {
		t.Fatalf("winning Close: %v", err)
	}
}

func verifyConcurrentDrainAndCloseReportsDirty(t *testing.T, ctx context.Context, fsPort ports.ScopedRootFS, ent *tck.DeterministicEntropy) {
	t.Helper()
	_, rootDir := newPrivateAuditRoot(t)
	pid, _ := ports.NewProcessInstanceIDFrom(ent)
	opStuck, _ := security.NewOperationIDFrom(ent)
	opProbe, _ := security.NewOperationIDFrom(ent)
	sink, err := audit.NewFileSink(audit.SinkSpec{ScopedFS: fsPort, RootDir: rootDir, ProcessID: pid})
	if err != nil {
		t.Fatalf("NewFileSink: %v", err)
	}
	if err := sink.StageOperation(ctx, opStuck); err != nil {
		t.Fatalf("Stage: %v", err)
	}
	longErrCh := make(chan error, 1)
	n, err := conc.NewNursery(ctx)
	if err != nil {
		t.Fatalf("NewNursery: %v", err)
	}
	if err := n.Go(func(c context.Context) error {
		longErrCh <- sink.DrainAndClose(c)
		return nil
	}); err != nil {
		t.Fatalf("Nursery.Go: %v", err)
	}
	if err := waitUntilStageClosed(ctx, sink, opProbe); err != nil {
		_ = sink.Close()
		_ = n.Wait()
		t.Fatalf("waitUntilStageClosed: %v", err)
	}
	shortCtx, shortCancel := context.WithTimeout(ctx, 15*time.Millisecond)
	defer shortCancel()
	if err := sink.DrainAndClose(shortCtx); !errors.Is(err, context.DeadlineExceeded) {
		_ = n.Wait()
		t.Fatalf("short DrainAndClose = %v, want DeadlineExceeded", err)
	}
	if err := n.Wait(); err != nil {
		t.Fatalf("Nursery.Wait: %v", err)
	}
	if err := <-longErrCh; !errors.Is(err, ports.ErrClosed) {
		t.Fatalf("concurrent DrainAndClose must report forced dirty close (ErrClosed), got %v", err)
	}
	// Second DrainAndClose on a dirty-closed sink also reports ErrClosed rather than nil.
	if err := sink.DrainAndClose(ctx); !errors.Is(err, ports.ErrClosed) {
		t.Fatalf("subsequent DrainAndClose on dirty-closed sink = %v, want ErrClosed", err)
	}
}

func verifyDrainAndCloseClean(t *testing.T, ctx context.Context, fsPort ports.ScopedRootFS, ent *tck.DeterministicEntropy) {
	t.Helper()
	_, rootDir := newPrivateAuditRoot(t)
	pid, _ := ports.NewProcessInstanceIDFrom(ent)
	tid, _ := security.NewTraceIDFrom(ent)
	op1, _ := security.NewOperationIDFrom(ent)
	op2, _ := security.NewOperationIDFrom(ent)
	sink, err := audit.NewFileSink(audit.SinkSpec{ScopedFS: fsPort, RootDir: rootDir, ProcessID: pid})
	if err != nil {
		t.Fatalf("NewFileSink: %v", err)
	}
	var hookFired atomic.Bool
	sink.RegisterBeforeDirtyClose(func() { hookFired.Store(true) })
	if err := sink.StageOperation(ctx, op1); err != nil {
		t.Fatalf("Stage(op1): %v", err)
	}
	if err := sink.Record(ctx, tck.MustAuditEntry(t, pid, tid, op1, ports.AuditPhaseAuthorized, ports.AuditOutcomePending)); err != nil {
		t.Fatalf("Record(Auth op1): %v", err)
	}
	rec, err := audit.NewFileReconciler(audit.ReconcilerSpec{ScopedFS: fsPort, RootDir: rootDir})
	if err != nil {
		t.Fatalf("NewFileReconciler: %v", err)
	}
	if err := runCleanDrainConcurrency(ctx, sink, rec, pid, tid, op1, op2); err != nil {
		t.Fatalf("DrainAndClose(clean): %v", err)
	}
	if hookFired.Load() {
		t.Fatal("clean DrainAndClose must not fire dirty-close hook")
	}
}

func runCleanDrainConcurrency(
	ctx context.Context,
	sink *audit.FileSink,
	rec *audit.FileReconciler,
	pid ports.ProcessInstanceID,
	tid security.TraceID,
	op1, op2 security.OperationID,
) error {
	drainDone := make(chan error, 1)
	return conc.RunWait(ctx, func(runCtx context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(c context.Context) error {
			drainDone <- sink.DrainAndClose(c)
			return nil
		}); gErr != nil {
			return gErr
		}
		if wErr := waitUntilStageClosed(runCtx, sink, op2); wErr != nil {
			return wErr
		}
		repLive, rErr := rec.ReconcileCrashedAudits(runCtx, tck.BaseTime().Add(20*time.Second))
		if rErr != nil || repLive.LiveLocksSkipped() != 1 || repLive.DeadLocksClaimed() != 0 {
			return errors.New("expected live lock held during DrainAndClose wait")
		}
		fin, fErr := ports.NewAuditEntry(ports.AuditEntrySpec{
			ProcessID:   pid,
			TraceID:     tid,
			OperationID: op1,
			Phase:       ports.AuditPhaseFinalized,
			Outcome:     ports.AuditOutcomeSucceeded,
			Risk:        security.RiskSafe,
			Decision:    security.DecisionKindAllow,
			Binding:     mustTestBinding(),
			Timestamp:   tck.BaseTime().Add(25 * time.Second),
			Reason:      "done",
		})
		if fErr != nil {
			return fErr
		}
		if rErr := sink.Record(runCtx, fin); rErr != nil {
			return rErr
		}
		if uErr := sink.UnstageOperation(runCtx, op1); uErr != nil {
			return uErr
		}
		return <-drainDone
	})
}

func waitUntilStageClosed(ctx context.Context, sink *audit.FileSink, probeOp security.OperationID) error {
	for {
		sErr := sink.StageOperation(ctx, probeOp)
		if errors.Is(sErr, ports.ErrClosed) {
			return nil
		}
		if sErr == nil {
			if uErr := sink.UnstageOperation(ctx, probeOp); uErr != nil {
				return uErr
			}
		} else {
			return sErr
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func mustTestBinding() security.OperationBinding {
	b, _ := security.NewOperationBinding(security.OperationBindingSpec{
		Capability: security.CapabilityInspect,
		Tool:       "nodes",
		Action:     "list",
		NodeID:     "web-01",
	})
	return b
}

func verifyDrainAndCloseTimeout(t *testing.T, ctx context.Context, fsPort ports.ScopedRootFS, ent *tck.DeterministicEntropy) {
	t.Helper()
	_, rootDir := newPrivateAuditRoot(t)
	pid, _ := ports.NewProcessInstanceIDFrom(ent)
	opStuck, _ := security.NewOperationIDFrom(ent)
	sink, err := audit.NewFileSink(audit.SinkSpec{ScopedFS: fsPort, RootDir: rootDir, ProcessID: pid})
	if err != nil {
		t.Fatalf("NewFileSink: %v", err)
	}
	var hookFired atomic.Bool
	sink.RegisterBeforeDirtyClose(func() { hookFired.Store(true) })
	if err := sink.StageOperation(ctx, opStuck); err != nil {
		t.Fatalf("Stage(opStuck): %v", err)
	}
	shortCtx, shortCancel := context.WithTimeout(ctx, 15*time.Millisecond)
	defer shortCancel()
	if err := sink.DrainAndClose(shortCtx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("DrainAndClose(timeout) = %v, want DeadlineExceeded", err)
	}
	if !hookFired.Load() {
		t.Fatal("DrainAndClose timeout fallback must fire dirty-close hook before releasing lock")
	}
}

type livenessFaultAuditFS struct {
	mu                 sync.Mutex
	files              map[string][]byte
	failAppendLineErr  error
	failRemoveErr      error
	writeCalls         int
	syncCalls          int
	seekStartCalls     int
	truncateCalls      int
	failWriteAtCall    int
	failSyncAtCall     int
	failSeekStartCall  int
	failTruncateAtCall int
}

func newLivenessFaultAuditFS() *livenessFaultAuditFS {
	return &livenessFaultAuditFS{files: make(map[string][]byte)}
}

func (f *livenessFaultAuditFS) resetCallCounters() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.writeCalls = 0
	f.syncCalls = 0
	f.seekStartCalls = 0
	f.truncateCalls = 0
}

func (f *livenessFaultAuditFS) clearFaults() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failAppendLineErr = nil
	f.failRemoveErr = nil
	f.failWriteAtCall = 0
	f.failSyncAtCall = 0
	f.failSeekStartCall = 0
	f.failTruncateAtCall = 0
}

func (f *livenessFaultAuditFS) setFailAppendLine(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failAppendLineErr = err
}

func (f *livenessFaultAuditFS) setFailRemove(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failRemoveErr = err
}

func (f *livenessFaultAuditFS) armFailWriteAtCall(n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.writeCalls = 0
	f.failWriteAtCall = n
}

func (f *livenessFaultAuditFS) armFailSyncAtCall(n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.syncCalls = 0
	f.failSyncAtCall = n
}

func (f *livenessFaultAuditFS) armFailSeekStartAtCall(n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.seekStartCalls = 0
	f.failSeekStartCall = n
}

func (f *livenessFaultAuditFS) armFailTruncateAtCall(n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.truncateCalls = 0
	f.failTruncateAtCall = n
}

func (f *livenessFaultAuditFS) fileLen(key string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.files[key])
}

func (f *livenessFaultAuditFS) hasFile(key string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.files[key]
	return ok
}

func (f *livenessFaultAuditFS) EnsureRoot(pathalg.LocalDir, fs.FileMode) error { return nil }

//xops:syncclosure
//xops:borrowed
func (f *livenessFaultAuditFS) WithRoot(_ pathalg.LocalDir, fn func(root ports.RootHandle) error) error {
	return fn(&livenessFaultRoot{fs: f})
}

type livenessFaultRoot struct{ fs *livenessFaultAuditFS }

func (r *livenessFaultRoot) ReadAllBounded(dest pathalg.LocalRootedDest, _ ports.ReadLimits) ([]byte, error) {
	r.fs.mu.Lock()
	defer r.fs.mu.Unlock()
	b, ok := r.fs.files[dest.String()]
	if !ok {
		return nil, ports.ErrNotFound
	}
	return bytes.Clone(b), nil
}

//xops:syncclosure
//xops:borrowed
func (r *livenessFaultRoot) WithReadRegular(pathalg.LocalRootedDest, ports.ReadLimits, func(ports.BoundedReadHandle, int64) error) error {
	return ports.ErrUnsupported
}

//xops:syncclosure
//xops:borrowed
func (r *livenessFaultRoot) CreateExclusive(pathalg.LocalRootedDest, fs.FileMode, func(io.Writer) error) error {
	return ports.ErrUnsupported
}

//xops:syncclosure
//xops:borrowed
func (r *livenessFaultRoot) AtomicReplace(pathalg.LocalRootedDest, fs.FileMode, func(io.Writer) error) error {
	return ports.ErrUnsupported
}

func (r *livenessFaultRoot) WriteChunk(pathalg.LocalRootedDest, int64, io.Reader, int64, fs.FileMode) (int64, error) {
	return 0, ports.ErrUnsupported
}

func (r *livenessFaultRoot) Rename(pathalg.LocalRootedDest, pathalg.LocalRootedDest) error {
	return ports.ErrUnsupported
}

func (r *livenessFaultRoot) openLockedFile(dest pathalg.LocalRootedDest, create bool) (*livenessFaultLockedFile, bool, error) {
	r.fs.mu.Lock()
	defer r.fs.mu.Unlock()
	key := dest.String()
	if _, ok := r.fs.files[key]; !ok {
		if !create {
			return nil, false, ports.ErrNotFound
		}
		r.fs.files[key] = nil
	}
	return &livenessFaultLockedFile{fs: r.fs, key: key}, true, nil
}

//xops:syncclosure
//xops:borrowed
func (r *livenessFaultRoot) WithLockedFile(_ context.Context, dest pathalg.LocalRootedDest, _ ports.LockMode, create bool, _ fs.FileMode, fn func(ports.LockedFile) error) error {
	lf, _, err := r.openLockedFile(dest, create)
	if err != nil {
		return err
	}
	return fn(lf)
}

//xops:syncclosure
//xops:borrowed
func (r *livenessFaultRoot) TryWithLockedFile(dest pathalg.LocalRootedDest, _ ports.LockMode, create bool, _ fs.FileMode, fn func(ports.LockedFile) error) (bool, error) {
	lf, ok, err := r.openLockedFile(dest, create)
	if err != nil {
		return ok, err
	}
	return true, fn(lf)
}

func (r *livenessFaultRoot) AppendLine(dest pathalg.LocalRootedDest, _ fs.FileMode, line []byte) error {
	r.fs.mu.Lock()
	defer r.fs.mu.Unlock()
	if r.fs.failAppendLineErr != nil {
		return r.fs.failAppendLineErr
	}
	r.fs.files[dest.String()] = append(append(r.fs.files[dest.String()], line...), '\n')
	return nil
}

func (r *livenessFaultRoot) Stat(dest pathalg.LocalRootedDest) (ports.LocalFileInfo, error) {
	return r.Lstat(dest)
}

func (r *livenessFaultRoot) Lstat(dest pathalg.LocalRootedDest) (ports.LocalFileInfo, error) {
	r.fs.mu.Lock()
	defer r.fs.mu.Unlock()
	key := dest.String()
	if b, ok := r.fs.files[key]; ok {
		return ports.NewLocalFileInfo(ports.LocalFileInfoSpec{Name: dest.Base(), Size: int64(len(b)), Mode: 0o600})
	}
	prefix := key + "/"
	for k := range r.fs.files {
		if strings.HasPrefix(k, prefix) {
			return ports.NewLocalFileInfo(ports.LocalFileInfoSpec{Name: dest.Base(), Mode: fs.ModeDir | 0o700})
		}
	}
	var zero ports.LocalFileInfo
	return zero, ports.ErrNotFound
}

func (r *livenessFaultRoot) ReadDir(dir algebraic.Option[pathalg.LocalRootedDest]) ([]ports.LocalDirEntry, error) {
	r.fs.mu.Lock()
	defer r.fs.mu.Unlock()
	prefix := ""
	if d, ok := dir.Get(); ok {
		prefix = d.String() + "/"
	}
	var out []ports.LocalDirEntry
	for k, b := range r.fs.files {
		if rest, ok := strings.CutPrefix(k, prefix); ok && rest != "" && !strings.Contains(rest, "/") {
			e, err := ports.NewLocalDirEntry(rest, 0o600, int64(len(b)), time.Time{})
			if err == nil {
				out = append(out, e)
			}
		}
	}
	return out, nil
}

func (r *livenessFaultRoot) MkdirAll(pathalg.LocalRootedDest, fs.FileMode) error { return nil }
func (r *livenessFaultRoot) CreateSymlink(pathalg.LocalRootedDest, string) error {
	return ports.ErrUnsupported
}
func (r *livenessFaultRoot) Chtimes(pathalg.LocalRootedDest, time.Time, time.Time) error {
	return ports.ErrUnsupported
}

func (r *livenessFaultRoot) Remove(dest pathalg.LocalRootedDest) error {
	r.fs.mu.Lock()
	defer r.fs.mu.Unlock()
	if r.fs.failRemoveErr != nil {
		return r.fs.failRemoveErr
	}
	if _, ok := r.fs.files[dest.String()]; !ok {
		return ports.ErrNotFound
	}
	delete(r.fs.files, dest.String())
	return nil
}

type livenessFaultLockedFile struct {
	fs     *livenessFaultAuditFS
	key    string
	offset int64
}

func (f *livenessFaultLockedFile) Read(p []byte) (int, error) {
	f.fs.mu.Lock()
	defer f.fs.mu.Unlock()
	b := f.fs.files[f.key]
	if f.offset >= int64(len(b)) {
		return 0, io.EOF
	}
	n := copy(p, b[f.offset:])
	f.offset += int64(n)
	return n, nil
}

func (f *livenessFaultLockedFile) Write(p []byte) (int, error) {
	f.fs.mu.Lock()
	defer f.fs.mu.Unlock()
	f.fs.writeCalls++
	if f.fs.failWriteAtCall > 0 && f.fs.writeCalls == f.fs.failWriteAtCall {
		f.fs.failWriteAtCall = 0
		n := min(len(p), 6)
		if n > 0 {
			f.writeAtLocked(p[:n])
		}
		return n, errors.New("simulated partial write ENOSPC")
	}
	f.writeAtLocked(p)
	return len(p), nil
}

func (f *livenessFaultLockedFile) writeAtLocked(p []byte) {
	b := f.fs.files[f.key]
	end := int(f.offset) + len(p)
	if end > len(b) {
		grown := make([]byte, end)
		copy(grown, b)
		b = grown
	}
	copy(b[f.offset:], p)
	f.fs.files[f.key] = b
	f.offset = int64(end)
}

func (f *livenessFaultLockedFile) Seek(offset int64, whence int) (int64, error) {
	f.fs.mu.Lock()
	defer f.fs.mu.Unlock()
	if whence == io.SeekStart {
		f.fs.seekStartCalls++
		if f.fs.failSeekStartCall > 0 && f.fs.seekStartCalls == f.fs.failSeekStartCall {
			f.fs.failSeekStartCall = 0
			return f.offset, errors.New("simulated seek failure")
		}
	}
	var next int64
	switch whence {
	case io.SeekStart:
		next = offset
	case io.SeekCurrent:
		next = f.offset + offset
	case io.SeekEnd:
		next = int64(len(f.fs.files[f.key])) + offset
	default:
		return 0, ports.ErrInvalidArgument
	}
	f.offset = next
	return next, nil
}

func (f *livenessFaultLockedFile) Truncate(size int64) error {
	f.fs.mu.Lock()
	defer f.fs.mu.Unlock()
	f.fs.truncateCalls++
	if f.fs.failTruncateAtCall > 0 && f.fs.truncateCalls == f.fs.failTruncateAtCall {
		f.fs.failTruncateAtCall = 0
		return errors.New("simulated truncate failure")
	}
	b := f.fs.files[f.key]
	switch {
	case size < int64(len(b)):
		f.fs.files[f.key] = bytes.Clone(b[:size])
	case size > int64(len(b)):
		grown := make([]byte, size)
		copy(grown, b)
		f.fs.files[f.key] = grown
	}
	return nil
}

func (f *livenessFaultLockedFile) Sync() error {
	f.fs.mu.Lock()
	defer f.fs.mu.Unlock()
	f.fs.syncCalls++
	if f.fs.failSyncAtCall > 0 && f.fs.syncCalls == f.fs.failSyncAtCall {
		f.fs.failSyncAtCall = 0
		return errors.New("simulated fsync EIO")
	}
	return nil
}

func (f *livenessFaultLockedFile) Stat() (ports.LocalFileInfo, error) {
	f.fs.mu.Lock()
	defer f.fs.mu.Unlock()
	b := f.fs.files[f.key]
	return ports.NewLocalFileInfo(ports.LocalFileInfoSpec{Name: "lock", Size: int64(len(b)), Mode: 0o600})
}
