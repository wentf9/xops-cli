package gate

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestRecordDeniedAuditSerializedWithConcurrentHalt(t *testing.T) {
	defer verifyNoGoroutineLeak(t)
	t.Run("in_flight_denied_write_completes_before_halt_visible", testInFlightDeniedWriteCompletesBeforeHalt)
	t.Run("paused_before_denied_fence_aborts_after_halt", testPausedBeforeDeniedFenceAbortsAfterHalt)
	t.Run("denied_post_write_error_halts_without_deadlock", testDeniedPostWriteErrorHaltsWithoutDeadlock)
}

func testInFlightDeniedWriteCompletesBeforeHalt(t *testing.T) {
	clk, ent := newFakeClock(baseTestTime()), newFakeEntropy(191)
	enteredRecord := make(chan struct{})
	releaseRecord := make(chan struct{})
	var sawHaltedDuringWrite atomic.Bool
	var g *Gate

	sink := &blockingDeniedSink{
		fakeAuditSink: newFakeAuditSink(t, "gate-denied-fence-01"),
		beforeDeniedRecord: func() {
			close(enteredRecord)
			<-releaseRecord
			sawHaltedDuringWrite.Store(g.IsHalted())
		},
	}
	g = mustGate(t, GateConfig{
		Profile:   PolicyProfileStrictAgent,
		Policy:    mustPolicy(t, security.RiskDangerous),
		AuditSink: sink,
		Clock:     clk,
		Entropy:   ent,
	})
	denyReq := mustNewRequest(t, GateRequestSpec[security.CapInspect]{
		Binding: mustBinding(t, security.CapabilityInspect, "nodes", "list", "web-01"),
		Risk:    security.RiskSafe,
		Verdict: algebraic.Some(security.VerdictDeny),
	})

	haltStarted := make(chan struct{})
	haltDone := make(chan struct{})
	var reqErr error
	runErr := conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if err := n.Go(func(c context.Context) error {
			reqErr = WithAuthorized(c, g, denyReq, noopRun[security.CapInspect])
			return nil
		}); err != nil {
			return err
		}
		if err := n.Go(func(context.Context) error {
			<-enteredRecord
			close(haltStarted)
			g.Halt("concurrent_operator_halt", errSimulatedENOSPC)
			close(haltDone)
			return nil
		}); err != nil {
			return err
		}
		return n.Go(func(context.Context) error {
			<-haltStarted
			select {
			case <-haltDone:
				return errors.New("Halt returned while in-flight AuditPhaseDenied write still held fence")
			case <-time.After(25 * time.Millisecond):
			}
			close(releaseRecord)
			<-haltDone
			return nil
		})
	})
	requireNoErr(t, runErr, "conc.RunWait")
	requireErrIs(t, reqErr, ErrAuthorizationDenied, "in-flight denied op returns ErrAuthorizationDenied")
	requireTrue(t, !sawHaltedDuringWrite.Load(), "Gate must not become halted while AuditPhaseDenied write is in flight")
	requireTrue(t, g.IsHalted(), "Gate must be halted after in-flight denied write finishes")
	requireTrue(t, g.Stats().Denied == 1, "expected 1 pre-halt denied write")
}

func testPausedBeforeDeniedFenceAbortsAfterHalt(t *testing.T) {
	ent := newFakeEntropy(192)
	sink := newFakeAuditSink(t, "gate-denied-fence-02")
	pausedAtClock := make(chan struct{})
	resumeClock := make(chan struct{})
	var clockCalls atomic.Int32
	clk := &hookedClock{
		fakeClock: newFakeClock(baseTestTime()),
		onNow: func() {
			if clockCalls.Add(1) == 1 {
				close(pausedAtClock)
				<-resumeClock
			}
		},
	}
	g := mustGate(t, GateConfig{
		Profile:   PolicyProfileStrictAgent,
		Policy:    mustPolicy(t, security.RiskDangerous),
		AuditSink: sink,
		Clock:     clk,
		Entropy:   ent,
	})
	denyReq := mustNewRequest(t, GateRequestSpec[security.CapInspect]{
		Binding: mustBinding(t, security.CapabilityInspect, "nodes", "list", "web-02"),
		Risk:    security.RiskSafe,
		Verdict: algebraic.Some(security.VerdictDeny),
	})

	var reqErr error
	runErr := conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if err := n.Go(func(c context.Context) error {
			reqErr = WithAuthorized(c, g, denyReq, noopRun[security.CapInspect])
			return nil
		}); err != nil {
			return err
		}
		return n.Go(func(context.Context) error {
			<-pausedAtClock
			g.Halt("halt_before_denied_fence", errSimulatedENOSPC)
			close(resumeClock)
			return nil
		})
	})
	requireNoErr(t, runErr, "conc.RunWait")
	requireErrIs(t, reqErr, ErrGateHalted, "request paused before denied fence must abort with ErrGateHalted")
	requireTrue(t, g.Stats().Denied == 0, "aborted post-halt denied request must not increment Denied counter")
	assertNoDeniedAuditEntries(t, sink)
}

func testDeniedPostWriteErrorHaltsWithoutDeadlock(t *testing.T) {
	clk, ent := newFakeClock(baseTestTime()), newFakeEntropy(193)
	sink := newFakeAuditSink(t, "gate-denied-fence-03")
	sink.deniedWriteErr = ports.ErrAuditPostWrite
	g := mustGate(t, GateConfig{
		Profile:   PolicyProfileStrictAgent,
		Policy:    mustPolicy(t, security.RiskDangerous),
		AuditSink: sink,
		Clock:     clk,
		Entropy:   ent,
	})
	denyReq := mustNewRequest(t, GateRequestSpec[security.CapInspect]{
		Binding: mustBinding(t, security.CapabilityInspect, "nodes", "list", "web-03"),
		Risk:    security.RiskSafe,
		Verdict: algebraic.Some(security.VerdictDeny),
	})
	err := WithAuthorized(context.Background(), g, denyReq, noopRun[security.CapInspect])
	requireErrIs(t, err, ErrAuthorizationDenied, "preserves original deny error")
	requireErrIs(t, err, ErrAuditPreWriteFailed, "wraps write failure")
	requireTrue(t, g.IsHalted(), "StrictAgent must halt on ErrAuditPostWrite without self-deadlock")
}

func TestOutcomeLatticeMonotonicityNeverDowngradesFailed(t *testing.T) {
	defer verifyNoGoroutineLeak(t)
	clk, ent := newFakeClock(baseTestTime()), newFakeEntropy(194)
	sink := newFakeAuditSink(t, "gate-outcome-lattice-01")
	g := mustGate(t, GateConfig{
		Profile:   PolicyProfileStrictAgent,
		Policy:    mustPolicy(t, security.RiskDangerous),
		AuditSink: sink,
		Clock:     clk,
		Entropy:   ent,
	})
	req := mustNewRequest(t, GateRequestSpec[security.CapExecute]{
		Binding: mustBinding(t, security.CapabilityExecute, "terminal_exec", "run", "db-01"),
		Risk:    security.RiskSafe,
	})
	failedOut, err := execution.NewOutcomeCompleted(execution.NewExitCode(1), false)
	requireNoErr(t, err, "NewOutcomeCompleted(1)")
	okOut, err := execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	requireNoErr(t, err, "NewOutcomeCompleted(0)")
	notStartedOut, err := execution.NewOutcomeNotStarted(execution.StartPhaseDial, "dial_cancel", "canceled")
	requireNoErr(t, err, "NewOutcomeNotStarted")
	unkOut, err := execution.NewOutcomeUnknown(execution.ExecPhaseTransportLost, "eof", "lost")
	requireNoErr(t, err, "NewOutcomeUnknown")

	requireNoErr(t, WithAuthorized(context.Background(), g, req, func(_ context.Context, auth Authorized[security.CapExecute]) error {
		requireNoErr(t, auth.ReportOutcome(failedOut), "report failed")
		requireNoErr(t, auth.ReportOutcome(okOut), "report succeeded after failed")
		return nil
	}), "failed then succeeded")

	requireErrIs(t, WithAuthorized(context.Background(), g, req, func(_ context.Context, auth Authorized[security.CapExecute]) error {
		requireNoErr(t, auth.ReportOutcome(failedOut), "report failed")
		return context.Canceled
	}), context.Canceled, "failed then context.Canceled")

	requireErrIs(t, WithAuthorized(context.Background(), g, req, func(_ context.Context, auth Authorized[security.CapExecute]) error {
		requireNoErr(t, auth.ReportOutcome(failedOut), "report failed")
		return context.DeadlineExceeded
	}), context.DeadlineExceeded, "failed then context.DeadlineExceeded")

	wrappedOK, err := WrapOutcomeError(okOut, errors.New("soft err"))
	requireNoErr(t, err, "WrapOutcomeError(ok)")
	requireErrIs(t, WithAuthorized(context.Background(), g, req, func(_ context.Context, auth Authorized[security.CapExecute]) error {
		requireNoErr(t, auth.ReportOutcome(failedOut), "report failed")
		return wrappedOK
	}), wrappedOK, "recorded failed beats error succeeded")

	wrappedNS, err := WrapOutcomeError(notStartedOut, context.Canceled)
	requireNoErr(t, err, "WrapOutcomeError(not_started)")
	requireErrIs(t, WithAuthorized(context.Background(), g, req, func(_ context.Context, auth Authorized[security.CapExecute]) error {
		requireNoErr(t, auth.ReportOutcome(failedOut), "report failed")
		return wrappedNS
	}), wrappedNS, "recorded failed beats error not_started canceled")

	requireNoErr(t, WithAuthorized(context.Background(), g, req, func(_ context.Context, auth Authorized[security.CapExecute]) error {
		requireNoErr(t, auth.ReportOutcome(failedOut), "report failed")
		requireNoErr(t, auth.ReportOutcome(unkOut), "upgrade failed to unknown")
		return nil
	}), "failed upgrades to unknown")

	assertFinalizedOutcomes(t, sink, []ports.AuditOutcome{
		ports.AuditOutcomeFailed,
		ports.AuditOutcomeFailed,
		ports.AuditOutcomeFailed,
		ports.AuditOutcomeFailed,
		ports.AuditOutcomeFailed,
		ports.AuditOutcomeUnknown,
	})
}

func TestApprovalTTLRecheckedAtStageAndMonotonicClock(t *testing.T) {
	defer verifyNoGoroutineLeak(t)
	t.Run("ttl_expires_during_stage_unstages_without_authorized", testTTLExpiresDuringStage)
	t.Run("monotonic_expiry_rejects_despite_backward_wall_clock", testMonotonicExpiryBeatsBackwardWallClock)
}

func testTTLExpiresDuringStage(t *testing.T) {
	clk, ent := newFakeClock(baseTestTime()), newFakeEntropy(195)
	sink := &stageHookSink{
		fakeAuditSink: newFakeAuditSink(t, "gate-ttl-stage-01"),
		afterStage: func() {
			clk.Advance(defaultApprovalTTL)
		},
	}
	g := mustGate(t, GateConfig{
		Profile:   PolicyProfileStrictAgent,
		Policy:    mustPolicy(t, security.RiskModerate),
		AuditSink: sink,
		Approver:  newAutoApprovePort(),
		Clock:     clk,
		Entropy:   ent,
	})
	req := mustNewRequest(t, GateRequestSpec[security.CapExecute]{
		Binding: mustBinding(t, security.CapabilityExecute, "terminal_exec", "run", "prod-01"),
		Risk:    security.RiskModerate,
	})
	ran := false
	err := WithAuthorized(context.Background(), g, req, func(context.Context, Authorized[security.CapExecute]) error {
		ran = true
		return nil
	})
	requireErrIs(t, err, ErrApprovalExpired, "TTL expiry during StageOperation must reject with ErrApprovalExpired")
	requireTrue(t, !ran, "expired approval must not execute callback")
	requireTrue(t, sink.stagedCount() == 0, "expired approval after StageOperation must unstage operation")
	entries := sink.snapshotEntries()
	requireTrue(t, len(entries) == 1 && entries[0].Phase() == ports.AuditPhaseDenied && entries[0].ErrorCode() == "approval_expired",
		"expected single AuditPhaseDenied(approval_expired) and zero AuditPhaseAuthorized")
}

func testMonotonicExpiryBeatsBackwardWallClock(t *testing.T) {
	ent := newFakeEntropy(196)
	sink := newFakeAuditSink(t, "gate-ttl-mono-01")
	clk := &splitWallMonoClock{
		wall: baseTestTime(),
		mono: 0,
	}
	var wallStillActive bool
	approver := &fakeApprover{
		canApprove: true,
		channel:    ports.ApprovalChannelTTY,
		promptFn: func(_ context.Context, req ports.ApprovalPromptRequest) (ports.ApprovalDecisionResponse, error) {
			// Simulate NTP stepping wall clock backward after real monotonic elapsed exceeds TTL:
			// wall clock stays strictly inside [issuedAt, expiresAt) while monotonic elapsed >= TTL.
			clk.advanceSplit(2*time.Minute, defaultApprovalTTL+time.Second)
			wallStillActive = req.Envelope().IsActiveAt(clk.Now())
			return ports.NewApprovalDecisionResponse(ports.ApprovalDecisionApproved, req.EnvelopeDigest(), ports.ApprovalChannelTTY, "late")
		},
	}
	g := mustGate(t, GateConfig{
		Profile:   PolicyProfileStrictAgent,
		Policy:    mustPolicy(t, security.RiskModerate),
		AuditSink: sink,
		Approver:  approver,
		Clock:     clk,
		Entropy:   ent,
	})
	req := mustNewRequest(t, GateRequestSpec[security.CapExecute]{
		Binding: mustBinding(t, security.CapabilityExecute, "terminal_exec", "run", "prod-02"),
		Risk:    security.RiskModerate,
	})
	ran := false
	err := WithAuthorized(context.Background(), g, req, func(context.Context, Authorized[security.CapExecute]) error {
		ran = true
		return nil
	})
	requireTrue(t, wallStillActive, "test precondition: wall clock must still lie within [issuedAt, expiresAt)")
	requireErrIs(t, err, ErrApprovalExpired, "monotonic TTL expiry must fail closed even if wall clock stayed within window")
	requireTrue(t, !ran, "monotonically expired approval must not run callback")
}

func TestBuildFinalizedErrorRetainsOperationAndDirtyCloseHookHalts(t *testing.T) {
	defer verifyNoGoroutineLeak(t)
	clk, ent := newFakeClock(baseTestTime()), newFakeEntropy(197)
	sink := &retainingHookSink{fakeAuditSink: newFakeAuditSink(t, "gate-retain-hook-01")}
	g := mustGate(t, GateConfig{
		Profile:   PolicyProfileStrictOperator,
		Policy:    mustPolicy(t, security.RiskDangerous),
		AuditSink: sink,
		Clock:     clk,
		Entropy:   ent,
	})
	req := mustNewRequest(t, GateRequestSpec[security.CapInspect]{
		Binding: mustBinding(t, security.CapabilityInspect, "nodes", "list", "web-01"),
		Risk:    security.RiskSafe,
	})

	var retainedOp security.OperationID
	err := WithAuthorized(context.Background(), g, req, func(_ context.Context, auth Authorized[security.CapInspect]) error {
		retainedOp = auth.OperationID()
		clk.Set(time.Time{}) // Force buildFinalizedAuditEntry to fail with invalid clock time.
		return nil
	})
	requireErrIs(t, err, ports.ErrAuditPostWrite, "buildFinalizedAuditEntry failure wraps ErrAuditPostWrite")
	requireTrue(t, !g.IsHalted(), "StrictOperator must not auto-halt on post-write build failure")
	requireTrue(t, sink.wasRetained(retainedOp), "buildFinalizedAuditEntry failure must call RetainOperation(opID)")

	// Verify dirty close hook halts Gate and revokes active permit immediately.
	clk.Set(baseTestTime())
	var sawRevoked bool
	err2 := WithAuthorized(context.Background(), g, req, func(_ context.Context, auth Authorized[security.CapInspect]) error {
		requireTrue(t, !auth.IsRevoked(), "permit active before dirty close")
		sink.fireDirtyCloseHooks()
		sawRevoked = auth.IsRevoked() && g.IsHalted()
		return nil
	})
	requireNoErr(t, err2, "callback returned nil after hook halt (fake sink still open)")
	requireTrue(t, sawRevoked, "dirty close hook must halt Gate and revoke active permit")
}

type blockingDeniedSink struct {
	*fakeAuditSink
	beforeDeniedRecord func()
}

func (s *blockingDeniedSink) Record(ctx context.Context, entry ports.AuditEntry) error {
	if entry.Phase() == ports.AuditPhaseDenied && s.beforeDeniedRecord != nil {
		s.beforeDeniedRecord()
	}
	return s.fakeAuditSink.Record(ctx, entry)
}

type hookedClock struct {
	*fakeClock
	onNow func()
}

func (c *hookedClock) Now() time.Time {
	if c.onNow != nil {
		c.onNow()
	}
	return c.fakeClock.Now()
}

type stageHookSink struct {
	*fakeAuditSink
	afterStage func()
}

func (s *stageHookSink) StageOperation(ctx context.Context, opID security.OperationID) error {
	if err := s.fakeAuditSink.StageOperation(ctx, opID); err != nil {
		return err
	}
	if s.afterStage != nil {
		s.afterStage()
	}
	return nil
}

type splitWallMonoClock struct {
	mu   sync.Mutex
	wall time.Time
	mono time.Duration
}

func (c *splitWallMonoClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	// Encode current monotonic tick in wall timestamp only via separate map? Simpler:
	// store wall clock and measure Since against a captured baseline using wall + mono offset.
	return c.wall
}

func (c *splitWallMonoClock) Since(t time.Time) time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	_ = t
	return c.mono
}

func (c *splitWallMonoClock) advanceSplit(wallDelta, monoDelta time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.wall = c.wall.Add(wallDelta)
	c.mono += monoDelta
}

func (c *splitWallMonoClock) NewTimer(d time.Duration) ports.Timer {
	ch := make(chan time.Time, 1)
	if d <= 0 {
		ch <- c.Now()
	}
	return &noopTimer{ch: ch}
}

func (c *splitWallMonoClock) Sleep(ctx context.Context, _ time.Duration) error { return ctx.Err() }

type noopTimer struct{ ch chan time.Time }

func (t *noopTimer) C() <-chan time.Time        { return t.ch }
func (t *noopTimer) Stop() bool                 { return true }
func (t *noopTimer) Reset(d time.Duration) bool { return true }

type retainingHookSink struct {
	*fakeAuditSink
	hookMu   sync.Mutex
	retained map[security.OperationID]bool
	hooks    []func()
}

func (s *retainingHookSink) RetainOperation(opID security.OperationID) {
	s.hookMu.Lock()
	defer s.hookMu.Unlock()
	if s.retained == nil {
		s.retained = make(map[security.OperationID]bool)
	}
	s.retained[opID] = true
}

func (s *retainingHookSink) wasRetained(opID security.OperationID) bool {
	s.hookMu.Lock()
	defer s.hookMu.Unlock()
	return s.retained[opID]
}

func (s *retainingHookSink) RegisterBeforeDirtyClose(fn func()) {
	s.hookMu.Lock()
	defer s.hookMu.Unlock()
	s.hooks = append(s.hooks, fn)
}

func (s *retainingHookSink) fireDirtyCloseHooks() {
	s.hookMu.Lock()
	hs := append([]func(){}, s.hooks...)
	s.hookMu.Unlock()
	for _, fn := range hs {
		fn()
	}
}
