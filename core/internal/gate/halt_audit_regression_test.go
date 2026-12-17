package gate

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestBaselineSubAuditHaltNeverWritesPostHaltDenied(t *testing.T) {
	defer verifyNoGoroutineLeak(t)

	pol, err := NewGuardrailPolicy(GuardrailPolicySpec{
		ApprovalThreshold: security.RiskModerate,
		BlockedPatterns:   []string{"rm -rf /*"},
	})
	requireNoErr(t, err, "NewGuardrailPolicy")

	sink := newFakeAuditSink(t, "gate-baseline-halt-01")
	g := mustGate(t, GateConfig{
		Profile:   PolicyProfileStrictAgent,
		Policy:    pol,
		AuditSink: sink,
		Clock:     newFakeClock(baseTestTime()),
		Entropy:   newFakeEntropy(61),
	})

	openBind := mustBinding(t, security.CapabilityExecute, "ssh", "pty_open", "web-01")
	openReq := mustNewRequest(t, GateRequestSpec[security.CapExecute]{
		Binding: openBind,
		Risk:    security.RiskSafe,
	})
	var base AuthorizedBaseline
	requireNoErr(t, WithAuthorized(context.Background(), g, openReq, func(_ context.Context, auth Authorized[security.CapExecute]) error {
		base = auth.Baseline()
		return nil
	}), "open PTY")
	requireTrue(t, base.IsValid(), "AuthorizedBaseline must be valid")

	g.Halt("post_write_enospc", errSimulatedENOSPC)

	writeBind := mustBinding(t, security.CapabilityExecute, "ssh", "pty_write", "web-01")
	for _, cmds := range [][]string{{"echo safe"}, {"rm -rf /"}} {
		ran := false
		subErr := WithBaselineSubAudit(context.Background(), g, base, SubAuditSpec{
			Binding:      writeBind,
			Summary:      "pty write",
			CommandTexts: cmds,
			Reason:       "pty_write",
		}, func(context.Context) error {
			ran = true
			return nil
		})
		requireTrue(t, !ran, "halted Gate must not run sub-audit callback")
		requireErrIs(t, subErr, ErrGateHalted, "halted baseline sub-audit must return ErrGateHalted")
		requireTrue(t, !errors.Is(subErr, ErrAuthorizationDenied), "halted baseline sub-audit must not downgrade to ErrAuthorizationDenied")
	}

	rawReq := rawGateRequest{binding: writeBind, commandTexts: []string{"rm -rf /"}}
	denErr := g.recordDeniedAudit(context.Background(), base.TraceID(), rawReq, &policyRejection{
		err: ErrAuthorizationDenied, decision: security.DecisionKindDeny, risk: base.Risk(),
		binding: writeBind, errorCode: blockedCommandDenyCode, reason: blockedCommandDenyReason,
	})
	requireErrIs(t, denErr, ErrGateHalted, "recordDeniedAudit after halt must return ErrGateHalted")
	requireTrue(t, g.Stats().Denied == 0, "recordDeniedAudit after halt must not increment Denied counter")
	assertNoDeniedAuditEntries(t, sink)
}

func TestBaselineSubAuditConcurrentHaltNeverMisclassifiesBenignAsBlocked(t *testing.T) {
	defer verifyNoGoroutineLeak(t)

	pol, err := NewGuardrailPolicy(GuardrailPolicySpec{
		ApprovalThreshold: security.RiskModerate,
		BlockedPatterns:   []string{"rm -rf /*"},
	})
	requireNoErr(t, err, "NewGuardrailPolicy")

	for iter := range 16 {
		sink := newFakeAuditSink(t, "gate-baseline-race-01")
		g := mustGate(t, GateConfig{
			Profile:   PolicyProfileStrictAgent,
			Policy:    pol,
			AuditSink: sink,
			Clock:     newFakeClock(baseTestTime()),
			Entropy:   newFakeEntropy(byte(70 + iter)),
		})
		openBind := mustBinding(t, security.CapabilityExecute, "ssh", "pty_open", "web-01")
		var base AuthorizedBaseline
		requireNoErr(t, WithAuthorized(context.Background(), g, mustNewRequest(t, GateRequestSpec[security.CapExecute]{
			Binding: openBind,
			Risk:    security.RiskSafe,
		}), func(_ context.Context, auth Authorized[security.CapExecute]) error {
			base = auth.Baseline()
			return nil
		}), "capture baseline")

		writeBind := mustBinding(t, security.CapabilityExecute, "ssh", "pty_write", "web-01")
		runErr := conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
			for range 8 {
				if gErr := n.Go(func(c context.Context) error {
					for range 4 {
						err := WithBaselineSubAudit(c, g, base, SubAuditSpec{
							Binding:      writeBind,
							Summary:      "benign pty write",
							CommandTexts: []string{"echo ok"},
							Reason:       "pty_write",
						}, func(context.Context) error { return nil })
						if err != nil && !errors.Is(err, ErrGateHalted) {
							return err
						}
					}
					return nil
				}); gErr != nil {
					return gErr
				}
			}
			return n.Go(func(context.Context) error {
				g.Halt("concurrent_baseline_halt", errSimulatedENOSPC)
				return nil
			})
		})
		requireNoErr(t, runErr, "concurrent baseline sub-audit vs halt")
		assertNoDeniedAuditEntries(t, sink)
		assertNoOrphanAudit(t, g, sink)
	}
}

func TestReportOutcomeUnknownPreservedAfterConcurrentHalt(t *testing.T) {
	defer verifyNoGoroutineLeak(t)

	clk, ent := newFakeClock(baseTestTime()), newFakeEntropy(91)
	sink := newFakeAuditSink(t, "gate-unknown-halt-01")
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
	unk, err := execution.NewOutcomeUnknown(execution.ExecPhaseTransportLost, "ssh_eof", "transport dropped after halt")
	requireNoErr(t, err, "NewOutcomeUnknown")
	completedOK, err := execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	requireNoErr(t, err, "NewOutcomeCompleted")

	runErr := WithAuthorized(context.Background(), g, req, func(_ context.Context, auth Authorized[security.CapExecute]) error {
		g.Halt("sibling_enospc", errSimulatedENOSPC)
		requireTrue(t, auth.IsRevoked() && !auth.IsValid(), "concurrent halt must revoke active handle")
		requireErrIs(t, auth.ReportOutcome(completedOK), ErrPermitRevoked, "completed outcome on revoked handle must return ErrPermitRevoked")
		requireErrIs(t, auth.ReportOutcome(unk), ErrPermitRevoked, "unknown outcome on revoked handle must still return ErrPermitRevoked")
		return nil
	})
	requireNoErr(t, runErr, "WithAuthorized")
	assertFinalizedOutcomes(t, sink, []ports.AuditOutcome{ports.AuditOutcomeUnknown})

	// White-box check: once sealAndLoad seals the recorder, subsequent record() calls are ignored.
	rec := &outcomeRecorder{}
	requireNoErr(t, rec.record(completedOK), "record before seal")
	sealedOut := rec.sealAndLoad()
	requireTrue(t, sealedOut != nil && sealedOut.Kind() == execution.OutcomeKindCompleted, "sealAndLoad returns pre-seal outcome")
	requireNoErr(t, rec.record(unk), "record after seal is no-op")
	requireTrue(t, rec.sealAndLoad().Kind() == execution.OutcomeKindCompleted, "sealed recorder must stay immutable")
}

type partialErrorReconciler struct {
	rep ports.CrashReconcileReport
	err error
}

func (r partialErrorReconciler) ReconcileCrashedAudits(context.Context, time.Time) (ports.CrashReconcileReport, error) {
	return r.rep, r.err
}

func TestGateReconcileCrashedAuditsPreservesPartialReportOnError(t *testing.T) {
	defer verifyNoGoroutineLeak(t)

	clk, ent := newFakeClock(baseTestTime()), newFakeEntropy(95)
	sink := newFakeAuditSink(t, "gate-partial-rec-01")
	opID, err := security.NewOperationIDFrom(ent)
	requireNoErr(t, err, "NewOperationIDFrom")

	partialRep, err := ports.NewCrashReconcileReport(ports.CrashReconcileReportSpec{
		ScannedLocks:      1,
		DeadLocksClaimed:  1,
		AbortedOperations: []security.OperationID{opID},
	})
	requireNoErr(t, err, "NewCrashReconcileReport")

	g := mustGate(t, GateConfig{
		Profile:    PolicyProfileStrictAgent,
		Policy:     mustPolicy(t, security.RiskModerate),
		AuditSink:  sink,
		Reconciler: partialErrorReconciler{rep: partialRep, err: ports.ErrPermissionDenied},
		Clock:      clk,
		Entropy:    ent,
	})

	gotRep, gotErr := g.ReconcileCrashedAudits(context.Background())
	requireErrIs(t, gotErr, ports.ErrPermissionDenied, "reconcile error must propagate")
	requireTrue(t, gotRep.IsValid() && gotRep.DeadLocksClaimed() == 1 && slices.ContainsFunc(gotRep.AbortedOperations(), opID.Equal),
		"valid partial CrashReconcileReport must be preserved on error")
}
