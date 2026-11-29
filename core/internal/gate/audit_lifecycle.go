package gate

import (
	"context"
	"errors"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/foundation/trace"
	"github.com/wentf9/xops-cli/core/internal/gate/internal/policyeval"
	"github.com/wentf9/xops-cli/core/ports"
)

// evaluateAndAudit 执行前置鉴权、审批核验、只追加 StageOperation(+opID) 与 Audit(Authorized) 落盘，
// 全部成功后登记活跃句柄并签发 issuedPermit（Plan §4.4）。
func (g *Gate) evaluateAndAudit(ctx context.Context, req rawGateRequest) (issuedPermit, error) {
	if g == nil || !g.initialized {
		return issuedPermit{}, ErrGateNotInitialized
	}
	if err := g.haltedErr(); err != nil {
		return issuedPermit{}, err
	}
	if err := ctx.Err(); err != nil {
		return issuedPermit{}, err
	}
	traceID, err := g.resolveTraceID(ctx, req.traceID)
	if err != nil {
		return issuedPermit{}, err
	}
	approved, rej := g.evaluatePolicyAndApproval(ctx, traceID, req)
	if rej != nil {
		return issuedPermit{}, g.recordDeniedAudit(ctx, traceID, rej)
	}
	// 审批交互可能耗时，签发前再次复核熔断态与上下文取消状态。
	if err := g.haltedErr(); err != nil {
		return issuedPermit{}, err
	}
	if err := ctx.Err(); err != nil {
		return issuedPermit{}, err
	}
	return g.stageAndAuthorize(ctx, traceID, req, approved)
}

// runSubAudit 在已获批外层能力证明下为单条批次子操作独立落盘 Stage(+subOpID) -> Audit(Authorized) -> fn -> Audit(Finalized) -> Unstage(-subOpID)，
// 共享外层 TraceID 并具备与 WithAuthorized 等价的 panic/Goexit 零孤儿审计与 StrictAgent 熔断保护。
//
//xops:syncclosure
func (g *Gate) runSubAudit(
	ctx context.Context,
	traceID security.TraceID,
	risk security.RiskLevel,
	decision security.DecisionKind,
	binding security.OperationBinding,
	reason string,
	fn func(context.Context) error,
) error {
	if err := g.validateSubAuditInputs(ctx, traceID, risk, decision, binding, fn); err != nil {
		return err
	}
	subOpID, err := trace.NewOpIDFrom(g.entropy)
	if err != nil {
		return domi18n.WrapSentinel(ErrAuditPreWriteFailed, err)
	}
	approved := approvalOutcome{
		opID:           subOpID,
		binding:        binding,
		risk:           risk,
		reason:         policyeval.SanitizeReason(reason, "sub_audit"),
		approvedViaChg: decision == security.DecisionKindNeedApproval,
	}
	permit, err := g.stageAndAuthorize(ctx, traceID, rawGateRequest{}, approved)
	if err != nil {
		return err
	}
	subCtx, traceErr := trace.WithTrace(ctx, traceID, subOpID)
	if traceErr != nil {
		permit.revoke()
		return g.finalizeAudit(ctx, permit, traceErr)
	}
	return g.executeSubAuditScope(ctx, subCtx, permit, fn)
}

func (g *Gate) validateSubAuditInputs(
	ctx context.Context,
	traceID security.TraceID,
	risk security.RiskLevel,
	decision security.DecisionKind,
	binding security.OperationBinding,
	fn func(context.Context) error,
) error {
	if g == nil || !g.initialized {
		return ErrGateNotInitialized
	}
	if ctx == nil {
		return ErrNilContext
	}
	if fn == nil {
		return ErrNilCallback
	}
	if err := g.haltedErr(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !traceID.IsValid() || !risk.IsValid() || !binding.IsValid() || !decision.IsValid() || decision == security.DecisionKindDeny {
		return ErrInvalidRequest
	}
	return nil
}

//xops:syncclosure
func (g *Gate) executeSubAuditScope(parentCtx, subCtx context.Context, permit issuedPermit, fn func(context.Context) error) error {
	completed := false
	defer func() {
		if completed {
			return
		}
		r := recover()
		permit.revoke()
		var abortErr error
		if r != nil {
			abortErr = newOperationPanicError(r, debug.Stack())
		} else {
			abortErr = ErrOperationAborted
		}
		_ = g.finalizeAudit(parentCtx, permit, abortErr)
		if r != nil {
			panic(r)
		}
	}()
	runErr := fn(subCtx)
	completed = true
	permit.revoke()
	return g.finalizeAudit(parentCtx, permit, runErr)
}

func (g *Gate) stageAndAuthorize(
	ctx context.Context,
	traceID security.TraceID,
	req rawGateRequest,
	approved approvalOutcome,
) (issuedPermit, error) {
	startedAt := g.clock.Now().UTC().Round(0)
	if !policyeval.IsValidRFC3339Time(startedAt) {
		return issuedPermit{}, domi18n.EF(ErrInvalidConfig, domi18n.KeyGateInvalidClockTime)
	}
	// 严格顺序第 1 步：只追加登记 +<opID>\n 至当前进程 .lock。
	if err := g.sink.StageOperation(ctx, approved.opID); err != nil {
		return issuedPermit{}, domi18n.WrapSentinel(ErrAuditStageFailed, err)
	}
	decision := policyeval.ApprovalDecisionKind(approved.approvedViaChg)
	authEntry, err := ports.NewAuditEntry(ports.AuditEntrySpec{
		ProcessID:   g.procID,
		TraceID:     traceID,
		OperationID: approved.opID,
		Phase:       ports.AuditPhaseAuthorized,
		Outcome:     ports.AuditOutcomePending,
		Risk:        approved.risk,
		Decision:    decision,
		Binding:     approved.binding,
		Timestamp:   startedAt,
		Reason:      approved.reason,
	})
	if err != nil {
		_ = g.sink.UnstageOperation(context.WithoutCancel(ctx), approved.opID)
		return issuedPermit{}, domi18n.WrapSentinel(ErrAuditPreWriteFailed, err)
	}
	// 严格顺序第 2 步：同步落盘 Audit(Authorized)，失败时尽力注销 +opID 且绝不执行回调。
	if err := g.sink.Record(ctx, authEntry); err != nil {
		unstageErr := g.sink.UnstageOperation(context.WithoutCancel(ctx), approved.opID)
		preErr := domi18n.WrapSentinel(ErrAuditPreWriteFailed, err)
		if unstageErr != nil {
			return issuedPermit{}, errors.Join(preErr, domi18n.WrapSentinel(ErrAuditUnstageFailed, unstageErr))
		}
		return issuedPermit{}, preErr
	}
	g.authorizedCount.Add(1)
	return g.registerIssuedPermit(ctx, traceID, req, approved, decision, startedAt)
}

func (g *Gate) registerIssuedPermit(
	ctx context.Context,
	traceID security.TraceID,
	req rawGateRequest,
	approved approvalOutcome,
	decision security.DecisionKind,
	startedAt time.Time,
) (issuedPermit, error) {
	revoked := &atomic.Bool{}
	permit := issuedPermit{
		traceID:   traceID,
		opID:      approved.opID,
		binding:   approved.binding,
		profile:   g.profile,
		risk:      approved.risk,
		decision:  decision,
		startedAt: startedAt,
		revoked:   revoked,
		recorder:  &outcomeRecorder{},
		opStream:  req.opStream,
		valid:     true,
	}

	g.mu.Lock()
	if g.halted {
		haltErr := g.haltedErrLocked()
		g.mu.Unlock()
		revoked.Store(true)
		// Authorized 已落盘但并发熔断抢先发生：跳过 run 回调并立即闭合终态审计，维持零孤儿。
		return issuedPermit{}, g.finalizeAudit(ctx, permit, haltErr)
	}
	g.nextHandleSeq++
	permit.handleSeq = g.nextHandleSeq
	g.activeHandles[permit.handleSeq] = revoked
	g.mu.Unlock()
	return permit, nil
}

// finalizeAudit 在受权回调退出后注销活跃句柄，并严格按 Audit(Finalized) -> Unstage(-opID) 闭合审计。
// 使用 context.WithoutCancel 确保即使调用方上下文已取消仍完整落盘终态，维持进程内零孤儿；
// StrictAgentProfile 下终态落盘失败立即触发不可逆 Halted 熔断且保留 +opID 于 .lock 中。
func (g *Gate) finalizeAudit(ctx context.Context, permit issuedPermit, runErr error) error {
	if g == nil || !g.initialized {
		return ErrGateNotInitialized
	}
	permit.revoke()
	if permit.handleSeq != 0 {
		g.mu.Lock()
		delete(g.activeHandles, permit.handleSeq)
		g.mu.Unlock()
	}
	if !permit.valid {
		return ErrInvalidPermit
	}

	auditCtx := context.WithoutCancel(ctx)
	finalEntry, buildErr := g.buildFinalizedAuditEntry(permit, runErr)
	if buildErr != nil {
		return g.handlePostWriteFailure(permit.opID, runErr, buildErr)
	}
	if writeErr := g.sink.Record(auditCtx, finalEntry); writeErr != nil {
		return g.handlePostWriteFailure(permit.opID, runErr, writeErr)
	}
	g.finalizedCount.Add(1)

	if unstageErr := g.sink.UnstageOperation(auditCtx, permit.opID); unstageErr != nil {
		g.emitDiagnostic(algebraic.Some(permit.opID), events.SeverityWarn, "audit_unstage_failed", unstageErr.Error(), nil)
		if errors.Is(unstageErr, ports.ErrAuditPostWrite) && g.profile.HaltsOnAuditPostWriteError() {
			g.triggerHalt(algebraic.Some(permit.opID), "audit_unstage_post_write_failed", unstageErr)
		}
		return policyeval.JoinRunAndAuditErr(runErr, domi18n.WrapSentinel(ErrAuditUnstageFailed, unstageErr))
	}
	return runErr
}

func (g *Gate) buildFinalizedAuditEntry(permit issuedPermit, runErr error) (ports.AuditEntry, error) {
	now := g.clock.Now().UTC().Round(0)
	if !policyeval.IsValidRFC3339Time(now) {
		return policyeval.Zero[ports.AuditEntry](), domi18n.EF(ErrInvalidConfig, domi18n.KeyGateInvalidClockTime)
	}
	elapsed := g.clock.Since(permit.startedAt)
	if elapsed < 0 {
		elapsed = 0
	}
	effOutcome := policyeval.SelectEffectiveOutcome(permit.recorder.load(), extractErrorOutcome(runErr))
	auditOutcome, errCode, reason := policyeval.ClassifyFinalAuditOutcome(effOutcome, runErr, gateAbortSentinels())
	return ports.NewAuditEntry(ports.AuditEntrySpec{
		ProcessID:   g.procID,
		TraceID:     permit.traceID,
		OperationID: permit.opID,
		Phase:       ports.AuditPhaseFinalized,
		Outcome:     auditOutcome,
		Risk:        permit.risk,
		Decision:    permit.decision,
		Binding:     permit.binding,
		Timestamp:   now,
		Duration:    algebraic.Some(algebraic.FromStdDuration(elapsed)),
		ErrorCode:   errCode,
		Reason:      reason,
	})
}

func (g *Gate) handlePostWriteFailure(opID security.OperationID, runErr, writeErr error) error {
	g.postWriteErrorCount.Add(1)
	postErr := policyeval.EnsureAuditPostWriteError(opID, writeErr)
	if g.profile.HaltsOnAuditPostWriteError() {
		g.triggerHalt(algebraic.Some(opID), "audit_post_write_failed", postErr)
	} else {
		g.emitDiagnostic(algebraic.Some(opID), events.SeverityError, "audit_post_write_failed", postErr.Error(), map[string]string{
			"profile": g.profile.String(),
			"halted":  "false",
		})
	}
	return policyeval.JoinRunAndAuditErr(runErr, postErr)
}

func (g *Gate) recordDeniedAudit(ctx context.Context, traceID security.TraceID, rej *policyRejection) error {
	g.deniedCount.Add(1)
	opID := rej.opID
	if !opID.IsValid() {
		genID, err := security.NewOperationIDFrom(g.entropy)
		if err != nil {
			return errors.Join(rej.err, domi18n.WrapSentinel(ErrAuditPreWriteFailed, err))
		}
		opID = genID
	}
	now := g.clock.Now().UTC().Round(0)
	if !policyeval.IsValidRFC3339Time(now) || !rej.binding.IsValid() || !rej.risk.IsValid() {
		return errors.Join(rej.err, domi18n.WrapSentinel(ErrAuditPreWriteFailed, domi18n.E(domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "audit_meta"))))
	}
	entry, err := ports.NewAuditEntry(ports.AuditEntrySpec{
		ProcessID:   g.procID,
		TraceID:     traceID,
		OperationID: opID,
		Phase:       ports.AuditPhaseDenied,
		Outcome:     ports.AuditOutcomeDenied,
		Risk:        rej.risk,
		Decision:    rej.decision,
		Binding:     rej.binding,
		Timestamp:   now,
		ErrorCode:   policyeval.NormalizeAuditErrorCode(rej.errorCode, "authorization_denied"),
		Reason:      policyeval.SanitizeReason(rej.reason, "authorization denied"),
	})
	if err != nil {
		return errors.Join(rej.err, domi18n.WrapSentinel(ErrAuditPreWriteFailed, err))
	}
	if writeErr := g.sink.Record(context.WithoutCancel(ctx), entry); writeErr != nil {
		if errors.Is(writeErr, ports.ErrAuditPostWrite) && g.profile.HaltsOnAuditPostWriteError() {
			g.triggerHalt(algebraic.Some(opID), "audit_denied_post_write_failed", writeErr)
		}
		return errors.Join(rej.err, domi18n.WrapSentinel(ErrAuditPreWriteFailed, writeErr))
	}
	return rej.err
}

func (g *Gate) resolveTraceID(ctx context.Context, explicit algebraic.Option[security.TraceID]) (security.TraceID, error) {
	if tid, ok := explicit.Get(); ok {
		return tid, nil
	}
	if tid, ok := trace.TraceIDFromContext(ctx); ok {
		return tid, nil
	}
	return trace.NewTraceIDFrom(g.entropy)
}

func (g *Gate) resolveFreshOperationID(explicit algebraic.Option[security.OperationID]) (security.OperationID, error) {
	if opID, ok := explicit.Get(); ok {
		return opID, nil
	}
	return trace.NewOpIDFrom(g.entropy)
}

func (g *Gate) fallbackOpID(explicit algebraic.Option[security.OperationID]) security.OperationID {
	if opID, ok := explicit.Get(); ok {
		return opID
	}
	return policyeval.Zero[security.OperationID]()
}

func extractErrorOutcome(err error) execution.ExecutionOutcome {
	if err == nil {
		return nil
	}
	if carrier, ok := errors.AsType[OutcomeCarrier](err); ok && carrier != nil {
		return carrier.ExecutionOutcome()
	}
	return nil
}

// outcomeRecorder 维护单次授权调用期内由回调显式上报的执行结果（并发安全、只增不降：OutcomeUnknown 不可逆）。
type outcomeRecorder struct {
	mu      sync.Mutex
	outcome execution.ExecutionOutcome
}

// record 记录合法执行结果；一旦已记录 OutcomeUnknown 则不可被后续结果降级覆盖（INV-C6 / ADR-016）。
func (r *outcomeRecorder) record(out execution.ExecutionOutcome) error {
	if r == nil || out == nil || !out.IsValid() {
		return ErrInvalidOutcome
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.outcome != nil && r.outcome.Kind() == execution.OutcomeKindUnknown {
		return nil
	}
	r.outcome = out
	return nil
}

// load 读取已记录的执行结果快照。
func (r *outcomeRecorder) load() execution.ExecutionOutcome {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	out := r.outcome
	r.mu.Unlock()
	return out
}
