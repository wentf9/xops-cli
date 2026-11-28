package mcpruntime

import (
	"context"
	"errors"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	uctrans "github.com/wentf9/xops-cli/core/internal/usecase/transfer"
)

// Prepare 执行 MCP Server 启动期自动对账（O(1) 崩溃审计对账）与传输日志恢复（RecoverJournals）；
// 幂等且并发安全：一旦启动期检查成功完成即缓存报告，遇门控熔断或基础设施故障严格 Fail-Closed 拒绝放行。
func (s *Server) Prepare(ctx context.Context) (StartupReport, error) {
	if err := s.checkReady(ctx); err != nil {
		return StartupReport{}, err
	}
	s.prepMu.Lock()
	defer s.prepMu.Unlock()
	if s.gate.IsHalted() {
		s.registry.ClearTrackedHandles()
		return StartupReport{}, gate.ErrGateHalted
	}
	if s.prepared {
		return cloneStartupReport(s.report), nil
	}
	rep, err := s.runStartupReconcileAndRecovery(ctx)
	if err != nil {
		return StartupReport{}, err
	}
	s.report = rep
	s.prepared = true
	return cloneStartupReport(rep), nil
}

func (s *Server) runStartupReconcileAndRecovery(ctx context.Context) (StartupReport, error) {
	rep := StartupReport{valid: true}
	if err := s.runStartupAuditReconcile(ctx, &rep); err != nil {
		return StartupReport{}, err
	}
	if err := s.runStartupJournalRecovery(ctx, &rep); err != nil {
		return StartupReport{}, err
	}
	return rep, nil
}

func (s *Server) runStartupAuditReconcile(ctx context.Context, rep *StartupReport) error {
	if s.reconcileAudits == nil {
		if s.gate.Profile() == gate.PolicyProfileStrictAgent && !s.allowOptionalReconciler {
			return domi18n.WrapSentinel(ErrStartupReconcileFailed, gate.ErrReconcilerUnavailable)
		}
		return nil
	}
	auditRep, err := s.reconcileAudits(ctx)
	if err != nil {
		if errors.Is(err, gate.ErrReconcilerUnavailable) && (s.gate.Profile() != gate.PolicyProfileStrictAgent || s.allowOptionalReconciler) {
			return nil
		}
		s.emitDiag(events.SeverityError, "mcp_startup_reconcile_failed", err.Error(), nil)
		return domi18n.WrapSentinel(ErrStartupReconcileFailed, err)
	}
	rep.auditReport = algebraic.Some(auditRep)
	return nil
}

func (s *Server) runStartupJournalRecovery(ctx context.Context, rep *StartupReport) error {
	if s.transferSvc == nil {
		return nil
	}
	recRes, err := s.transferSvc.RecoverAllTransfers(ctx, uctrans.RecoverAllRequest{
		PruneSuperseded: s.pruneSuperseded,
	})
	if err != nil {
		if errors.Is(err, uctrans.ErrJournalStoreUnavailable) {
			return nil
		}
		s.emitDiag(events.SeverityError, "mcp_startup_recovery_failed", err.Error(), nil)
		return domi18n.WrapSentinel(ErrStartupRecoveryFailed, err)
	}
	for _, entry := range recRes.Entries {
		sum := buildTransferSummary(entry)
		switch {
		case entry.Result.UncertainCommit || errors.Is(entry.Err, uctrans.ErrUncertainCommit):
			// 忠实记录 TransferUncertainCommit，严禁重试、覆写或删除日志（零副作用）。
			rep.uncertainTransfers = append(rep.uncertainTransfers, sum)
			s.emitDiag(events.SeverityError, "mcp_startup_uncertain_transfer", "transfer in TransferUncertainCommit quarantined with zero side effects", map[string]string{
				"transfer_id": entry.TransferID.String(),
			})
		case entry.Err != nil:
			rep.corruptTransfers = append(rep.corruptTransfers, sum)
			s.emitDiag(events.SeverityError, "mcp_startup_corrupt_transfer", sum.Error, map[string]string{
				"transfer_id": entry.TransferID.String(),
			})
		default:
			rep.recoveredTransfers = append(rep.recoveredTransfers, sum)
		}
	}
	if s.failOnCorruptJournal && len(rep.corruptTransfers) > 0 {
		return domi18n.EF(ErrStartupRecoveryFailed, domi18n.KeyMCPCorruptJournalLim, domi18n.Int("count", len(rep.corruptTransfers)))
	}
	return nil
}

func buildTransferSummary(entry uctrans.TransferRecoveryEntry) TransferRecoverySummary {
	sum := TransferRecoverySummary{
		TransferID:        entry.TransferID,
		SelectedGen:       entry.Result.SelectedGen,
		PrunedGenerations: append([]uint64(nil), entry.Result.PrunedGenerations...),
		UncertainCommit:   entry.Result.UncertainCommit,
	}
	if entry.Result.State != nil && entry.Result.State.IsValid() {
		sum.StateKind = entry.Result.State.Kind()
	}
	if entry.Err != nil {
		sum.Error = security.SanitizePromptText(entry.Err.Error())
	}
	return sum
}

func cloneStartupReport(r StartupReport) StartupReport {
	return StartupReport{
		auditReport:        r.auditReport,
		recoveredTransfers: append([]TransferRecoverySummary(nil), r.recoveredTransfers...),
		uncertainTransfers: append([]TransferRecoverySummary(nil), r.uncertainTransfers...),
		corruptTransfers:   append([]TransferRecoverySummary(nil), r.corruptTransfers...),
		valid:              r.valid,
	}
}
