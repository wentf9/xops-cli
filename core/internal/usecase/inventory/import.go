package inventory

import (
	"context"
	"io"
	"maps"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/inventory/internal/invmutate"
	"github.com/wentf9/xops-cli/core/internal/usecase/inventory/internal/invresolve"
	"github.com/wentf9/xops-cli/core/ports"
)

// 导入调度契约类型定义（100% 零 v1 代码，经 ports.FormatImporter / inventory.ImportBundle 接入）。
type (
	// ImportSourceRequest 描述格式无关导入源请求（支持直接 ImportBundle 或经 FormatImporter 读取流）。
	ImportSourceRequest struct {
		Format, SourceName string
		Reader             io.Reader
		Bundle             algebraic.Option[inventory.ImportBundle]
		Risk               algebraic.Option[security.RiskLevel]
		Approval           algebraic.Option[gate.ApprovalSubmission]
		OperationStream    *events.OperationStream
	}
	// ApplyImportRequest 描述执行导入预检与 CAS 合并提交的请求。
	ApplyImportRequest struct {
		Source           ImportSourceRequest
		ExpectedRevision algebraic.Option[ports.Revision]
		DryRun           bool
		ScopeSummary     string
	}
	// ImportPreview 封装只读导入预检产出（基准 Revision、导入包与冲突报告）；零值恒无效。
	//
	//xops:opaque
	//xops:failclosed
	ImportPreview struct {
		baseRevision ports.Revision
		bundle       inventory.ImportBundle
		report       inventory.ImportReport
		valid        bool
	}
	// ImportResult 封装 ApplyImport 产出（最新 Revision、DurabilityOutcome、导入报告与是否落盘）；零值恒无效。
	//
	//xops:opaque
	//xops:failclosed
	ImportResult struct {
		revision       ports.Revision
		durability     algebraic.Option[ports.DurabilityOutcome]
		report         inventory.ImportReport
		applied, valid bool
	}
)

// ImportPreview 与 ImportResult 零值安全只读访问器。
func (p ImportPreview) IsValid() bool {
	return p.valid && p.baseRevision.IsValid() && p.bundle.IsValid()
}
func (p ImportPreview) IsZero() bool                                         { return !p.IsValid() }
func (p ImportPreview) BaseRevision() ports.Revision                         { return p.baseRevision }
func (p ImportPreview) Bundle() inventory.ImportBundle                       { return p.bundle }
func (p ImportPreview) Report() inventory.ImportReport                       { return p.report }
func (r ImportResult) IsValid() bool                                         { return r.valid && r.revision.IsValid() }
func (r ImportResult) IsZero() bool                                          { return !r.IsValid() }
func (r ImportResult) Revision() ports.Revision                              { return r.revision }
func (r ImportResult) Durability() algebraic.Option[ports.DurabilityOutcome] { return r.durability }
func (r ImportResult) Report() inventory.ImportReport                        { return r.report }
func (r ImportResult) Applied() bool                                         { return r.IsValid() && r.applied }

// SupportedImportFormats 返回当前服务已注册的全部导入格式名（字典序排序）。
func (s *Service) SupportedImportFormats() []string {
	if s == nil || !s.valid || len(s.importers) == 0 {
		return nil
	}
	return slices.Sorted(maps.Keys(s.importers))
}

// PlanImport 经 CapInspect 鉴权执行格式无关导入预检与跨命名空间 Tarjan DAG / s.maxJumpDepth 冲突核验（严格只读）。
func (s *Service) PlanImport(ctx context.Context, req ImportSourceRequest) (ImportPreview, error) {
	if err := invresolve.ValidateImportSource(req.Bundle, req.Format, req.Reader != nil, algebraic.None[ports.Revision]()); err != nil {
		closeIfNonNil(req.OperationStream)
		return ImportPreview{}, err
	}
	return runInspect(ctx, s, "plan_import", "plan inventory import", req.Risk, req.Approval, req.OperationStream, func(c context.Context) (ImportPreview, error) {
		snap, bundle, report, _, err := s.loadAndPlanImport(c, req, algebraic.None[ports.Revision]())
		return ImportPreview{baseRevision: snap.Revision(), bundle: bundle, report: report, valid: err == nil}, err
	})
}

// ApplyImport 经 CapMutate 鉴权执行统一导入调度、冲突失败关闭、跨命名空间 Tarjan DAG 校验与 CAS 提交。
func (s *Service) ApplyImport(ctx context.Context, req ApplyImportRequest) (ImportResult, error) {
	bundle, params, err := s.prepareApplyImport(ctx, req)
	if err != nil {
		closeIfNonNil(req.Source.OperationStream)
		return ImportResult{}, err
	}
	req.Source.Bundle = algebraic.Some(bundle)
	return runMutate(ctx, s, "apply_import", "", params, invresolve.PickIf(req.ScopeSummary != "", req.ScopeSummary, "apply inventory import"), req.Source.Risk, req.Source.Approval, req.Source.OperationStream, func(c context.Context, _ security.TraceID, _ security.OperationID) (ImportResult, string, string, error) {
		res, unkCode, err := s.execApplyImport(c, req)
		return res, unkCode, invresolve.ErrMsg(err), err
	})
}

func (s *Service) prepareApplyImport(ctx context.Context, req ApplyImportRequest) (bundle inventory.ImportBundle, params map[string]string, err error) {
	if err = s.requireStoreAndGate(ctx, req.Source.Risk); err == nil {
		err = invresolve.ValidateImportSource(req.Source.Bundle, req.Source.Format, req.Source.Reader != nil, req.ExpectedRevision)
	}
	if err == nil && s.gate.IsHalted() {
		err = gate.ErrGateHalted
	}
	if err == nil {
		bundle, err = s.resolveImportBundle(ctx, req.Source)
	}
	if err == nil {
		params, err = invmutate.ImportGateParams(bundle, req.Source.Format, req.Source.SourceName, req.DryRun)
	}
	return bundle, params, err
}

func (s *Service) loadAndPlanImport(ctx context.Context, src ImportSourceRequest, expRev algebraic.Option[ports.Revision]) (snap ports.InventorySnapshot, bundle inventory.ImportBundle, report inventory.ImportReport, openSSH []inventory.OpenSSHJumpNode, err error) {
	if bundle, err = s.resolveImportBundle(ctx, src); err == nil {
		snap, err = s.loadSnapshotAt(ctx, expRev)
	}
	if err == nil {
		openSSH, err = s.collectOpenSSHJumpNodes(ctx, snap.Graph().Nodes(), bundle.Nodes())
	}
	var enriched inventory.Graph
	if err == nil {
		g := snap.Graph()
		enriched, err = s.buildValidatedGraphWithOpenSSH(ctx, g, g.Hosts(), g.Identities(), g.Nodes(), openSSH)
	}
	if err == nil {
		report, err = inventory.PlanImport(enriched, bundle)
	}
	if err != nil {
		return snap, bundle, report, nil, err
	}
	// 基于合并后候选节点集 (existing ∪ bundleAdded) 重新计算跨命名空间可达 OpenSSH 闭包并按 s.maxJumpDepth 执行权威 Tarjan DAG 校验。
	invresolve.ReconcileImportDAGReport(&report, snap.Graph().Nodes(), bundle.Nodes(), openSSH, s.maxJumpDepth)
	return snap, bundle, report, openSSH, nil
}

func (s *Service) execApplyImport(ctx context.Context, req ApplyImportRequest) (ImportResult, string, error) {
	snap, bundle, report, openSSH, err := s.loadAndPlanImport(ctx, req.Source, req.ExpectedRevision)
	if err != nil {
		return ImportResult{}, "", err
	}
	baseRes := ImportResult{revision: snap.Revision(), report: report, valid: true}
	if report.HasConflicts() {
		return baseRes, "", domi18n.EF(ErrImportConflict, domi18n.KeyUCInvImportConflicts, domi18n.Int("count", report.ConflictCount))
	}
	if req.DryRun || report.AddCount == 0 {
		return baseRes, "", nil
	}
	hosts, idents, nodes := invresolve.MergeImportAssets(snap.Graph(), bundle, report)
	nextGraph, err := s.buildValidatedGraphWithOpenSSH(ctx, snap.Graph(), hosts, idents, nodes, openSSH)
	if err != nil {
		return baseRes, "", err
	}
	_, newRev, out, unkCode, err := s.commitGraphCAS(ctx, snap.Revision(), nextGraph, "import_missing_revision")
	if err != nil {
		return baseRes, unkCode, err
	}
	return ImportResult{revision: newRev, durability: algebraic.Some(out), report: report, applied: true, valid: true}, "", nil
}

func (s *Service) resolveImportBundle(ctx context.Context, req ImportSourceRequest) (z inventory.ImportBundle, err error) {
	if b, ok := req.Bundle.Get(); ok {
		return b, nil
	}
	fmtName := strings.ToLower(strings.TrimSpace(req.Format))
	imp, ok := s.importers[fmtName]
	if !ok {
		return z, domi18n.EF(ErrUnknownImportFormat, domi18n.KeyUCInvUnknownImportFmtVal, domi18n.BoundStr("format", fmtName))
	}
	bundle, err := imp.Import(ctx, invresolve.PickIf(strings.TrimSpace(req.SourceName) != "", req.SourceName, fmtName), req.Reader)
	if err != nil {
		return z, err
	}
	if !bundle.IsValid() {
		return z, domi18n.EF(inventory.ErrInvalidImportBundle, domi18n.KeyUCInvImportBundleInvalid, domi18n.BoundStr("format", fmtName))
	}
	return bundle, nil
}
