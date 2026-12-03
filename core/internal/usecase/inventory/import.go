package inventory

import (
	"context"
	"maps"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/inventory/internal/invmutate"
	"github.com/wentf9/xops-cli/core/internal/usecase/inventory/internal/invresolve"
	"github.com/wentf9/xops-cli/core/ports"
)

// 导入与声明式同步调度契约类型别名（定义下沉至 invmutate，100% 零 v1 代码）。
type (
	ImportSourceRequest = invmutate.ImportSourceRequest
	ApplyImportRequest  = invmutate.ApplyImportRequest
)

type (
	// ImportPreview 封装只读导入/同步预检产出（基准 Revision、导入包与冲突/变更报告）；零值恒无效。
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

// PlanImport 经 CapInspect 鉴权执行格式无关导入与声明式同步预检（支持 FileFormatImporter 与 MCP/strict_agent 沙箱隔离，严格只读）。
func (s *Service) PlanImport(ctx context.Context, req ImportSourceRequest) (ImportPreview, error) {
	mode, err := invmutate.ValidateImportRequest(req, algebraic.None[ports.Revision](), s != nil && s.valid && s.isStrictAgentOrMCP())
	if err != nil {
		closeIfNonNil(req.OperationStream)
		return ImportPreview{}, err
	}
	return runInspect(ctx, s, "plan_import", "plan inventory import", req.Risk, req.Approval, req.OperationStream, func(c context.Context) (ImportPreview, error) {
		prep, rErr := invmutate.ResolveImportBundle(c, s.importers, req, mode)
		if rErr != nil {
			return ImportPreview{}, rErr
		}
		snap, pErr := s.loadSnapshotAt(c, algebraic.None[ports.Revision]())
		if pErr != nil {
			return ImportPreview{}, pErr
		}
		planRes, pErr := s.planImportOnGraph(c, snap.Graph(), prep)
		return ImportPreview{baseRevision: snap.Revision(), bundle: prep.Bundle, report: planRes.Report, valid: pErr == nil}, pErr
	})
}

// ApplyImport 经 CapMutate 鉴权（绑定 sync_mode/sync_source/follow_includes/symlink_policy/payload_digest 防 INV-E4 重放）执行导入/同步预检、
// 全量受影响节点门控与删节点保护校验及 CAS 提交。
func (s *Service) ApplyImport(ctx context.Context, req ApplyImportRequest) (ImportResult, error) {
	prep, params, err := s.prepareApplyImport(ctx, req)
	if err != nil {
		closeIfNonNil(req.Source.OperationStream)
		return ImportResult{}, err
	}
	return runMutate(ctx, s, "apply_import", "", params, invresolve.PickIf(req.ScopeSummary != "", req.ScopeSummary, "apply inventory import"), req.Source.Risk, req.Source.Approval, req.Source.OperationStream, func(c context.Context, _ security.TraceID, _ security.OperationID) (ImportResult, string, string, error) {
		res, unkCode, err := s.execApplyImport(c, req, prep)
		return res, unkCode, invresolve.ErrMsg(err), err
	})
}

func (s *Service) prepareApplyImport(ctx context.Context, req ApplyImportRequest) (prep invmutate.PreparedImportSource, params map[string]string, err error) {
	if err = s.requireStoreAndGate(ctx, req.Source.Risk); err != nil {
		return prep, nil, err
	}
	mode, err := invmutate.ValidateImportRequest(req.Source, req.ExpectedRevision, s.isStrictAgentOrMCP())
	if err != nil {
		return prep, nil, err
	}
	if s.gate.IsHalted() {
		return prep, nil, gate.ErrGateHalted
	}
	if prep, err = invmutate.ResolveImportBundle(ctx, s.importers, req.Source, mode); err != nil {
		return prep, nil, err
	}
	params, err = invmutate.ImportGateParams(prep.Bundle, invmutate.ImportGateParamsSpec{
		Format: prep.Format, SourceName: prep.SourceName, FilePath: prep.FilePath,
		SyncMode: prep.SyncMode, SyncScope: prep.SyncScope, MergePolicy: prep.MergePolicy,
		FollowIncludes: prep.FollowIncludes, SymlinkPolicy: prep.SymlinkPolicy, DryRun: req.DryRun,
	})
	return prep, params, err
}

func (s *Service) planImportOnGraph(ctx context.Context, g inventory.Graph, prep invmutate.PreparedImportSource) (inventory.ImportPlanResult, error) {
	enriched, err := s.buildValidatedGraph(ctx, g, g.Hosts(), g.Identities(), g.Profiles(), g.DefaultIdentity(), g.Nodes())
	if err != nil {
		return inventory.ImportPlanResult{}, err
	}
	return inventory.ComputeImportPlan(enriched, prep.Bundle, inventory.ImportPlanOptions{
		SyncMode:          prep.SyncMode,
		SyncScope:         prep.SyncScope,
		MaxJumpDepth:      s.maxJumpDepth,
		GlobalProxy:       s.globalOptions.Proxy(),
		ActiveEnrollNodes: s.snapshotActiveEnrollNodes(),
		AdHocRules:        algebraic.Some(s.guardAdHocRules),
		MergePolicy:       prep.MergePolicy,
	})
}

func (s *Service) execApplyImport(ctx context.Context, req ApplyImportRequest, prep invmutate.PreparedImportSource) (ImportResult, string, error) {
	snap, err := s.loadSnapshotAt(ctx, req.ExpectedRevision)
	if err != nil {
		return ImportResult{}, "", err
	}
	planRes, err := s.planImportOnGraph(ctx, snap.Graph(), prep)
	if err != nil {
		return ImportResult{}, "", err
	}
	baseRes := ImportResult{revision: snap.Revision(), report: planRes.Report, valid: true}
	if planRes.Report.HasConflicts() {
		return baseRes, "", domi18n.EF(ErrImportConflict, domi18n.KeyUCInvImportConflicts, domi18n.Int("count", planRes.Report.ConflictCount))
	}
	if req.DryRun || !planRes.Report.HasChanges() {
		return baseRes, "", nil
	}
	if err := invmutate.CheckImportAffectedNodeGuards(snap.Graph(), planRes, s.buildMutationGuardInput()); err != nil {
		return baseRes, "", err
	}
	nextGraph, err := s.buildValidatedGraph(ctx, snap.Graph(), planRes.Hosts, planRes.Identities, snap.Graph().Profiles(), snap.Graph().DefaultIdentity(), planRes.Nodes)
	if err != nil {
		return baseRes, "", err
	}
	_, newRev, out, unkCode, err := s.commitGraphCAS(ctx, snap.Revision(), nextGraph, "import_missing_revision")
	if err != nil {
		return baseRes, unkCode, err
	}
	return ImportResult{revision: newRev, durability: algebraic.Some(out), report: planRes.Report, applied: true, valid: true}, "", nil
}
