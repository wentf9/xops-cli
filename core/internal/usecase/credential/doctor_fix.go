package credential

import (
	"context"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/credential/internal/creddoctor"
)

// DoctorFix 白名单类别、动作状态、请求与报告类型别名（定义下沉至 creddoctor，保持零破坏重导出）。
type (
	DoctorFixClass               = creddoctor.DoctorFixClass
	DoctorFixStatus              = creddoctor.DoctorFixStatus
	DoctorFixAction              = creddoctor.DoctorFixAction
	VaultDirSpec                 = creddoctor.VaultDirSpec
	KeyFingerprintBackfillTarget = creddoctor.KeyFingerprintBackfillTarget
	DoctorFixRequest             = creddoctor.DoctorFixRequest
	DoctorFixReport              = creddoctor.DoctorFixReport
)

// DoctorFix 4 类确定性安全修复白名单类别与动作状态常量重导出。
const (
	DoctorFixClassInvalid        = creddoctor.DoctorFixClassInvalid
	DoctorFixClassPermissions    = creddoctor.DoctorFixClassPermissions
	DoctorFixClassAuditReconcile = creddoctor.DoctorFixClassAuditReconcile
	DoctorFixClassVaultPrune     = creddoctor.DoctorFixClassVaultPrune
	DoctorFixClassKeyFingerprint = creddoctor.DoctorFixClassKeyFingerprint

	DoctorFixStatusInvalid = creddoctor.DoctorFixStatusInvalid
	DoctorFixStatusPlanned = creddoctor.DoctorFixStatusPlanned
	DoctorFixStatusApplied = creddoctor.DoctorFixStatusApplied
	DoctorFixStatusNoOp    = creddoctor.DoctorFixStatusNoOp
	DoctorFixStatusSkipped = creddoctor.DoctorFixStatusSkipped
	DoctorFixStatusFailed  = creddoctor.DoctorFixStatusFailed
)

// ParseDoctorFixClass、ParseDoctorFixStatus 与 NewLocalizedDoctorFixAction 薄转发至 creddoctor。
func ParseDoctorFixClass(raw string) (DoctorFixClass, error) {
	return creddoctor.ParseDoctorFixClass(raw)
}
func ParseDoctorFixStatus(raw string) (DoctorFixStatus, error) {
	return creddoctor.ParseDoctorFixStatus(raw)
}
func NewLocalizedDoctorFixAction(class DoctorFixClass, status DoctorFixStatus, subject string, msg domi18n.Message, cause error) DoctorFixAction {
	return creddoctor.NewLocalizedDoctorFixAction(class, status, subject, msg, cause)
}

// DoctorFix 经 CapMutate 鉴权执行严格 4 类确定性安全修复白名单：
//  1. 经 PermissionTightener 收敛 ~/.xops、config.yaml 与离线凭据库目录/文件仅所有者权限；
//  2. 经 AuditReconcile 对账死亡进程 ~/.xops/run/<pid>.lock（AbortedByCrash）；
//  3. 经 VaultMaintenancePort.Prune 清理孤儿暂存与中断重加密残余（严禁触碰活跃 .lock）；
//  4. 经 KeySignerPort.InspectPrivateKeyFingerprint 补算已解锁加密私钥的 INV-F1 公钥指纹并单次 CAS 写回 InventoryStore。
//
// DryRun==true 时仅规划并统计各白名单类动作，严格零写副作用；原有 Doctor 保持 100% 只读（CapInspect）。
func (s *Service) DoctorFix(ctx context.Context, req DoctorFixRequest) (rep DoctorFixReport, gateErr error) {
	if req.OperationStream != nil {
		defer req.OperationStream.Close()
	}
	classes, explicitBackfills, err := s.validateDoctorFixCall(ctx, req)
	if err != nil {
		return DoctorFixReport{}, err
	}
	params := creddoctor.BuildDoctorFixGateParams(req.DryRun, req.Store, classes, explicitBackfills)
	effRisk := req.Risk.OrElse(security.RiskModerate)
	if !req.DryRun {
		effRisk = effRisk.Join(security.RiskModerate)
	}
	summary := pickIf(req.ScopeSummary != "", req.ScopeSummary, pickIf(req.DryRun, "doctor fix dry-run plan", "doctor fix whitelist repairs"))
	gateReq, err := buildMutateGateRequest("doctor_fix", "", params, effRisk, summary, req.Approval, req.OperationStream)
	if err != nil {
		return DoctorFixReport{}, domi18n.WrapSentinel(ErrInvalidRequest, err)
	}
	var emitter *OpEmitter
	var startedAt time.Time
	var termOutcome algebraic.Option[execution.ExecutionOutcome]
	returnedNormally := false
	defer func() {
		emitter.EmitFinal(ctx, security.CapabilityMutate, startedAt, termOutcome, returnedNormally, "doctor fix panicked", gateErr)
	}()
	gateErr = gate.WithAuthorized[security.CapMutate](ctx, s.gate, gateReq, func(authCtx context.Context, auth gate.Authorized[security.CapMutate]) error {
		startedAt = s.clock.Now().UTC().Round(0)
		emitter = NewOpEmitter(req.OperationStream, s.clock, toolCredential, auth.TraceID(), auth.OperationID(), "")
		emitter.EmitStarted(authCtx, security.CapabilityMutate, "doctor_fix", summary)
		var rErr error
		rep, termOutcome, rErr = s.execDoctorFix(authCtx, auth, req, classes, explicitBackfills)
		return rErr
	})
	returnedNormally = true
	return rep, gateErr
}

func (s *Service) validateDoctorFixCall(ctx context.Context, req DoctorFixRequest) ([]DoctorFixClass, map[inventory.IdentityID]secret.Ref, error) {
	if err := s.validateBaseCall(ctx, req.Risk); err != nil {
		return nil, nil, err
	}
	if rev, ok := req.ExpectedRevision.Get(); ok && !rev.IsValid() {
		return nil, nil, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "ExpectedRevision"))
	}
	classes, err := creddoctor.ResolveFixClasses(req.Classes)
	if err != nil {
		return nil, nil, err
	}
	backfills, err := creddoctor.ValidateBackfillTargets(req.KeyFingerprintBackfills)
	return classes, backfills, err
}

func (s *Service) execDoctorFix(
	ctx context.Context,
	//xops:borrowed
	auth gate.Authorized[security.CapMutate],
	req DoctorFixRequest,
	classes []DoctorFixClass,
	explicitBackfills map[inventory.IdentityID]secret.Ref,
) (DoctorFixReport, algebraic.Option[execution.ExecutionOutcome], error) {
	rep := DoctorFixReport{DryRun: req.DryRun}
	for _, cls := range classes {
		switch cls {
		case DoctorFixClassPermissions:
			creddoctor.ExecutePermissionTighten(creddoctor.TightenSpec{
				ScopedFS: s.scopedFS, Tightener: s.tightener,
				HomeDir: s.homeDir, ConfigFile: s.configFile, VaultDirs: s.vaultDirs, DryRun: req.DryRun,
			}, &rep)
		case DoctorFixClassAuditReconcile:
			runLabel := ""
			if rd, ok := s.runDir.Get(); ok {
				runLabel = rd.String()
			}
			creddoctor.ExecuteAuditReconcile(ctx, s.auditReconcile, runLabel, req.DryRun, &rep)
		case DoctorFixClassVaultPrune:
			targets := creddoctor.CollectPruneTargets(req.Store, s.defaultVaultStore, s.vaultControl, s.vaultControlRouter, s.resolveVaultControl)
			creddoctor.ExecuteVaultPrune(ctx, targets, req.DryRun, &rep)
		case DoctorFixClassKeyFingerprint:
			termOut, err := creddoctor.ExecuteKeyFingerprintBackfill(ctx, auth, creddoctor.KeyFingerprintBackfillDeps{
				Store: s.store, KeySigner: s.keySigner, ResolveKnownStores: s.resolveAuthoritativeKnownStores,
				UncertainDurability: ErrUncertainDurability, OutcomeUnknownErr: ErrSagaUncertain,
				ExpectedRevision: req.ExpectedRevision, DryRun: req.DryRun, ExplicitTargets: explicitBackfills,
			}, &rep)
			if err != nil {
				return rep, termOut, err
			}
		}
	}
	return rep, algebraic.None[execution.ExecutionOutcome](), nil
}
