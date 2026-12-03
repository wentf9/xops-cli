package credential

import (
	"context"
	"errors"
	"fmt"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/credential/internal/credutil"
	"github.com/wentf9/xops-cli/core/ports"
)

// FindReferencesRequest 描述查询单个凭据引用在全图 6 位置与 Pending 租约占用情况的请求。
type FindReferencesRequest struct {
	Ref             secret.Ref
	ExtraPending    []inventory.PendingSecretRef
	Risk            algebraic.Option[security.RiskLevel]
	Approval        algebraic.Option[gate.ApprovalSubmission]
	OperationStream *events.OperationStream
}

// DeleteSecretRequest 描述删除单条 Vault 凭据的授权请求（强制先过 6 位置 + Pending 零引用校验）。
type DeleteSecretRequest struct {
	Ref             secret.Ref
	ExtraPending    []inventory.PendingSecretRef
	ScopeSummary    string
	Risk            algebraic.Option[security.RiskLevel]
	Approval        algebraic.Option[gate.ApprovalSubmission]
	OperationStream *events.OperationStream
}

// GCUnreferencedRequest 描述批量安全回收候选凭据列表的授权请求（有引用项自动保留，绝不误删）。
type GCUnreferencedRequest struct {
	Candidates      []secret.Ref
	ExtraPending    []inventory.PendingSecretRef
	ScopeSummary    string
	Risk            algebraic.Option[security.RiskLevel]
	Approval        algebraic.Option[gate.ApprovalSubmission]
	OperationStream *events.OperationStream
}

// GCUnreferencedResult 封装批量安全回收的结果摘要（区分已删除、仍被引用保留与缺失项）。
type GCUnreferencedResult struct {
	Deleted  []secret.Ref
	Retained []RetainedSecret
	Missing  []secret.Ref
}

// RetainedSecret 描述因仍存在 6 位置或 Pending 引用而被安全保留的凭据条目。
type RetainedSecret struct {
	Ref        secret.Ref
	References []inventory.SecretReference
}

// FindReferences 经 CapInspect 鉴权扫描全图 6 位置与活跃 Pending 租约，返回占用 req.Ref 的全部引用。
func (s *Service) FindReferences(ctx context.Context, req FindReferencesRequest) ([]inventory.SecretReference, error) {
	if req.OperationStream != nil {
		defer req.OperationStream.Close()
	}
	if err := s.validateBaseCall(ctx, req.Risk); err != nil {
		return nil, err
	}
	if s.store == nil {
		return nil, ErrStoreUnavailable
	}
	if !req.Ref.IsValid() {
		return nil, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "Ref"))
	}
	gateReq, err := buildInspectGateRequest(
		"find_secret_references", "", map[string]string{"secret_ref": req.Ref.String()},
		req.Risk.OrElse(security.RiskSafe), "find secret references "+req.Ref.String(), req.Approval, req.OperationStream,
	)
	if err != nil {
		return nil, domi18n.WrapSentinel(ErrInvalidRequest, err)
	}
	var refs []inventory.SecretReference
	err = gate.WithAuthorized[security.CapInspect](ctx, s.gate, gateReq, func(authCtx context.Context, _ gate.Authorized[security.CapInspect]) error {
		snap, lErr := s.store.Load(authCtx)
		if lErr != nil {
			return lErr
		}
		pending, pErr := s.collectPendingRefs(req.ExtraPending)
		if pErr != nil {
			return pErr
		}
		refs = snap.Graph().FindSecretReferences(req.Ref, pending...)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return refs, nil
}

// DeleteSecret 经 CapMutate 鉴权删除单条 Vault 凭据；
// 删除前强制重载资产图并执行 6 位置（AuthPassword..ProfilePrivilege）+ SecretLocPending 零引用核验，
// 任一位置存在引用均严格失败关闭返回 *SecretReferencedError 且绝不调用 Vault.Delete。
func (s *Service) DeleteSecret(ctx context.Context, req DeleteSecretRequest) error {
	if req.OperationStream != nil {
		defer req.OperationStream.Close()
	}
	if err := s.validateBaseCall(ctx, req.Risk); err != nil {
		return err
	}
	if s.store == nil {
		return ErrStoreUnavailable
	}
	if !req.Ref.IsValid() {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "Ref"))
	}
	summary := pickIf(req.ScopeSummary != "", req.ScopeSummary, "delete secret "+req.Ref.String())
	effRisk := credutil.EnforceMinRisk(security.RiskDangerous, req.Risk)
	gateReq, err := buildMutateGateRequest(
		"vault_delete_secret", "", map[string]string{"secret_ref": req.Ref.String()},
		effRisk, summary, req.Approval, req.OperationStream,
	)
	if err != nil {
		return domi18n.WrapSentinel(ErrInvalidRequest, err)
	}
	return gate.WithAuthorized[security.CapMutate](ctx, s.gate, gateReq, func(authCtx context.Context, auth gate.Authorized[security.CapMutate]) error {
		snap, lErr := s.store.Load(authCtx)
		if lErr != nil {
			return lErr
		}
		pending, pErr := s.collectPendingRefs(req.ExtraPending)
		if pErr != nil {
			return pErr
		}
		canGC, refs := snap.Graph().CanGCSecret(req.Ref, pending...)
		if !canGC {
			return newSecretReferencedError(req.Ref, refs)
		}
		delErr := s.vault.Delete(authCtx, req.Ref)
		if delErr != nil && !errors.Is(delErr, ports.ErrSecretNotFound) && credutil.ClassifyVaultDeleteError(delErr) == fsm.SideEffectOutcomeUnknown {
			reportUnknownAuditOutcome(auth, "vault_delete_outcome_unknown", delErr.Error())
		}
		return delErr
	})
}

// GCUnreferencedSecrets 对去重排序后的候选凭据执行 6 位置 + Pending 零引用核验并安全删除无引用凭据，
// 任何仍被占用的凭据均保留在 Retained 列表中而不报错中止；即使 Candidates 为空也必须经 Gate 过闸遵守 Halted 熔断器。
func (s *Service) GCUnreferencedSecrets(ctx context.Context, req GCUnreferencedRequest) (GCUnreferencedResult, error) {
	if req.OperationStream != nil {
		defer req.OperationStream.Close()
	}
	if err := s.validateBaseCall(ctx, req.Risk); err != nil {
		return GCUnreferencedResult{}, err
	}
	if s.store == nil {
		return GCUnreferencedResult{}, ErrStoreUnavailable
	}
	candidates, err := credutil.CanonicalizeSecretRefs(req.Candidates, ErrInvalidRequest)
	if err != nil {
		return GCUnreferencedResult{}, err
	}
	summary := pickIf(req.ScopeSummary != "", req.ScopeSummary, fmt.Sprintf("gc %d candidate secrets", len(candidates)))
	effRisk := credutil.EnforceMinRisk(security.RiskModerate, req.Risk)
	gateReq, err := buildMutateGateRequest("vault_gc_secrets", "", nil, effRisk, summary, req.Approval, req.OperationStream)
	if err != nil {
		return GCUnreferencedResult{}, domi18n.WrapSentinel(ErrInvalidRequest, err)
	}
	var out GCUnreferencedResult
	err = gate.WithAuthorized[security.CapMutate](ctx, s.gate, gateReq, func(authCtx context.Context, auth gate.Authorized[security.CapMutate]) error {
		if len(candidates) == 0 {
			return nil
		}
		var deleteAttempted bool
		var runErr error
		out, deleteAttempted, runErr = s.gcCandidatesAuthorized(authCtx, candidates, req.ExtraPending)
		if runErr != nil && deleteAttempted && (len(out.Deleted) > 0 || credutil.ClassifyVaultDeleteError(runErr) == fsm.SideEffectOutcomeUnknown) {
			reportUnknownAuditOutcome(auth, "vault_gc_partial_or_unknown", runErr.Error())
		}
		return runErr
	})
	return out, err
}

func (s *Service) gcCandidatesAuthorized(
	ctx context.Context,
	candidates []secret.Ref,
	extraPending []inventory.PendingSecretRef,
) (GCUnreferencedResult, bool, error) {
	snap, err := s.store.Load(ctx)
	if err != nil {
		return GCUnreferencedResult{}, false, err
	}
	pending, err := s.collectPendingRefs(extraPending)
	if err != nil {
		return GCUnreferencedResult{}, false, err
	}
	res, gcErr := GCUnreferencedOnGraph(ctx, s.vault, snap.Graph(), candidates, pending)
	return res, true, gcErr
}

// GCUnreferencedOnGraph 基于已加载的资产图 g 与活跃 Pending 集合，对去重排序后的候选凭据执行 6 位置+Pending
// 零引用核验并删除无引用条目（供 credential 与 inventory 后置 GC / 暂存清理统一复用）。
func GCUnreferencedOnGraph(
	ctx context.Context,
	vault ports.SecretVault,
	g inventory.Graph,
	candidates []secret.Ref,
	pending []inventory.PendingSecretRef,
) (GCUnreferencedResult, error) {
	uniq, err := credutil.CanonicalizeSecretRefs(candidates, ErrInvalidRequest)
	if err != nil || len(uniq) == 0 {
		return GCUnreferencedResult{}, err
	}
	var res GCUnreferencedResult
	for _, ref := range uniq {
		canGC, refs := g.CanGCSecret(ref, pending...)
		if !canGC {
			res.Retained = append(res.Retained, RetainedSecret{Ref: ref, References: refs})
			continue
		}
		delErr := vault.Delete(ctx, ref)
		switch {
		case delErr == nil:
			res.Deleted = append(res.Deleted, ref)
		case errors.Is(delErr, ports.ErrSecretNotFound):
			res.Missing = append(res.Missing, ref)
		default:
			return res, delErr
		}
	}
	return res, nil
}

func reportUnknownAuditOutcome(auth gate.Authorized[security.CapMutate], code, detail string) {
	if code == "" || !auth.IsValid() {
		return
	}
	if unk, err := execution.NewOutcomeUnknown(execution.ExecPhaseRunning, code, detail); err == nil {
		_ = auth.ReportOutcome(unk)
	}
}

// ReplaceSecretRefInGraph 以纯函数方式将资产图全部 6 位置（含 Profile.PrivilegePasswordRef）中等于 oldRef 的凭据引用替换为 newRef，
// 完整保留私钥指纹绑定、AuthComposite 嵌套结构、Profiles、DefaultIdentity、各实体 SyncSource 与全图不变量，返回新图与替换计数（薄转发至 credutil.ReplaceSecretRefInGraph）。
func ReplaceSecretRefInGraph(g inventory.Graph, oldRef, newRef secret.Ref) (inventory.Graph, int, error) {
	return credutil.ReplaceSecretRefInGraph(g, oldRef, newRef, ErrInvalidRequest)
}
