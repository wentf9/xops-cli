package credential

import (
	"context"
	"errors"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/credential/internal/credutil"
	"github.com/wentf9/xops-cli/core/ports"
)

//xops:syncclosure
func (s *Service) runVaultControlMutation(
	ctx context.Context,
	action string,
	resolvedStore string,
	req VaultControlRequest,
	run func(authCtx context.Context) error,
) (gateErr error) {
	var params map[string]string
	defaultSummary := action
	if resolvedStore != "" {
		params = map[string]string{"store": resolvedStore}
		defaultSummary = action + " " + resolvedStore
	}
	summary := pickIf(req.ScopeSummary != "", req.ScopeSummary, defaultSummary)
	effRisk := credutil.EnforceMinRisk(security.RiskModerate, req.Risk)
	gateReq, err := buildMutateGateRequest(action, "", params, effRisk, summary, req.Approval, req.OperationStream)
	if err != nil {
		return domi18n.WrapSentinel(ErrInvalidRequest, err)
	}
	var emitter *OpEmitter
	var startedAt time.Time
	returnedNormally := false
	defer func() {
		emitter.EmitFinal(ctx, security.CapabilityMutate, startedAt, algebraic.None[execution.ExecutionOutcome](), returnedNormally, "vault control panicked", gateErr)
	}()
	gateErr = gate.WithAuthorized[security.CapMutate](ctx, s.gate, gateReq, func(authCtx context.Context, auth gate.Authorized[security.CapMutate]) error {
		startedAt = s.clock.Now().UTC().Round(0)
		emitter = NewOpEmitter(req.OperationStream, s.clock, toolCredential, auth.TraceID(), auth.OperationID(), "")
		emitter.EmitStarted(authCtx, security.CapabilityMutate, action, summary)
		return run(authCtx)
	})
	returnedNormally = true
	return gateErr
}

func (s *Service) validateBaseCall(ctx context.Context, risk algebraic.Option[security.RiskLevel]) error {
	if s == nil || !s.valid {
		return ErrServiceNotInitialized
	}
	if ctx == nil {
		return ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if r, ok := risk.Get(); ok && !r.IsValid() {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "RiskLevel"))
	}
	return nil
}

func (s *Service) validateControlCall(ctx context.Context, store string, risk algebraic.Option[security.RiskLevel]) (ports.VaultControlPort, string, error) {
	if err := s.validateBaseCall(ctx, risk); err != nil {
		return nil, "", err
	}
	return s.resolveVaultControl(store)
}

func (s *Service) validateInteractionCall(ctx context.Context, prompt ports.SecretPromptRequest) error {
	if s == nil || !s.valid {
		return ErrServiceNotInitialized
	}
	if ctx == nil {
		return ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !prompt.IsValid() {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "SecretPromptRequest"))
	}
	if s.interaction == nil || !s.interaction.CanInteract() {
		return domi18n.WrapSentinel(ErrInteractionUnavailable, ports.ErrInteractionUnavailable)
	}
	return nil
}

func (s *Service) validateInteractiveControlCall(ctx context.Context, req InteractiveVaultControlRequest, allowConfirm bool) (ports.VaultControlPort, string, error) {
	ctrl, resolvedStore, err := s.validateControlCall(ctx, req.Store, req.Risk)
	if err != nil {
		return nil, "", err
	}
	if !req.Prompt.IsValid() {
		return nil, "", domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "Prompt"))
	}
	if cp, ok := req.ConfirmPrompt.Get(); ok {
		if !allowConfirm {
			return nil, "", domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonNotSupported, domi18n.Str("feature", "ConfirmPrompt"))
		}
		if !cp.IsValid() {
			return nil, "", domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "ConfirmPrompt"))
		}
	}
	return ctrl, resolvedStore, nil
}

// GateTargetBinding 封装门控 OperationBinding 的目标节点绑定模式（全局 / 单节点 / 多节点集合，类型别名下沉至 credutil）。
type GateTargetBinding = credutil.GateTargetBinding

// GlobalGateTarget / SingleNodeGateTarget / MultiNodeGateTarget 构造强类型门控目标绑定（薄转发至 credutil）。
func GlobalGateTarget() GateTargetBinding { return credutil.GlobalGateTarget() }
func SingleNodeGateTarget(nodeID string) GateTargetBinding {
	return credutil.SingleNodeGateTarget(nodeID)
}
func MultiNodeGateTarget(nodeIDs ...string) GateTargetBinding {
	return credutil.MultiNodeGateTarget(nodeIDs...)
}

// EnforceMinRisk 按风险并半格施加单调风险下界，阻断调用方传 RiskSafe 降级绕过审批（薄转发至 credutil）。
func EnforceMinRisk(minRisk security.RiskLevel, reqRisk algebraic.Option[security.RiskLevel]) security.RiskLevel {
	return credutil.EnforceMinRisk(minRisk, reqRisk)
}

// BuildGateRequestWithTarget 按显式目标绑定模式 GateTargetBinding 构造强类型 GateRequest[C]（薄转发至 credutil）。
func BuildGateRequestWithTarget[C security.Capability](
	capKind security.CapabilityKind,
	tool, action string,
	target GateTargetBinding,
	params map[string]string,
	risk security.RiskLevel,
	summary string,
	approval algebraic.Option[gate.ApprovalSubmission],
	stream *events.OperationStream,
) (gate.GateRequest[C], error) {
	return credutil.BuildGateRequestWithTarget[C](capKind, tool, action, target, params, risk, summary, approval, stream)
}

// BuildGateRequest 构造强类型 GateRequest[C]，供 credential 与 inventory 用例共享统一能力绑定与门控装配
// （薄转发至 credutil.BuildGateRequest）。
func BuildGateRequest[C security.Capability](
	capKind security.CapabilityKind,
	tool, action, nodeID string,
	params map[string]string,
	risk security.RiskLevel,
	summary string,
	approval algebraic.Option[gate.ApprovalSubmission],
	stream *events.OperationStream,
) (gate.GateRequest[C], error) {
	return credutil.BuildGateRequest[C](capKind, tool, action, nodeID, params, risk, summary, approval, stream)
}

// DiffGraphAffectedNodeIDs 计算资产图 before -> after 的完整物理效应受影响节点闭包（薄转发至 credutil）。
func DiffGraphAffectedNodeIDs(before, after inventory.Graph, extraNodes ...inventory.NodeID) []inventory.NodeID {
	return credutil.DiffGraphAffectedNodeIDs(before, after, extraNodes...)
}

// CheckGraphMutationBaseline 在 CommitCAS 前对全图差分效应闭包执行外层授权基线守恒复核（薄转发至 credutil）。
func CheckGraphMutationBaseline(
	before, after inventory.Graph,
	extraNodes []inventory.NodeID,
	baseline gate.AuthorizedBaseline,
) error {
	return credutil.CheckGraphMutationBaseline(before, after, extraNodes, baseline)
}

// ReportOutcomeUnknown 在写路径结果未知或半提交时向 Gate 上报 execution.OutcomeUnknown 并返回对应的 Option 供终态事件复用
// （薄转发至 credutil.ReportOutcomeUnknown）。
func ReportOutcomeUnknown(
	//xops:borrowed
	auth gate.Authorized[security.CapMutate],
	code, detail string,
) algebraic.Option[execution.ExecutionOutcome] {
	return credutil.ReportOutcomeUnknown(auth, code, detail)
}

func buildInspectGateRequest(
	action, nodeID string,
	params map[string]string,
	risk security.RiskLevel,
	summary string,
	approval algebraic.Option[gate.ApprovalSubmission],
	stream *events.OperationStream,
) (gate.GateRequest[security.CapInspect], error) {
	return BuildGateRequest[security.CapInspect](security.CapabilityInspect, toolCredential, action, nodeID, params, risk, summary, approval, stream)
}

func buildMutateGateRequest(
	action, nodeID string,
	params map[string]string,
	risk security.RiskLevel,
	summary string,
	approval algebraic.Option[gate.ApprovalSubmission],
	stream *events.OperationStream,
) (gate.GateRequest[security.CapMutate], error) {
	return BuildGateRequest[security.CapMutate](security.CapabilityMutate, toolCredential, action, nodeID, params, risk, summary, approval, stream)
}

// OpEmitter 封装单次用例操作向可选 OperationStream 发射生命周期与状态机转移事件的共享辅助器（供 credential 与 inventory 复用；
// 类型别名，定义下沉至 credutil.OpEmitter）。
type OpEmitter = credutil.OpEmitter

// NewOpEmitter 构造绑定单次操作标识的 OpEmitter；若 stream 或 clock 为 nil 则返回 nil（全部方法安全空操作）。
// tool 为空时回退为 toolCredential，终态失败事件经 classifyOpErrorCode 分类错误码。
func NewOpEmitter(
	stream *events.OperationStream,
	clock ports.Clock,
	tool string,
	traceID security.TraceID,
	opID security.OperationID,
	nodeLabel string,
) *OpEmitter {
	return credutil.NewOpEmitter(stream, clock, pickIf(tool != "", tool, toolCredential), traceID, opID, nodeLabel, classifyOpErrorCode)
}

func classifyOpErrorCode(tool string, err error) string {
	switch {
	case errors.Is(err, ErrUncertainDurability):
		return "uncertain_durability"
	case errors.Is(err, ErrSagaUncertain):
		return "saga_uncertain"
	case errors.Is(err, ErrSagaRolledBack):
		return "saga_rolled_back"
	case errors.Is(err, ErrSecretStillReferenced):
		return "secret_still_referenced"
	case errors.Is(err, ports.ErrAuditPostWrite):
		return "audit_post_write_failed"
	case errors.Is(err, gate.ErrGateHalted):
		return "gate_halted"
	default:
		return tool + "_error"
	}
}
