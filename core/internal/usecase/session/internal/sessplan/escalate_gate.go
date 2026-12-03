package sessplan

import (
	"maps"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
)

// GateReqInput 描述构造强类型 gate.GateRequest[C] 所需的全部只读规划参数。
type GateReqInput struct {
	Plan                    plan.SealedConnectionPlan
	TargetHop               plan.HopSpec
	NodeID, Action, Summary string
	Risk                    security.RiskLevel
	Verdict                 algebraic.Option[security.Verdict]
	CmdDigest               algebraic.Option[security.Digest]
	Paths, RecursivePaths   []string
	CommandTexts            []string // 仅评估期内存借用的黑名单匹配命令文本，严禁写入 OperationBinding/审计/事件流
	Params                  map[string]string
	DecisionFloor           algebraic.Option[security.GuardrailDecision]
	Canonicalize            gate.CanonicalizeFunc
	Approval                algebraic.Option[gate.ApprovalSubmission]
	Stream                  *events.OperationStream
}

// BuildGateReq 基于规划参数经 plan.BindPlanTarget 统一回填槽位、策略主体、端点与计划摘要并构造 gate.GateRequest[C]。
func BuildGateReq[C security.Capability](in GateReqInput) (gate.GateRequest[C], error) {
	boundSpec, err := plan.BindPlanTarget(in.Plan, in.NodeID, security.OperationBindingSpec{
		Capability: security.CapabilityKindOf[C](), Tool: "ssh", Action: in.Action,
		CanonicalPaths: in.Paths, RecursivePaths: in.RecursivePaths, CommandDigest: in.CmdDigest, Parameters: in.Params,
	})
	if err != nil {
		return ZeroVal[gate.GateRequest[C]](), err
	}
	binding, err := security.NewOperationBinding(boundSpec)
	if err != nil {
		return ZeroVal[gate.GateRequest[C]](), err
	}
	return gate.NewGateRequest[C](gate.GateRequestSpec[C]{
		Binding: binding, Risk: in.Risk, Verdict: in.Verdict, DecisionFloor: in.DecisionFloor, ScopeSummary: in.Summary,
		Paths: in.Paths, RecursivePaths: in.RecursivePaths, CommandTexts: in.CommandTexts, Canonicalize: in.Canonicalize, Approval: in.Approval, OperationStream: in.Stream,
	})
}

// BuildMuxGateReq 构造 ControlMaster 启停/控制面操作的 gate.GateRequest[C]。
func BuildMuxGateReq[C security.Capability](
	connPlan plan.SealedConnectionPlan,
	targetHop plan.HopSpec,
	nodeID, action string,
	sockPath pathalg.LocalSourcePath,
	effMaster option.ControlMasterMode,
	risk security.RiskLevel,
	extra map[string]string,
	approval algebraic.Option[gate.ApprovalSubmission],
	stream *events.OperationStream,
) (gate.GateRequest[C], error) {
	params := map[string]string{"socket_path": sockPath.String(), "effective_master": effMaster.String(), "effective_persist": targetHop.Transport().ControlPolicy().EffectivePersist().String()}
	maps.Copy(params, extra)
	return BuildGateReq[C](GateReqInput{
		Plan: connPlan, TargetHop: targetHop, NodeID: nodeID, Action: action, Summary: action + " on " + nodeID + " (" + sockPath.String() + ")",
		Risk: risk, Params: params, Approval: approval, Stream: stream,
	})
}
