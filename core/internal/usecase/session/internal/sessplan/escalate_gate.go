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
	"github.com/wentf9/xops-cli/core/ports"
)

type GateReqInput struct {
	Plan                    plan.SealedConnectionPlan
	TargetHop               plan.HopSpec
	NodeID, Action, Summary string
	AuditCommand            string
	Risk                    security.RiskLevel
	Verdict                 algebraic.Option[security.Verdict]
	CmdDigest               algebraic.Option[security.Digest]
	Paths, RecursivePaths   []string
	CommandTexts            []string
	Params                  map[string]string
	DecisionFloor           algebraic.Option[security.GuardrailDecision]
	Canonicalize            gate.CanonicalizeFunc
	Approver                ports.ApprovalPort
	Stream                  *events.OperationStream
}

func BuildGateReq[C security.Capability](in GateReqInput) (gate.GateRequest[C], error) {
	boundSpec, err := plan.BindPlanTarget(in.Plan, in.NodeID, security.OperationBindingSpec{
		Capability: security.CapabilityKindOf[C](), Tool: "ssh", Action: in.Action,
		CanonicalPaths: in.Paths, RecursivePaths: in.RecursivePaths, CommandDigest: in.CmdDigest, Parameters: in.Params,
	})
	if err != nil {
		return algebraic.Zero[gate.GateRequest[C]](), err
	}
	binding, err := security.NewOperationBinding(boundSpec)
	if err != nil {
		return algebraic.Zero[gate.GateRequest[C]](), err
	}
	return gate.NewGateRequest[C](gate.GateRequestSpec[C]{
		Binding: binding, Risk: in.Risk, Verdict: in.Verdict, DecisionFloor: in.DecisionFloor, ScopeSummary: in.Summary, AuditCommand: in.AuditCommand,
		Paths: in.Paths, RecursivePaths: in.RecursivePaths, CommandTexts: in.CommandTexts, Canonicalize: in.Canonicalize, Approver: in.Approver, OperationStream: in.Stream,
	})
}

func BuildMuxGateReq[C security.Capability](
	connPlan plan.SealedConnectionPlan,
	targetHop plan.HopSpec,
	nodeID, action string,
	sockPath pathalg.LocalSourcePath,
	effMaster option.ControlMasterMode,
	risk security.RiskLevel,
	extra map[string]string,
	approver ports.ApprovalPort,
	stream *events.OperationStream,
) (gate.GateRequest[C], error) {
	params := map[string]string{"socket_path": sockPath.String(), "effective_master": effMaster.String(), "effective_persist": targetHop.Transport().ControlPolicy().EffectivePersist().String()}
	maps.Copy(params, extra)
	return BuildGateReq[C](GateReqInput{
		Plan: connPlan, TargetHop: targetHop, NodeID: nodeID, Action: action, Summary: action + " on " + nodeID + " (" + sockPath.String() + ")",
		Risk: risk, Params: params, Approver: approver, Stream: stream,
	})
}
