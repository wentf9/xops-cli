package sesspriv

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
	"strconv"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/cmdbind"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessapi"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessplan"
	"github.com/wentf9/xops-cli/core/ports"
)

type EscalationEval struct {
	Risk      security.RiskLevel
	Verdict   algebraic.Option[security.Verdict]
	Floor     algebraic.Option[security.GuardrailDecision]
	Escalated bool
}

type PrivilegeGateInput struct {
	Policy          gate.GuardrailPolicy
	Pool            *pool.Pool
	Plan            plan.SealedConnectionPlan
	Resolved        ResolvedPrivilegePlan
	PasswordRef     algebraic.Option[secret.Ref]
	PromptMode      ports.PrivilegePromptMode
	ForwardAgent    algebraic.Option[inventory.AgentSpec]
	ForwardX11      sessplan.ForwardX11Resolution
	TargetHop       plan.HopSpec
	NodeID          string
	Paths           []string
	RecursivePaths  []string
	LexicalScope    algebraic.Option[security.ScopeSnapshot]
	Risk            algebraic.Option[security.RiskLevel]
	StrictPaths     bool
	SpillEnabled    bool
	SpillArtifactID string
	Canonicalize    gate.CanonicalizeFunc
	Approver        ports.ApprovalPort
	Stream          *events.OperationStream
	ExtraParams     map[string]string
}

func BuildPrivilegeGateRequest(in PrivilegeGateInput) (gate.GateRequest[security.CapExecute], error) {
	if err := validateSpillArtifactID(in.SpillEnabled, in.SpillArtifactID); err != nil {
		return algebraic.Zero[gate.GateRequest[security.CapExecute]](), err
	}
	cmdDig, err := in.Resolved.CommandDigest()
	if err != nil {
		return algebraic.Zero[gate.GateRequest[security.CapExecute]](), err
	}
	wdOpt := in.Resolved.Command.WorkDir()
	paths, recPaths := buildSessionLexicalPaths(in.Paths, in.RecursivePaths, wdOpt, in.SpillEnabled)
	eval, err := EvaluatePrivilegeEscalationScope(in.Policy, in.Risk, in.LexicalScope, in.TargetHop, in.NodeID, paths, recPaths)
	if err != nil {
		return algebraic.Zero[gate.GateRequest[security.CapExecute]](), err
	}
	if in.ForwardX11.ElevateDangerous {
		eval.Risk = eval.Risk.Join(security.RiskDangerous)
	}
	params := buildPrivilegeGateParams(in, eval.Escalated)
	gateIn := sessplan.GateReqInput{
		Plan: in.Plan, TargetHop: in.TargetHop, NodeID: in.NodeID, Action: "exec_privileged",
		Summary:      fmt.Sprintf("%s: %s", in.Resolved.MethodLabel(), in.Resolved.Command.RedactedSummary()),
		AuditCommand: in.Resolved.Command.AuditCommandPayload(),
		Risk:         eval.Risk, Verdict: eval.Verdict, CmdDigest: algebraic.Some(cmdDig), Paths: paths, RecursivePaths: recPaths,
		CommandTexts:  in.Resolved.Command.CommandTexts(),
		Params:        params,
		DecisionFloor: eval.Floor, Canonicalize: in.Canonicalize, Approver: in.Approver, Stream: in.Stream,
	}
	canonIn := SessionCanonicalizeInput{
		Pool: in.Pool, Plan: in.Plan, Inner: in.Canonicalize,
		WorkDir: wdOpt, StrictPaths: in.StrictPaths, Spill: in.SpillEnabled, SpillArtifactID: in.SpillArtifactID,
	}
	if NeedsSessionCanonicalizer(canonIn) {
		preReq, preErr := sessplan.BuildGateReq[security.CapExecute](gateIn)
		if preErr != nil {
			return algebraic.Zero[gate.GateRequest[security.CapExecute]](), preErr
		}
		canonIn.BaseBinding = preReq.Binding()
		gateIn.Canonicalize = MakeSessionCanonicalizer(canonIn)
	}
	return sessplan.BuildGateReq[security.CapExecute](gateIn)
}

func buildPrivilegeGateParams(in PrivilegeGateInput, escalated bool) map[string]string {
	targetUser := "root"
	if u, ok := in.Resolved.TargetUser.Get(); ok && u.IsValid() {
		targetUser = u.String()
	}
	params := map[string]string{
		"user":                   in.TargetHop.Username().String(),
		"privilege_method":       in.Resolved.MethodLabel(),
		"target_user":            targetUser,
		"non_interactive":        strconv.FormatBool(in.Resolved.NonInteractive),
		"scope_escalated":        strconv.FormatBool(escalated),
		"privilege_password_ref": formatPrivilegePasswordRef(in.PasswordRef),
		"privilege_prompt_mode":  in.PromptMode.BindingString(),
		"prompt_pattern":         formatPrivilegePromptPattern(in.Resolved.PromptPattern),
		"privilege_timeout":      formatPrivilegeTimeout(in.Resolved.Timeout),
	}
	if in.SpillEnabled {
		params["spill_mode"] = "remote_cache"
	}
	maps.Copy(params, in.ExtraParams)
	sessplan.AppendForwardAgentParams(params, in.ForwardAgent)
	sessplan.AppendForwardX11Params(params, in.ForwardX11)
	return params
}

func buildSessionLexicalPaths(basePaths, baseRec []string, wdOpt algebraic.Option[pathalg.RemotePath], spill bool) (paths, recPaths []string) {
	paths = slices.Clone(basePaths)
	recPaths = slices.Clone(baseRec)
	if wd, ok := wdOpt.Get(); ok && wd.IsValid() && !slices.Contains(paths, wd.String()) {
		paths = append(paths, wd.String())
	}
	if spill && !slices.Contains(paths, RemoteSpillLexicalPlaceholder) {
		paths = append(paths, RemoteSpillLexicalPlaceholder)
	}
	return paths, recPaths
}

func formatPrivilegePasswordRef(refOpt algebraic.Option[secret.Ref]) string {
	if ref, ok := refOpt.Get(); ok && ref.IsValid() {
		return "ref:" + ref.String()
	}
	return "none"
}

func formatPrivilegePromptPattern(patOpt algebraic.Option[string]) string {
	if pat, ok := patOpt.Get(); ok && pat != "" {
		sum := sha256.Sum256([]byte(pat))
		return "sha256:" + hex.EncodeToString(sum[:])
	}
	return "default"
}

func formatPrivilegeTimeout(durOpt algebraic.Option[algebraic.Duration]) string {
	if d, ok := durOpt.Get(); ok && d.IsPositive() {
		return d.String()
	}
	return "default"
}

func EvaluatePrivilegeEscalationScope(
	pol gate.GuardrailPolicy,
	reqRisk algebraic.Option[security.RiskLevel],
	lexOpt algebraic.Option[security.ScopeSnapshot],
	targetHop plan.HopSpec,
	nodeID string,
	paths, recursivePaths []string,
) (EscalationEval, error) {
	scopedPaths, anyProt, err := pol.MatchScopedPaths(paths, recursivePaths)
	if err != nil {
		return EscalationEval{}, domi18n.WrapSentinel(sessplan.ErrInvalidRequest, err)
	}
	effRisk := security.RiskDangerous.Join(reqRisk.OrElse(security.RiskSafe))
	if anyProt {
		effRisk = effRisk.Join(pol.ProtectedPathRisk())
	}
	mkSnap := func(verdict security.Verdict, risk security.RiskLevel, dec security.GuardrailDecision) (security.ScopeSnapshot, error) {
		return security.NewScopeSnapshot(security.ScopeSnapshotSpec{
			Capability: security.CapabilityExecute, TargetNode: nodeID, Endpoint: algebraic.Some(targetHop.Endpoint()),
			Verdict: verdict, Risk: risk, Decision: dec, Paths: scopedPaths,
		})
	}
	if lex, hasLex := lexOpt.Get(); hasLex {
		return evaluateWithLexicalScope(lex, effRisk, mkSnap)
	}
	needApp, e1 := security.NewDecisionNeedApproval(effRisk, "privilege escalation requires approval")
	canSnap, e2 := mkSnap(security.VerdictAllow, effRisk, needApp)
	baseSnap, e3 := mkSnap(security.VerdictAllow, reqRisk.OrElse(security.RiskModerate), security.NewDecisionAllow("pre-escalation baseline"))
	if err := cmp.Or(e1, e2, e3); err != nil {
		return EscalationEval{}, err
	}
	return EscalationEval{Risk: effRisk, Escalated: security.CanonicalScopeEscalated(baseSnap, canSnap)}, nil
}

func evaluateWithLexicalScope(
	lex security.ScopeSnapshot,
	effRisk security.RiskLevel,
	mkSnap func(security.Verdict, security.RiskLevel, security.GuardrailDecision) (security.ScopeSnapshot, error),
) (EscalationEval, error) {
	if lex.Verdict().Denied() || lex.Decision().Kind() == security.DecisionKindDeny {
		return EscalationEval{}, domi18n.EF(sessplan.ErrEscalationScopeChanged, domi18n.KeyUCSessEscalationDrift, domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyUCSessReasonLexDenied)))
	}
	effRisk = effRisk.Join(lex.Risk())
	if lexNA, ok := lex.Decision().(*security.DecisionNeedApproval); ok && lexNA.IsValid() {
		effRisk = effRisk.Join(lexNA.Risk())
	}
	needApp, e1 := security.NewDecisionNeedApproval(effRisk, "privilege escalation requires approval")
	canDec := security.JoinDecisions(lex.Decision(), needApp)
	canSnap, e2 := mkSnap(lex.Verdict().Meet(security.VerdictAllow), effRisk, canDec)
	if err := cmp.Or(e1, e2); err != nil {
		return EscalationEval{}, err
	}
	escRes := security.InspectScopeEscalation(lex, canSnap)
	if hasScopeDriftOrTighten(escRes) {
		return EscalationEval{}, domi18n.EF(sessplan.ErrEscalationScopeChanged, domi18n.KeyUCSessEscalationDrift, domi18n.BoundStr("reason", fmt.Sprintf("%v", escRes.Reasons())))
	}
	out := EscalationEval{Risk: effRisk, Verdict: algebraic.Some(lex.Verdict())}
	if escRes.Escalated() || hasUncoveredCanonicalPath(lex.Paths(), canSnap.Paths()) {
		out.Floor, out.Escalated = algebraic.Some(canDec), true
		return out, nil
	}
	if lex.Decision().Kind() != security.DecisionKindAllow {
		out.Floor = algebraic.Some(lex.Decision())
	}
	return out, nil
}

func hasUncoveredCanonicalPath(lexical, canonical []security.ScopedPath) bool {
	return slices.ContainsFunc(canonical, func(cp security.ScopedPath) bool {
		return !slices.ContainsFunc(lexical, func(lp security.ScopedPath) bool {
			return lp.Path() == cp.Path() && (!cp.IsRecursive() || lp.IsRecursive())
		})
	})
}

func hasScopeDriftOrTighten(r security.ScopeEscalationResult) bool {
	return r.HasReason(security.EscalationInvalidInput) || r.HasReason(security.EscalationCapabilityDrift) ||
		r.HasReason(security.EscalationTargetNodeDrift) || r.HasReason(security.EscalationEndpointDrift) ||
		r.HasReason(security.EscalationVerdictTightened)
}

type SessionGateInput struct {
	Pool            *pool.Pool
	Plan            plan.SealedConnectionPlan
	TargetHop       plan.HopSpec
	NodeID          string
	Action          string
	Summary         string
	Command         algebraic.Option[cmdbind.Target]
	Subsystem       string
	ForwardAgent    sessplan.ForwardAgentResolution
	ForwardX11      sessplan.ForwardX11Resolution
	StrictPaths     bool
	SpillEnabled    bool
	SpillArtifactID string
	Risk            algebraic.Option[security.RiskLevel]
	Approver        ports.ApprovalPort
	OperationStream *events.OperationStream
}

func BuildSessionGateReq(in SessionGateInput) (gate.GateRequest[security.CapExecute], algebraic.Option[algebraic.Duration], error) {
	var cmdDigOpt algebraic.Option[security.Digest]
	var timeoutOpt algebraic.Option[algebraic.Duration]
	if err := validateSpillArtifactID(in.SpillEnabled, in.SpillArtifactID); err != nil {
		return algebraic.Zero[gate.GateRequest[security.CapExecute]](), timeoutOpt, err
	}
	var wdOpt algebraic.Option[pathalg.RemotePath]
	var cmdTexts []string
	var auditCmd string
	if tgt, hasCmd := in.Command.Get(); hasCmd {
		dig, dErr := tgt.Digest(sessplan.ErrInvalidRequest)
		if dErr != nil {
			return algebraic.Zero[gate.GateRequest[security.CapExecute]](), timeoutOpt, dErr
		}
		cmdDigOpt, timeoutOpt, wdOpt, cmdTexts = algebraic.Some(dig), tgt.Timeout(), tgt.WorkDir(), tgt.CommandTexts()
		auditCmd = tgt.AuditCommandPayload()
	} else if in.Subsystem != "" {
		cmdTexts = []string{in.Subsystem}
		auditCmd = "subsystem:" + in.Subsystem
	}
	effRisk := security.RiskModerate.Join(in.Risk.OrElse(security.RiskSafe))
	if in.ForwardAgent.ElevateDangerous || in.ForwardX11.ElevateDangerous {
		effRisk = effRisk.Join(security.RiskDangerous)
	}
	params := buildSessionGateParams(in)
	paths, recPaths := buildSessionLexicalPaths(nil, nil, wdOpt, in.SpillEnabled)
	gateIn := sessplan.GateReqInput{
		Plan: in.Plan, TargetHop: in.TargetHop, NodeID: in.NodeID, Action: in.Action, Summary: in.Summary, AuditCommand: auditCmd, Risk: effRisk,
		CmdDigest: cmdDigOpt, CommandTexts: cmdTexts, Params: params, Paths: paths, RecursivePaths: recPaths,
		Approver: in.Approver, Stream: in.OperationStream,
	}
	req, err := sessplan.BuildGateReq[security.CapExecute](gateIn)
	if err != nil {
		return req, timeoutOpt, err
	}
	canonIn := SessionCanonicalizeInput{
		Pool: in.Pool, Plan: in.Plan, BaseBinding: req.Binding(),
		WorkDir: wdOpt, StrictPaths: in.StrictPaths, Spill: in.SpillEnabled, SpillArtifactID: in.SpillArtifactID,
	}
	if !NeedsSessionCanonicalizer(canonIn) {
		return req, timeoutOpt, nil
	}
	gateIn.Canonicalize = MakeSessionCanonicalizer(canonIn)
	canReq, cErr := sessplan.BuildGateReq[security.CapExecute](gateIn)
	return canReq, timeoutOpt, cErr
}

func buildSessionGateParams(in SessionGateInput) map[string]string {
	params := map[string]string{"user": in.TargetHop.Username().String()}
	if in.Subsystem != "" {
		params["subsystem"] = in.Subsystem
	}
	if in.ForwardAgent.Enabled {
		params["forward_agent"] = "enabled"
		sessplan.AppendForwardAgentParams(params, in.ForwardAgent.AgentSpec)
	}
	sessplan.AppendForwardX11Params(params, in.ForwardX11)
	if in.SpillEnabled {
		params["spill_mode"] = "remote_cache"
	}
	return params
}

func BuildPrivilegedGateReq(
	pol gate.GuardrailPolicy,
	p *pool.Pool,
	strictPaths bool,
	spillPlan ResolvedSpillPlan,
	req sessapi.PrivilegeExecRequest,
	resolved ResolvedPrivilegePlan,
	targetHop plan.HopSpec,
	nodeID string,
) (gate.GateRequest[security.CapExecute], error) {
	return BuildPrivilegeGateRequest(PrivilegeGateInput{
		Policy: pol, Pool: p, Plan: req.Plan, Resolved: resolved,
		PasswordRef: req.PasswordRef, PromptMode: req.PromptMode,
		ForwardAgent: req.ForwardAgent, ForwardX11: sessplan.ForwardX11ResolutionFromSpec(req.ForwardX11),
		TargetHop: targetHop, NodeID: nodeID,
		Paths: req.Paths, RecursivePaths: req.RecursivePaths,
		LexicalScope: req.LexicalScope, Risk: req.Risk,
		StrictPaths: strictPaths, SpillEnabled: spillPlan.Enabled, SpillArtifactID: spillPlan.ArtifactID,
		Canonicalize: req.Canonicalize, Approver: req.Approver, Stream: req.OperationStream,
	})
}
