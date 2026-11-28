package sessplan

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
	"strconv"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/cmdtexts"
	"github.com/wentf9/xops-cli/core/ports"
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

// BuildGateReq 基于规划参数构造 OperationBinding 与对应能力的 gate.GateRequest[C]。
func BuildGateReq[C security.Capability](in GateReqInput) (gate.GateRequest[C], error) {
	binding, err := security.NewOperationBinding(security.OperationBindingSpec{
		Capability: security.CapabilityKindOf[C](), Tool: "ssh", Action: in.Action, NodeID: in.NodeID, Endpoint: algebraic.Some(in.TargetHop.Endpoint()),
		CanonicalPaths: in.Paths, RecursivePaths: in.RecursivePaths, CommandDigest: in.CmdDigest, PlanDigest: algebraic.Some(in.Plan.PlanDigest().SecurityDigest()), Parameters: in.Params,
	})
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

// EscalationEval 封装提权执行的作用域单调折叠评估结果。
type EscalationEval struct {
	Risk      security.RiskLevel
	Verdict   algebraic.Option[security.Verdict]
	Floor     algebraic.Option[security.GuardrailDecision]
	Escalated bool
}

// PrivilegeGateInput 封装构造提权执行 gate.GateRequest[security.CapExecute] 所需的只读输入；
// 支持具体三态 PrivilegeRequest 与 method=auto 待探测策略两类输入（均经 CommandTexts 黑名单与 RiskDangerous 下限门控），
// 并将脱敏口令引用、交互口令开关、自定义提示正则摘要与外层提权超时完整纳入 OperationBinding.Parameters 防 Round-2 篡改。
type PrivilegeGateInput struct {
	Policy           gate.GuardrailPolicy
	Plan             plan.SealedConnectionPlan
	Privilege        ports.PrivilegeRequest
	MethodLabel      string
	Command          execution.CommandPlan
	TargetUser       algebraic.Option[option.Username]
	NonInteractive   bool
	PasswordRef      algebraic.Option[secret.Ref]
	PromptPassword   bool
	PromptPattern    algebraic.Option[string]
	PrivilegeTimeout algebraic.Option[algebraic.Duration]
	TargetHop        plan.HopSpec
	NodeID           string
	Paths            []string
	RecursivePaths   []string
	LexicalScope     algebraic.Option[security.ScopeSnapshot]
	Risk             algebraic.Option[security.RiskLevel]
	Canonicalize     gate.CanonicalizeFunc
	Approval         algebraic.Option[gate.ApprovalSubmission]
	Stream           *events.OperationStream
}

// BuildPrivilegeGateRequest 计算命令摘要、提取内存期 CommandTexts、折叠提权作用域并构造 CapExecute 门控请求。
func BuildPrivilegeGateRequest(in PrivilegeGateInput) (gate.GateRequest[security.CapExecute], error) {
	meta := extractPrivilegeGateMeta(in)
	cmdDig, err := meta.cmd.Digest()
	if err != nil {
		return ZeroVal[gate.GateRequest[security.CapExecute]](), err
	}
	paths := slices.Clone(in.Paths)
	if wd, ok := meta.cmd.WorkDir().Get(); ok && wd.IsValid() && !slices.Contains(paths, wd.String()) {
		paths = append(paths, wd.String())
	}
	eval, err := EvaluatePrivilegeEscalationScope(in.Policy, in.Risk, in.LexicalScope, in.TargetHop, in.NodeID, paths, in.RecursivePaths)
	if err != nil {
		return ZeroVal[gate.GateRequest[security.CapExecute]](), err
	}
	targetUser := "root"
	if u, ok := meta.targetUser.Get(); ok && u.IsValid() {
		targetUser = u.String()
	}
	return BuildGateReq[security.CapExecute](GateReqInput{
		Plan: in.Plan, TargetHop: in.TargetHop, NodeID: in.NodeID, Action: "exec_privileged",
		Summary: fmt.Sprintf("%s: %s", meta.methodLabel, meta.cmd.RedactedSummary()),
		Risk:    eval.Risk, Verdict: eval.Verdict, CmdDigest: algebraic.Some(cmdDig), Paths: paths, RecursivePaths: in.RecursivePaths,
		CommandTexts: cmdtexts.FromCommandPlan(meta.cmd),
		Params: map[string]string{
			"user":                   in.TargetHop.Username().String(),
			"privilege_method":       meta.methodLabel,
			"target_user":            targetUser,
			"non_interactive":        strconv.FormatBool(meta.nonInteractive),
			"scope_escalated":        strconv.FormatBool(eval.Escalated),
			"privilege_password_ref": formatPrivilegePasswordRef(in.PasswordRef),
			"prompt_password":        strconv.FormatBool(in.PromptPassword),
			"prompt_pattern":         formatPrivilegePromptPattern(meta.promptPattern),
			"privilege_timeout":      formatPrivilegeTimeout(meta.timeout),
		},
		DecisionFloor: eval.Floor, Canonicalize: in.Canonicalize, Approval: in.Approval, Stream: in.Stream,
	})
}

type privilegeGateMeta struct {
	cmd            execution.CommandPlan
	methodLabel    string
	targetUser     algebraic.Option[option.Username]
	nonInteractive bool
	promptPattern  algebraic.Option[string]
	timeout        algebraic.Option[algebraic.Duration]
}

func extractPrivilegeGateMeta(in PrivilegeGateInput) privilegeGateMeta {
	if in.Privilege.IsValid() {
		return privilegeGateMeta{
			cmd:            in.Privilege.Command(),
			methodLabel:    in.Privilege.Method().String(),
			targetUser:     in.Privilege.TargetUser(),
			nonInteractive: in.Privilege.NonInteractive(),
			promptPattern:  in.Privilege.PromptPattern(),
			timeout:        in.Privilege.Timeout(),
		}
	}
	return privilegeGateMeta{
		cmd:            in.Command,
		methodLabel:    in.MethodLabel,
		targetUser:     in.TargetUser,
		nonInteractive: in.NonInteractive,
		promptPattern:  in.PromptPattern,
		timeout:        in.PrivilegeTimeout,
	}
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

// EvaluatePrivilegeEscalationScope 经 Gate.Policy().MatchScopedPaths 注入真实受保护分区并按有界安全格
// 单调折叠 Verdict(Meet)/Risk(Join)/Decision(Join)，绝不放松前置 LexicalScope 的 Deny 或更高风险，
// 同时经 security.InspectScopeEscalation 与路径覆盖校验拦截身份漂移、受保护重定向与跨路径替换。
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
		return EscalationEval{}, domi18n.WrapSentinel(ErrInvalidRequest, err)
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
	if err := FirstNonNilErr(e1, e2, e3); err != nil {
		return EscalationEval{}, err
	}
	return EscalationEval{Risk: effRisk, Escalated: security.CanonicalScopeEscalated(baseSnap, canSnap)}, nil
}

func evaluateWithLexicalScope(lex security.ScopeSnapshot, effRisk security.RiskLevel, mkSnap func(security.Verdict, security.RiskLevel, security.GuardrailDecision) (security.ScopeSnapshot, error)) (EscalationEval, error) {
	if lex.Verdict().Denied() || lex.Decision().Kind() == security.DecisionKindDeny {
		return EscalationEval{}, domi18n.EF(ErrEscalationScopeChanged, domi18n.KeyUCSessEscalationDrift, domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyUCSessReasonLexDenied)))
	}
	effRisk = effRisk.Join(lex.Risk())
	if lexNA, ok := lex.Decision().(*security.DecisionNeedApproval); ok && lexNA.IsValid() {
		effRisk = effRisk.Join(lexNA.Risk())
	}
	needApp, e1 := security.NewDecisionNeedApproval(effRisk, "privilege escalation requires approval")
	canDec := security.JoinDecisions(lex.Decision(), needApp)
	canSnap, e2 := mkSnap(lex.Verdict().Meet(security.VerdictAllow), effRisk, canDec)
	if err := FirstNonNilErr(e1, e2); err != nil {
		return EscalationEval{}, err
	}
	escRes := security.InspectScopeEscalation(lex, canSnap)
	if hasScopeDriftOrTighten(escRes) {
		return EscalationEval{}, domi18n.EF(ErrEscalationScopeChanged, domi18n.KeyUCSessEscalationDrift, domi18n.BoundStr("reason", fmt.Sprintf("%v", escRes.Reasons())))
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
