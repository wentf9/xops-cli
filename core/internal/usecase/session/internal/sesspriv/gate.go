package sesspriv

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
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/cmdtexts"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessapi"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessplan"
	"github.com/wentf9/xops-cli/core/ports"
)

// EscalationEval 封装提权执行的作用域单调折叠评估结果。
type EscalationEval struct {
	Risk      security.RiskLevel
	Verdict   algebraic.Option[security.Verdict]
	Floor     algebraic.Option[security.GuardrailDecision]
	Escalated bool
}

// PrivilegeGateInput 封装构造提权执行 gate.GateRequest[security.CapExecute] 所需的只读输入；
// 支持具体三态 PrivilegeRequest 与 method=auto 待探测策略两类输入（均经 CommandTexts 黑名单与 RiskDangerous 下限门控），
// 并将脱敏口令引用、交互提示策略、自定义提示正则摘要、外层提权超时与 Agent 转发目标身份完整纳入 OperationBinding.Parameters 防 Round-2 篡改。
type PrivilegeGateInput struct {
	Policy           gate.GuardrailPolicy
	Plan             plan.SealedConnectionPlan
	Privilege        ports.PrivilegeRequest
	MethodLabel      string
	Command          execution.CommandPlan
	TargetUser       algebraic.Option[option.Username]
	NonInteractive   bool
	PasswordRef      algebraic.Option[secret.Ref]
	PromptMode       ports.PrivilegePromptMode
	PromptPattern    algebraic.Option[string]
	PrivilegeTimeout algebraic.Option[algebraic.Duration]
	ForwardAgent     algebraic.Option[inventory.AgentSpec]
	TargetHop        plan.HopSpec
	NodeID           string
	Paths            []string
	RecursivePaths   []string
	LexicalScope     algebraic.Option[security.ScopeSnapshot]
	Risk             algebraic.Option[security.RiskLevel]
	Canonicalize     gate.CanonicalizeFunc
	WrapCanonicalize func(baseBinding security.OperationBinding, inner gate.CanonicalizeFunc) gate.CanonicalizeFunc
	Approval         algebraic.Option[gate.ApprovalSubmission]
	Stream           *events.OperationStream
	ExtraParams      map[string]string
}

// BuildPrivilegeGateRequest 计算命令摘要、提取内存期 CommandTexts、折叠提权作用域并构造 CapExecute 门控请求。
func BuildPrivilegeGateRequest(in PrivilegeGateInput) (gate.GateRequest[security.CapExecute], error) {
	meta := extractPrivilegeGateMeta(in)
	cmdDig, err := meta.cmd.Digest()
	if err != nil {
		return sessplan.ZeroVal[gate.GateRequest[security.CapExecute]](), err
	}
	paths := slices.Clone(in.Paths)
	if wd, ok := meta.cmd.WorkDir().Get(); ok && wd.IsValid() && !slices.Contains(paths, wd.String()) {
		paths = append(paths, wd.String())
	}
	eval, err := EvaluatePrivilegeEscalationScope(in.Policy, in.Risk, in.LexicalScope, in.TargetHop, in.NodeID, paths, in.RecursivePaths)
	if err != nil {
		return sessplan.ZeroVal[gate.GateRequest[security.CapExecute]](), err
	}
	targetUser := "root"
	if u, ok := meta.targetUser.Get(); ok && u.IsValid() {
		targetUser = u.String()
	}
	params := map[string]string{
		"user":                   in.TargetHop.Username().String(),
		"privilege_method":       meta.methodLabel,
		"target_user":            targetUser,
		"non_interactive":        strconv.FormatBool(meta.nonInteractive),
		"scope_escalated":        strconv.FormatBool(eval.Escalated),
		"privilege_password_ref": formatPrivilegePasswordRef(in.PasswordRef),
		"privilege_prompt_mode":  in.PromptMode.BindingString(),
		"prompt_pattern":         formatPrivilegePromptPattern(meta.promptPattern),
		"privilege_timeout":      formatPrivilegeTimeout(meta.timeout),
	}
	maps.Copy(params, in.ExtraParams)
	sessplan.AppendForwardAgentParams(params, in.ForwardAgent)
	gateIn := sessplan.GateReqInput{
		Plan: in.Plan, TargetHop: in.TargetHop, NodeID: in.NodeID, Action: "exec_privileged",
		Summary: fmt.Sprintf("%s: %s", meta.methodLabel, meta.cmd.RedactedSummary()),
		Risk:    eval.Risk, Verdict: eval.Verdict, CmdDigest: algebraic.Some(cmdDig), Paths: paths, RecursivePaths: in.RecursivePaths,
		CommandTexts:  cmdtexts.FromCommandPlan(meta.cmd),
		Params:        params,
		DecisionFloor: eval.Floor, Canonicalize: in.Canonicalize, Approval: in.Approval, Stream: in.Stream,
	}
	if in.WrapCanonicalize != nil {
		preReq, preErr := sessplan.BuildGateReq[security.CapExecute](gateIn)
		if preErr != nil {
			return sessplan.ZeroVal[gate.GateRequest[security.CapExecute]](), preErr
		}
		gateIn.Canonicalize = in.WrapCanonicalize(preReq.Binding(), in.Canonicalize)
	}
	return sessplan.BuildGateReq[security.CapExecute](gateIn)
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
	if err := sessplan.FirstNonNilErr(e1, e2, e3); err != nil {
		return EscalationEval{}, err
	}
	return EscalationEval{Risk: effRisk, Escalated: security.CanonicalScopeEscalated(baseSnap, canSnap)}, nil
}

func evaluateWithLexicalScope(lex security.ScopeSnapshot, effRisk security.RiskLevel, mkSnap func(security.Verdict, security.RiskLevel, security.GuardrailDecision) (security.ScopeSnapshot, error)) (EscalationEval, error) {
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
	if err := sessplan.FirstNonNilErr(e1, e2); err != nil {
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

// SessionGateInput 封装普通命令/子系统/交互会话构造 CapExecute 门控请求所需的只读输入。
type SessionGateInput struct {
	Pool            *pool.Pool
	Plan            plan.SealedConnectionPlan
	TargetHop       plan.HopSpec
	NodeID          string
	Action          string
	Summary         string
	Command         algebraic.Option[execution.CommandPlan]
	Subsystem       string
	ForwardAgent    sessplan.ForwardAgentResolution
	SpillEnabled    bool
	Risk            algebraic.Option[security.RiskLevel]
	Approval        algebraic.Option[gate.ApprovalSubmission]
	OperationStream *events.OperationStream
}

// BuildSessionGateReq 构造普通会话（Exec/Interactive/Subsystem/ExecWithSpill）的 CapExecute 门控请求与可选命令超时。
func BuildSessionGateReq(in SessionGateInput) (gate.GateRequest[security.CapExecute], algebraic.Option[algebraic.Duration], error) {
	var cmdDigOpt algebraic.Option[security.Digest]
	var timeoutOpt algebraic.Option[algebraic.Duration]
	var cmdTexts []string
	if cmd, hasCmd := in.Command.Get(); hasCmd {
		dig, dErr := cmd.Digest()
		if dErr != nil {
			return sessplan.ZeroVal[gate.GateRequest[security.CapExecute]](), timeoutOpt, dErr
		}
		cmdDigOpt, timeoutOpt, cmdTexts = algebraic.Some(dig), cmd.Timeout(), cmdtexts.FromCommandPlan(cmd)
	} else if in.Subsystem != "" {
		cmdTexts = []string{in.Subsystem}
	}
	effRisk := security.RiskModerate.Join(in.Risk.OrElse(security.RiskSafe))
	if in.ForwardAgent.ElevateDangerous {
		effRisk = effRisk.Join(security.RiskDangerous)
	}
	params := map[string]string{"user": in.TargetHop.Username().String()}
	if in.Subsystem != "" {
		params["subsystem"] = in.Subsystem
	}
	if in.ForwardAgent.Enabled {
		params["forward_agent"] = "enabled"
		sessplan.AppendForwardAgentParams(params, in.ForwardAgent.AgentSpec)
	}
	var spillPaths []string
	if in.SpillEnabled {
		params["spill_mode"] = "remote_cache"
		spillPaths = []string{RemoteSpillLexicalPlaceholder}
	}
	req, err := sessplan.BuildGateReq[security.CapExecute](sessplan.GateReqInput{
		Plan: in.Plan, TargetHop: in.TargetHop, NodeID: in.NodeID, Action: in.Action, Summary: in.Summary, Risk: effRisk,
		CmdDigest: cmdDigOpt, CommandTexts: cmdTexts, Params: params, Paths: spillPaths, RecursivePaths: spillPaths, Approval: in.Approval, Stream: in.OperationStream,
	})
	if err != nil || !in.SpillEnabled {
		return req, timeoutOpt, err
	}
	canFn := MakeRemoteSpillCanonicalizer(in.Pool, in.Plan, req.Binding(), nil)
	spillReq, sErr := gate.NewGateRequest[security.CapExecute](gate.GateRequestSpec[security.CapExecute]{
		Binding: req.Binding(), Risk: req.Risk(), ScopeSummary: req.ScopeSummary(),
		Paths: spillPaths, RecursivePaths: spillPaths, CommandTexts: cmdTexts,
		Canonicalize: canFn, Approval: in.Approval, OperationStream: in.OperationStream,
	})
	return spillReq, timeoutOpt, sErr
}

// BuildPrivilegedExecGateReq 从 PrivilegeExecRequest 与归一化提权规划构造 CapExecute 门控请求。
func BuildPrivilegedExecGateReq(
	pol gate.GuardrailPolicy,
	req sessapi.PrivilegeExecRequest,
	resolved ResolvedPrivilegePlan,
	targetHop plan.HopSpec,
	nodeID string,
) (gate.GateRequest[security.CapExecute], error) {
	return BuildPrivilegeGateRequest(PrivilegeGateInput{
		Policy: pol, Plan: req.Plan, Privilege: resolved.Concrete.OrElse(sessplan.ZeroVal[ports.PrivilegeRequest]()),
		MethodLabel: resolved.MethodLabel, Command: resolved.Command, TargetUser: resolved.TargetUser, NonInteractive: resolved.NonInteractive,
		PasswordRef: req.PasswordRef, PromptMode: req.PromptMode, PromptPattern: resolved.PromptPattern, PrivilegeTimeout: resolved.Timeout,
		ForwardAgent: req.ForwardAgent, TargetHop: targetHop, NodeID: nodeID, Paths: req.Paths, RecursivePaths: req.RecursivePaths,
		LexicalScope: req.LexicalScope, Risk: req.Risk, Canonicalize: req.Canonicalize, Approval: req.Approval, Stream: req.OperationStream,
	})
}

// BuildPrivilegedSpillGateReq 构造携带远端输出落盘占位符与二次规范化组合器的提权执行 CapExecute 门控请求。
func BuildPrivilegedSpillGateReq(
	pol gate.GuardrailPolicy,
	p *pool.Pool,
	req sessapi.PrivilegeExecRequest,
	resolved ResolvedPrivilegePlan,
	targetHop plan.HopSpec,
	nodeID string,
) (gate.GateRequest[security.CapExecute], error) {
	paths := append(append([]string(nil), req.Paths...), RemoteSpillLexicalPlaceholder)
	recPaths := append(append([]string(nil), req.RecursivePaths...), RemoteSpillLexicalPlaceholder)
	return BuildPrivilegeGateRequest(PrivilegeGateInput{
		Policy: pol, Plan: req.Plan, Privilege: resolved.Concrete.OrElse(sessplan.ZeroVal[ports.PrivilegeRequest]()),
		MethodLabel: resolved.MethodLabel, Command: resolved.Command, TargetUser: resolved.TargetUser, NonInteractive: resolved.NonInteractive,
		PasswordRef: req.PasswordRef, PromptMode: req.PromptMode, PromptPattern: resolved.PromptPattern, PrivilegeTimeout: resolved.Timeout,
		ForwardAgent: req.ForwardAgent, TargetHop: targetHop, NodeID: nodeID, Paths: paths, RecursivePaths: recPaths,
		LexicalScope: req.LexicalScope, Risk: req.Risk, Canonicalize: req.Canonicalize,
		WrapCanonicalize: func(baseBinding security.OperationBinding, inner gate.CanonicalizeFunc) gate.CanonicalizeFunc {
			return MakeRemoteSpillCanonicalizer(p, req.Plan, baseBinding, inner)
		},
		Approval: req.Approval, Stream: req.OperationStream,
		ExtraParams: map[string]string{"spill_mode": "remote_cache"},
	})
}
