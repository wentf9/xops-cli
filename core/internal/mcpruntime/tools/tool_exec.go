package tools

import (
	"context"
	"encoding/json/jsontext"
	"errors"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools/internal/toolutil"
	ucauto "github.com/wentf9/xops-cli/core/internal/usecase/automation"
	ucsess "github.com/wentf9/xops-cli/core/internal/usecase/session"
	"github.com/wentf9/xops-cli/core/ports"
)

type terminalExecArgs struct {
	Action          string                                           `json:"action"`
	Target          string                                           `json:"target,omitzero"`
	Targets         []string                                         `json:"targets,omitzero"`
	Selector        algebraic.Option[playbook.TargetSelector]        `json:"selector,omitzero"`
	ExcludeNodes    []inventory.NodeID                               `json:"exclude_nodes,omitzero"`
	ExcludeTags     []inventory.Tag                                  `json:"exclude_tags,omitzero"`
	Command         string                                           `json:"command,omitzero"`
	WorkDir         string                                           `json:"work_dir,omitzero"`
	Env             map[string]string                                `json:"env,omitzero"`
	Stdin           string                                           `json:"stdin,omitzero"`
	Timeout         algebraic.Option[algebraic.Duration]             `json:"timeout,omitzero"`
	MaxOutputBytes  uint64                                           `json:"max_output_bytes,omitzero"`
	PTY             bool                                             `json:"pty,omitzero"`
	Term            string                                           `json:"term,omitzero"`
	PrivilegeMethod algebraic.Option[string]                         `json:"privilege_method,omitzero"`
	TargetUser      string                                           `json:"target_user,omitzero"`
	NonInteractive  algebraic.Option[bool]                           `json:"non_interactive,omitzero"`
	PasswordRef     string                                           `json:"password_ref,omitzero"`
	Paths           []string                                         `json:"paths,omitzero"`
	RecursivePaths  []string                                         `json:"recursive_paths,omitzero"`
	Concurrency     int                                              `json:"concurrency,omitzero"`
	FailFast        bool                                             `json:"fail_fast,omitzero"`
	Playbook        algebraic.Option[playbook.Playbook]              `json:"playbook,omitzero"`
	ExtraVars       map[string]string                                `json:"extra_vars,omitzero"`
	Risk            algebraic.Option[security.RiskLevel]             `json:"risk,omitzero"`
	Approval        algebraic.Option[protocol.ApprovalSubmissionDTO] `json:"approval,omitzero"`
}

func (a terminalExecArgs) commandInput() toolutil.CommandPlanInput {
	return toolutil.CommandPlanInput{
		Command: a.Command, WorkDir: a.WorkDir, Env: a.Env,
		Timeout: a.Timeout, MaxOutputBytes: a.MaxOutputBytes, PTY: a.PTY,
	}
}

func (r *Registry) callTerminalExec(ctx context.Context, rawArgs jsontext.Value) (protocol.CallToolResult, error) {
	args, err := toolutil.DecodeToolArgs[terminalExecArgs](rawArgs)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	risk, approval, err := toolutil.ValidateApprovalAndRisk(args.Risk, args.Approval)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	switch args.Action {
	case "exec":
		return r.execSingle(ctx, args, risk, approval)
	case "exec_privileged":
		return r.execPrivileged(ctx, args, risk, approval)
	case "probe_shell":
		return r.execProbeShell(ctx, args, risk, approval)
	case "batch_exec":
		return r.execBatch(ctx, args, risk, approval)
	case "run_playbook":
		return r.execPlaybook(ctx, args, risk, approval)
	default:
		return protocol.CallToolResult{}, domi18n.EF(protocol.ErrInvalidParams, domi18n.KeyMCPUnknownToolAction, domi18n.Str("tool", protocol.ToolNameTerminalExec), domi18n.BoundStr("action", args.Action))
	}
}

func (r *Registry) execSingle(ctx context.Context, args terminalExecArgs, risk algebraic.Option[security.RiskLevel], approval algebraic.Option[gate.ApprovalSubmission]) (protocol.CallToolResult, error) {
	if r.session == nil {
		return protocol.CallToolResult{}, domi18n.EF(ErrServiceUnavailable, domi18n.KeyCommonMissingDep, domi18n.Str("component", "SessionService"))
	}
	limit := toolutil.ClampOutputLimit(args.MaxOutputBytes)
	stdout, stderr := toolutil.NewBoundedBuffer(limit), toolutil.NewBoundedBuffer(limit)
	execReq, err := r.buildExecSingleRequest(ctx, args, risk, approval, stdout, stderr)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	out, execErr := r.session.Exec(ctx, execReq)
	if err := r.checkExecOutcomeError(out, execErr); err != nil {
		return protocol.CallToolResult{}, err
	}
	return toolutil.EncodeExecResult(execReq.NodeID, out, stdout, stderr)
}

// buildExecSingleRequest 解析目标并构造单目标 ucsess.ExecRequest，透传节点级 NodeExecution 维持 6 级执行继承链完整。
func (r *Registry) buildExecSingleRequest(
	ctx context.Context,
	args terminalExecArgs,
	risk algebraic.Option[security.RiskLevel],
	approval algebraic.Option[gate.ApprovalSubmission],
	stdout, stderr *toolutil.BoundedBuffer,
) (ucsess.ExecRequest, error) {
	resolved, err := r.resolveTarget(ctx, args.Target, option.UnsetOptionLayer())
	if err != nil {
		return ucsess.ExecRequest{}, err
	}
	cp, err := toolutil.CompileCommandPlan(args.commandInput())
	if err != nil {
		return ucsess.ExecRequest{}, err
	}
	ttyMode := ucsess.RequestTTYNo
	if args.PTY {
		ttyMode = ucsess.RequestTTYForce
	}
	return ucsess.ExecRequest{
		Plan: resolved.Plan(), Command: cp, NodeExecution: resolved.NodeExecution(), NodeID: resolved.NodeID(), Term: args.Term,
		Stdin: toolutil.OptionalStringReader(args.Stdin), Stdout: stdout, Stderr: stderr,
		RequestTTY: ttyMode, Risk: risk, Approval: approval,
	}, nil
}

// checkExecOutcomeError 维护 ADR-008 / ADR-016 优先级：Halted 熔断（-32001）最高优先，
// 其次将 *execution.OutcomeUnknown 映射为 protocol.ErrOutcomeUnknown（uncertain:true, retryable:false，禁止重试）。
func (r *Registry) checkExecOutcomeError(out execution.ExecutionOutcome, execErr error) error {
	if r.gate.IsHalted() || errors.Is(execErr, gate.ErrGateHalted) || errors.Is(execErr, ports.ErrAuditPostWrite) {
		if execErr != nil {
			return execErr
		}
		return gate.ErrGateHalted
	}
	if unk, ok := out.(*execution.OutcomeUnknown); ok && unk != nil && unk.IsValid() {
		if execErr != nil {
			return domi18n.WrapS(protocol.ErrOutcomeUnknown, execErr, domi18n.KeyMCPProtoOutcomeUnkDetail, domi18n.BoundStr("code", unk.Code()))
		}
		if unk.Reason() == "" {
			return domi18n.EF(protocol.ErrOutcomeUnknown, domi18n.KeyMCPProtoOutcomeUnkDetail, domi18n.BoundStr("code", unk.Code()))
		}
		return domi18n.EF(protocol.ErrOutcomeUnknown, domi18n.KeyMCPProtoOutcomeUnkReason, domi18n.BoundStr("code", unk.Code()), domi18n.BoundStr("reason", unk.Reason()))
	}
	return execErr
}

func (r *Registry) execPrivileged(ctx context.Context, args terminalExecArgs, risk algebraic.Option[security.RiskLevel], approval algebraic.Option[gate.ApprovalSubmission]) (protocol.CallToolResult, error) {
	if r.session == nil {
		return protocol.CallToolResult{}, domi18n.EF(ErrServiceUnavailable, domi18n.KeyCommonMissingDep, domi18n.Str("component", "SessionService"))
	}
	limit := toolutil.ClampOutputLimit(args.MaxOutputBytes)
	stdout, stderr := toolutil.NewBoundedBuffer(limit), toolutil.NewBoundedBuffer(limit)
	privExecReq, err := r.buildExecPrivilegedRequest(ctx, args, risk, approval, stdout, stderr)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	out, execErr := r.session.ExecPrivileged(ctx, privExecReq)
	if err := r.checkExecOutcomeError(out, execErr); err != nil {
		return protocol.CallToolResult{}, err
	}
	return toolutil.EncodeExecResult(privExecReq.NodeID, out, stdout, stderr)
}

// buildExecPrivilegedRequest 解析目标并与 Engine.ExecPrivileged 对齐构造提权执行请求：
// 透传节点级 NodeExecution，缺省时继承节点持久化 Privilege（含 method=auto/non_interactive/prompt_pattern）与 PrivilegePasswordRef，
// 同时严格保持 PromptPassword=false（MCP 无 InteractionPort 且恒经 strict_agent RiskDangerous 门控审批）。
func (r *Registry) buildExecPrivilegedRequest(
	ctx context.Context,
	args terminalExecArgs,
	risk algebraic.Option[security.RiskLevel],
	approval algebraic.Option[gate.ApprovalSubmission],
	stdout, stderr *toolutil.BoundedBuffer,
) (ucsess.PrivilegeExecRequest, error) {
	resolved, err := r.resolveTarget(ctx, args.Target, option.UnsetOptionLayer())
	if err != nil {
		return ucsess.PrivilegeExecRequest{}, err
	}
	spec, err := toolutil.BuildPrivilegeReq(toolutil.PrivilegeInput{
		Command:                  args.commandInput(),
		PrivilegeMethod:          args.PrivilegeMethod,
		TargetUser:               args.TargetUser,
		NonInteractive:           args.NonInteractive,
		PasswordRef:              args.PasswordRef,
		NodePrivilege:            resolved.Privilege(),
		NodePrivilegePasswordRef: resolved.PrivilegePasswordRef(),
	})
	if err != nil {
		return ucsess.PrivilegeExecRequest{}, err
	}
	return ucsess.PrivilegeExecRequest{
		Plan:           resolved.Plan(),
		Privilege:      spec.Privilege,
		Policy:         spec.Policy,
		Command:        spec.Command,
		TargetUser:     spec.TargetUser,
		Timeout:        spec.Timeout,
		NodeExecution:  resolved.NodeExecution(),
		NodeID:         resolved.NodeID(),
		Term:           args.Term,
		PasswordRef:    spec.PasswordRef,
		PromptPassword: false, // MCP 边界恒禁止交互式口令提示
		Paths:          args.Paths,
		RecursivePaths: args.RecursivePaths,
		Stdin:          toolutil.OptionalStringReader(args.Stdin),
		Stdout:         stdout,
		Stderr:         stderr,
		Risk:           risk,
		Approval:       approval,
	}, nil
}

func (r *Registry) execProbeShell(ctx context.Context, args terminalExecArgs, risk algebraic.Option[security.RiskLevel], approval algebraic.Option[gate.ApprovalSubmission]) (protocol.CallToolResult, error) {
	if r.session == nil {
		return protocol.CallToolResult{}, domi18n.EF(ErrServiceUnavailable, domi18n.KeyCommonMissingDep, domi18n.Str("component", "SessionService"))
	}
	resolved, err := r.resolveTarget(ctx, args.Target, option.UnsetOptionLayer())
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	res, err := r.session.ProbeShell(ctx, ucsess.ProbeShellRequest{
		Plan: resolved.Plan(), NodeID: resolved.NodeID(), Timeout: args.Timeout, Risk: risk, Approval: approval,
	})
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	return protocol.NewToolSuccessResult(struct {
		NodeID string                 `json:"node_id"`
		Probe  ports.ShellProbeResult `json:"probe"`
	}{resolved.NodeID(), res})
}

func (r *Registry) resolveTargetNodes(ctx context.Context, targets []string) ([]ucauto.TargetNode, error) {
	if len(targets) == 0 {
		return nil, nil
	}
	out := make([]ucauto.TargetNode, 0, len(targets))
	for _, raw := range targets {
		resolved, err := r.resolveTarget(ctx, raw, option.UnsetOptionLayer())
		if err != nil {
			return nil, err
		}
		nid, nErr := SynthesizeTargetNodeID(resolved.NodeID(), resolved.OriginKind(), resolved.Plan())
		if nErr != nil {
			return nil, domi18n.WrapS(protocol.ErrInvalidParams, nErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "node_id"), domi18n.BoundStr("value", resolved.NodeID()))
		}
		spec := ucauto.TargetNodeSpec{NodeID: nid, Plan: resolved.Plan()}
		if kind := resolved.OriginKind(); kind == option.OriginManaged || kind == option.OriginOpenSSHDerived {
			spec.Tags = resolved.Tags()
			spec.DefaultProfile = resolved.NodeExecution()
			spec.Privilege = resolved.Privilege()
			spec.PrivilegePasswordRef = resolved.PrivilegePasswordRef()
		}
		tn, tErr := ucauto.NewTargetNode(spec)
		if tErr != nil {
			return nil, domi18n.WrapSentinel(protocol.ErrInvalidParams, tErr)
		}
		out = append(out, tn)
	}
	return out, nil
}

func (r *Registry) execBatch(ctx context.Context, args terminalExecArgs, risk algebraic.Option[security.RiskLevel], approval algebraic.Option[gate.ApprovalSubmission]) (protocol.CallToolResult, error) {
	if r.automation == nil {
		return protocol.CallToolResult{}, domi18n.EF(ErrServiceUnavailable, domi18n.KeyCommonMissingDep, domi18n.Str("component", "AutomationService"))
	}
	if args.Stdin != "" {
		return protocol.CallToolResult{}, domi18n.EF(protocol.ErrInvalidParams, domi18n.KeyMCPBatchExecStdinUnsup)
	}
	cp, err := toolutil.CompileCommandPlan(args.commandInput())
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	nodes, err := r.resolveTargetNodes(ctx, args.Targets)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	rep, err := r.automation.BatchExec(ctx, ucauto.BatchExecRequest{
		Targets: nodes, Selector: args.Selector, ExcludeNodes: args.ExcludeNodes, ExcludeTags: args.ExcludeTags,
		Command: cp, Concurrency: args.Concurrency, MaxOutputBytes: args.MaxOutputBytes, FailFast: args.FailFast,
		Risk: risk, Approval: approval,
	})
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	return protocol.NewToolSuccessResult(rep)
}

func (r *Registry) execPlaybook(ctx context.Context, args terminalExecArgs, risk algebraic.Option[security.RiskLevel], approval algebraic.Option[gate.ApprovalSubmission]) (protocol.CallToolResult, error) {
	if r.automation == nil {
		return protocol.CallToolResult{}, domi18n.EF(ErrServiceUnavailable, domi18n.KeyCommonMissingDep, domi18n.Str("component", "AutomationService"))
	}
	pb, ok := args.Playbook.Get()
	if !ok || !pb.IsValid() {
		return protocol.CallToolResult{}, domi18n.EF(protocol.ErrInvalidParams, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "playbook"))
	}
	nodes, err := r.resolveTargetNodes(ctx, args.Targets)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	// MCP 路径物理不持有 OperatorReadFS，仅可选传入沙箱根 ScopedSourceRoot（来自 TransferRoot）。
	res, err := r.automation.RunPlaybook(ctx, ucauto.PlaybookRequest{
		Playbook: pb, Targets: nodes, ScopedSourceRoot: r.transferRoot, Concurrency: args.Concurrency,
		Timeout: args.Timeout, ExtraVars: args.ExtraVars, Risk: risk, Approval: approval,
	})
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	return protocol.NewToolSuccessResult(res)
}
