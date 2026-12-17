package tools

import (
	"context"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools/internal/toolutil"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools/internal/wirecodec"
	ucauto "github.com/wentf9/xops-cli/core/internal/usecase/automation"
	"github.com/wentf9/xops-cli/core/internal/usecase/resolver"
	ucsess "github.com/wentf9/xops-cli/core/internal/usecase/session"
	"github.com/wentf9/xops-cli/core/ports"
)

type terminalExecArgs struct {
	Action          string                                    `json:"action"`
	Target          string                                    `json:"target,omitzero"`
	Targets         []string                                  `json:"targets,omitzero"`
	Selector        algebraic.Option[playbook.TargetSelector] `json:"selector,omitzero"`
	ExcludeNodes    []string                                  `json:"exclude_nodes,omitzero"`
	ExcludeTags     []inventory.Tag                           `json:"exclude_tags,omitzero"`
	Command         string                                    `json:"command,omitzero"`
	WorkDir         string                                    `json:"work_dir,omitzero"`
	Env             map[string]string                         `json:"env,omitzero"`
	Stdin           string                                    `json:"stdin,omitzero"`
	Timeout         algebraic.Option[algebraic.Duration]      `json:"timeout,omitzero"`
	MaxOutputBytes  uint64                                    `json:"max_output_bytes,omitzero"`
	MaxInlineBytes  algebraic.Option[uint64]                  `json:"max_inline_bytes,omitzero"`
	SpillMode       string                                    `json:"spill_mode,omitzero"`
	PTY             bool                                      `json:"pty,omitzero"`
	Term            string                                    `json:"term,omitzero"`
	PrivilegeMethod algebraic.Option[string]                  `json:"privilege_method,omitzero"`
	TargetUser      string                                    `json:"target_user,omitzero"`
	NonInteractive  algebraic.Option[bool]                    `json:"non_interactive,omitzero"`
	PasswordRef     string                                    `json:"password_ref,omitzero"`
	Paths           []string                                  `json:"paths,omitzero"`
	RecursivePaths  []string                                  `json:"recursive_paths,omitzero"`
	Concurrency     int                                       `json:"concurrency,omitzero"`
	FailFast        bool                                      `json:"fail_fast,omitzero"`
	ArtifactID      string                                    `json:"artifact_id,omitzero"`
	StartLine       algebraic.Option[int]                     `json:"start_line,omitzero"`
	EndLine         algebraic.Option[int]                     `json:"end_line,omitzero"`
	LineNumbers     bool                                      `json:"line_numbers,omitzero"`
	MaxBytes        algebraic.Option[int64]                   `json:"max_bytes,omitzero"`
	Risk            algebraic.Option[security.RiskLevel]      `json:"risk,omitzero"`
}

func (a terminalExecArgs) commandInput() toolutil.CommandPlanInput {
	return toolutil.CommandPlanInput{
		Command: a.Command, WorkDir: a.WorkDir, Env: a.Env,
		Timeout: a.Timeout, MaxOutputBytes: a.MaxOutputBytes, PTY: a.PTY,
	}
}

func (r *Registry) callTerminalExec(ctx context.Context, rawArgs jsontext.Value, approver ports.ApprovalPort) (protocol.CallToolResult, error) {
	args, err := toolutil.DecodeToolArgs[terminalExecArgs](rawArgs)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	risk, err := toolutil.ValidateRisk(args.Risk)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	switch args.Action {
	case "exec":
		return r.execSingle(ctx, args, risk, approver)
	case "exec_privileged":
		return r.execPrivileged(ctx, args, risk, approver)
	case "probe_shell":
		return r.execProbeShell(ctx, args, risk, approver)
	case "batch_exec":
		return r.execBatch(ctx, args, risk, approver)
	case "read_artifact":
		return r.execReadArtifact(ctx, args, risk, approver)
	default:
		return protocol.CallToolResult{}, fmt.Errorf("%w: unknown action %s for MCP tool %s", protocol.ErrInvalidParams, args.Action, protocol.ToolNameTerminalExec)
	}
}

func (r *Registry) execSingle(ctx context.Context, args terminalExecArgs, risk algebraic.Option[security.RiskLevel], approver ports.ApprovalPort) (protocol.CallToolResult, error) {
	if r.execOps == nil {
		return protocol.CallToolResult{}, fmt.Errorf("%w: SessionService is required", ErrServiceUnavailable)
	}
	return r.runExecSingleWithFold(ctx, args, risk, approver)
}

func (r *Registry) buildExecSingleRequest(
	ctx context.Context,
	args terminalExecArgs,
	risk algebraic.Option[security.RiskLevel],
	approver ports.ApprovalPort,
	stdout, stderr io.Writer,
) (ucsess.ExecRequest, error) {
	resolved, err := r.resolveTarget(ctx, args.Target, option.UnsetOptionLayer())
	if err != nil {
		return ucsess.ExecRequest{}, err
	}
	intent, err := toolutil.CompileCommandIntent(args.commandInput())
	if err != nil {
		return ucsess.ExecRequest{}, err
	}
	ttyMode := ucsess.RequestTTYNo
	if args.PTY {
		ttyMode = ucsess.RequestTTYForce
	}
	return ucsess.ExecRequest{
		Plan: resolved.Plan(), CommandIntent: algebraic.Some(intent), NodeExecution: resolved.NodeExecution(), NodeID: resolved.NodeID(), Term: args.Term,
		Stdin: toolutil.OptionalStringReader(args.Stdin), Stdout: stdout, Stderr: stderr,
		RequestTTY: ttyMode, Risk: risk, Approver: approver,
	}, nil
}

func (r *Registry) checkExecOutcomeError(ctx context.Context, out execution.ExecutionOutcome, execErr error) error {
	if errors.Is(execErr, gate.ErrGateHalted) || errors.Is(execErr, ports.ErrAuditPostWrite) {
		return execErr
	}
	var ctxCause error
	if ctx != nil {
		ctxCause = context.Cause(ctx)
	}
	if r.gate.IsHalted() && shouldUpgradeToolErrToGateHalted(execErr, ctxCause) {
		return gateHaltedOrClientCancelErr(ctx)
	}
	if unk, ok := out.(*execution.OutcomeUnknown); ok && unk != nil && unk.IsValid() {
		if execErr != nil {
			return fmt.Errorf("%w (%s): %w", protocol.ErrOutcomeUnknown, unk.Code(), execErr)
		}
		if unk.Reason() == "" {
			return fmt.Errorf("%w (%s)", protocol.ErrOutcomeUnknown, unk.Code())
		}
		return fmt.Errorf("%w (%s: %s)", protocol.ErrOutcomeUnknown, unk.Code(), unk.Reason())
	}
	return execErr
}

func (r *Registry) execPrivileged(ctx context.Context, args terminalExecArgs, risk algebraic.Option[security.RiskLevel], approver ports.ApprovalPort) (protocol.CallToolResult, error) {
	if r.execOps == nil {
		return protocol.CallToolResult{}, fmt.Errorf("%w: SessionService is required", ErrServiceUnavailable)
	}
	return r.runExecPrivilegedWithFold(ctx, args, risk, approver)
}

func (r *Registry) buildExecPrivilegedRequest(
	ctx context.Context,
	args terminalExecArgs,
	risk algebraic.Option[security.RiskLevel],
	approver ports.ApprovalPort,
	stdout, stderr io.Writer,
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
		Policy:         spec.Policy,
		CommandIntent:  spec.CommandIntent,
		TargetUser:     spec.TargetUser,
		Timeout:        spec.Timeout,
		NodeExecution:  resolved.NodeExecution(),
		NodeID:         resolved.NodeID(),
		Term:           args.Term,
		PasswordRef:    spec.PasswordRef,
		PromptMode:     ports.PrivilegePromptDeny,
		Paths:          args.Paths,
		RecursivePaths: args.RecursivePaths,
		Stdin:          toolutil.OptionalStringReader(args.Stdin),
		Stdout:         stdout,
		Stderr:         stderr,
		Risk:           risk,
		Approver:       approver,
	}, nil
}

func (r *Registry) execProbeShell(ctx context.Context, args terminalExecArgs, risk algebraic.Option[security.RiskLevel], approver ports.ApprovalPort) (protocol.CallToolResult, error) {
	if r.session == nil {
		return protocol.CallToolResult{}, fmt.Errorf("%w: SessionService is required", ErrServiceUnavailable)
	}
	resolved, err := r.resolveTarget(ctx, args.Target, option.UnsetOptionLayer())
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	res, err := r.session.ProbeShell(ctx, ucsess.ProbeShellRequest{
		Plan: resolved.Plan(), NodeID: resolved.NodeID(), Timeout: args.Timeout, Risk: risk, Approver: approver,
	})
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	return protocol.NewToolSuccessResult(struct {
		NodeID string                 `json:"node_id"`
		Probe  ports.ShellProbeResult `json:"probe"`
	}{resolved.NodeID(), res})
}

func (r *Registry) execBatch(ctx context.Context, args terminalExecArgs, risk algebraic.Option[security.RiskLevel], approver ports.ApprovalPort) (protocol.CallToolResult, error) {
	if r.batchOps == nil {
		return protocol.CallToolResult{}, fmt.Errorf("%w: AutomationService is required", ErrServiceUnavailable)
	}
	if args.Stdin != "" {
		return protocol.CallToolResult{}, fmt.Errorf("%w: batch_exec does not support stdin input", protocol.ErrInvalidParams)
	}
	maxInlinePerNode, err := wirecodec.ResolveBatchMaxInline(args.MaxInlineBytes)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	intent, err := toolutil.CompileCommandIntent(args.commandInput())
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	privSpec, err := toolutil.BuildBatchPrivilegeSpec(args.PrivilegeMethod, args.TargetUser, args.NonInteractive, args.PasswordRef)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	selReq := buildMCPSelectionRequest(args.Selector, args.Targets, args.ExcludeNodes, args.ExcludeTags)
	rep, runErr := r.batchOps.BatchExec(ctx, ucauto.BatchExecRequest{
		Selection: algebraic.Some(selReq), AllowDNSResolve: false, AllowAdHocRules: false,
		CommandIntent: algebraic.Some(intent),
		Privilege:     privSpec.Privilege, PrivilegeTargetUser: privSpec.TargetUser,
		PrivilegePasswordRef: privSpec.PasswordRef, PrivilegePromptMode: ports.PrivilegePromptDeny,
		Concurrency: args.Concurrency, MaxOutputBytes: args.MaxOutputBytes, FailFast: args.FailFast,
		Risk: risk, Approver: approver,
	})
	if r.gate.IsHalted() && shouldUpgradeToolErrToGateHalted(runErr, context.Cause(ctx)) {
		runErr = gateHaltedOrClientCancelErr(ctx)
	}
	res, _, err := wirecodec.EncodeBatchExecResult(rep, maxInlinePerNode, runErr)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	return res, nil
}

func (r *Registry) execReadArtifact(
	ctx context.Context,
	args terminalExecArgs,
	risk algebraic.Option[security.RiskLevel],
	approver ports.ApprovalPort,
) (protocol.CallToolResult, error) {
	return wirecodec.ReadLocalExecArtifact(ctx, wirecodec.ReadLocalExecArtifactInput{
		Gate:         r.gate,
		ScopedFS:     r.scopedFS,
		ArtifactRoot: r.artifactRoot,
		ArtifactID:   args.ArtifactID,
		StartLine:    args.StartLine,
		EndLine:      args.EndLine,
		LineNumbers:  args.LineNumbers,
		MaxBytes:     args.MaxBytes,
		Risk:         risk,
		Approver:     approver,
	})
}

func buildMCPSelectionRequest(
	selOpt algebraic.Option[playbook.TargetSelector],
	targets, excludeNodes []string,
	excludeTags []inventory.Tag,
) resolver.SelectionRequest {
	req := resolver.SelectionRequest{
		Targets:         targets,
		ExcludeNodes:    append([]string(nil), excludeNodes...),
		ExcludeTags:     append([]inventory.Tag(nil), excludeTags...),
		AllowDNSResolve: false,
		AllowAdHocRules: false,
	}
	if sel, ok := selOpt.Get(); ok && sel.IsValid() {
		req.All = sel.All()
		for _, nid := range sel.Nodes() {
			req.Nodes = append(req.Nodes, nid.String())
		}
		req.Tags = append(req.Tags, sel.Tags()...)
		for _, ex := range sel.ExcludeNodes() {
			req.ExcludeNodes = append(req.ExcludeNodes, ex.String())
		}
		req.ExcludeTags = append(req.ExcludeTags, sel.ExcludeTags()...)
	}
	return req
}
