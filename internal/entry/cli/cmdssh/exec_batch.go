package cmdssh

import (
	"context"
	"sync"
	"sync/atomic"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdssh/internal/sshfmt"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func runBatchExec(
	ctx context.Context,
	rt *clikit.Runtime,
	runner clikit.SessionRunner,
	parsed execArgs,
	cmdPlan execution.CommandPlan,
	execOverride algebraic.Option[execution.LaunchProfile],
	jsonOut bool,
) int {
	client, err := requireAutomationClient(runner)
	if err != nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, err)
	}
	resolvedTargets, err := resolveBatchTargets(ctx, client, parsed.Targets, parsed.CLIOpts)
	if err != nil {
		return rt.Fail(clikit.ExitSSHError, jsonOut, err)
	}
	selOpt, err := buildBatchSelector(parsed)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	priv := clikit.ToSessionPrivilegeFields(parsed.Privilege)
	if priv.Timeout.IsSome() {
		return rt.Fail(clikit.ExitUsage, jsonOut, i18n.EF(clikit.ErrUsage, i18n.KeyCLIExecBatchPrivTimeoutUnsupported))
	}
	if priv.PromptPassword && priv.PasswordRef.IsNone() && parsed.Concurrency > 1 && !jsonOut {
		rt.WriteErr(rt.Loc().T(i18n.KeyCLIExecBatchPromptSeqNote))
	}
	req := engine.BatchExecRequest{
		Targets:                 resolvedTargets,
		Selector:                selOpt,
		CLIOptions:              parsed.CLIOpts,
		AllowDNSResolve:         true,
		AllowFullAdHocTier4:     true,
		ExcludeNodes:            parsed.ExcludeNodes,
		ExcludeTags:             parsed.ExcludeTags,
		Command:                 cmdPlan,
		ExecutionOverride:       execOverride,
		Privilege:               priv.Policy,
		PrivilegeTargetUser:     priv.TargetUser,
		PrivilegePasswordRef:    priv.PasswordRef,
		PromptPrivilegePassword: priv.PromptPassword,
		Concurrency:             parsed.Concurrency,
		MaxOutputBytes:          parsed.MaxOutputBytes.OrElse(0),
		OutputDir:               parsed.OutputDir,
		FailFast:                parsed.FailFast,
	}
	rep, runErr, streamed := executeBatchWithOptionalStream(ctx, rt, client, req, parsed.Stream && !jsonOut)
	return sshfmt.RenderBatchExecResult(rt, rep, runErr, jsonOut, streamed)
}

func resolveBatchTargets(ctx context.Context, client clikit.AutomationClient, specs []string, cliOpts option.OptionLayer) ([]engine.ResolvedTarget, error) {
	if len(specs) == 0 {
		return nil, nil
	}
	out := make([]engine.ResolvedTarget, 0, len(specs))
	for _, spec := range specs {
		res, err := client.ResolveTarget(ctx, engine.ResolveTargetRequest{
			Target:              spec,
			CLIOptions:          cliOpts,
			AllowDNSResolve:     true,
			AllowFullAdHocTier4: true,
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func buildBatchSelector(parsed execArgs) (algebraic.Option[playbook.TargetSelector], error) {
	if !parsed.AllNodes && len(parsed.NodeIDs) == 0 && len(parsed.Tags) == 0 {
		return algebraic.None[playbook.TargetSelector](), nil
	}
	sel, err := playbook.NewTargetSelector(playbook.TargetSelectorSpec{
		All:          parsed.AllNodes,
		Nodes:        parsed.NodeIDs,
		Tags:         parsed.Tags,
		ExcludeNodes: parsed.ExcludeNodes,
		ExcludeTags:  parsed.ExcludeTags,
	})
	if err != nil {
		return algebraic.None[playbook.TargetSelector](), i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIExecSelectorInvalid)
	}
	return algebraic.Some(sel), nil
}

// executeBatchWithOptionalStream 在开启 --stream 时通过 req.NodeStreamFactory 为每个节点创建隔离的
// OperationStream（对齐 core/internal/usecase/automation/batch_exec.go 实时分块输出契约），
// 并使用 core/conc.RunWait + 互斥写锁并发排空节点流，确保无竞态、无静默回退与零协程泄漏。
func executeBatchWithOptionalStream(
	ctx context.Context,
	rt *clikit.Runtime,
	client clikit.AutomationClient,
	req engine.BatchExecRequest,
	stream bool,
) (engine.BatchExecReport, error, bool) {
	if !stream {
		rep, err := client.BatchExec(ctx, req)
		return rep, err, false
	}
	var rep engine.BatchExecReport
	var batchErr error
	var outMu sync.Mutex
	var streamedChunks atomic.Bool
	waitErr := conc.RunWait(ctx, func(waitCtx context.Context, n *conc.Nursery) error {
		req.NodeStreamFactory = sshfmt.NewNodeStreamFactory(n, &outMu, rt.Stdout, rt.Stderr, &streamedChunks)
		rep, batchErr = client.BatchExec(waitCtx, req)
		return nil
	})
	if batchErr == nil && waitErr != nil {
		batchErr = waitErr
	}
	return rep, batchErr, streamedChunks.Load()
}
