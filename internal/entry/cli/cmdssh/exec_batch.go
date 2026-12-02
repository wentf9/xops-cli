package cmdssh

import (
	"context"
	"sync"
	"sync/atomic"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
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
	priv := clikit.ToSessionPrivilegeFields(parsed.Privilege)
	if priv.Timeout.IsSome() {
		return rt.Fail(clikit.ExitUsage, jsonOut, i18n.EF(clikit.ErrUsage, i18n.KeyCLIExecBatchPrivTimeoutUnsupported))
	}
	if priv.PromptPassword && priv.PasswordRef.IsNone() && parsed.Concurrency > 1 && !jsonOut {
		rt.WriteErr(rt.Loc().T(i18n.KeyCLIExecBatchPromptSeqNote))
	}
	selReq := engine.SelectionRequest{
		All:                 parsed.AllNodes,
		Nodes:               parsed.Nodes,
		Tags:                parsed.Tags,
		Targets:             parsed.Targets,
		ExcludeNodes:        parsed.ExcludeNodes,
		ExcludeTags:         parsed.ExcludeTags,
		CLIOptions:          parsed.CLIOpts,
		AllowDNSResolve:     true,
		AllowFullAdHocTier4: true,
	}
	req := engine.BatchExecRequest{
		Selection:               algebraic.Some(selReq),
		CLIOptions:              parsed.CLIOpts,
		AllowDNSResolve:         true,
		AllowFullAdHocTier4:     true,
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
