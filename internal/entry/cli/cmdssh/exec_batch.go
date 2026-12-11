package cmdssh

import (
	"context"
	"sync"
	"sync/atomic"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdssh/internal/sshfmt"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type batchExecClient interface {
	BatchExec(ctx context.Context, req engine.BatchExecRequest) (engine.BatchExecReport, error)
}

var _ batchExecClient = (*engine.AutomationFacade)(nil)

func runBatchExec(
	ctx context.Context,
	rt *clikit.Runtime,
	clients clikit.EngineClients,
	parsed execArgs,
	builtCmd builtExecCommand,
	jsonOut bool,
) int {
	client, err := clikit.RequireCap[batchExecClient](clients.Automation, "AutomationClient")
	if err != nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, err)
	}
	priv := clikit.ToSessionPrivilegeFields(parsed.Privilege)
	if priv.Timeout.IsSome() {
		return rt.Fail(clikit.ExitUsage, jsonOut, i18n.EF(clikit.ErrUsage, i18n.KeyCLIExecBatchPrivTimeoutUnsupported))
	}
	if priv.PromptMode == engine.PrivilegePromptForce && priv.PasswordRef.IsNone() && parsed.Concurrency > 1 && !jsonOut {
		rt.WriteWarn(rt.Loc().T(i18n.KeyCLIExecBatchPromptSeqNote))
	}
	selReq := engine.SelectionRequest{
		All:             parsed.AllNodes,
		Nodes:           parsed.Nodes,
		Tags:            parsed.Tags,
		Targets:         parsed.Targets,
		ExcludeNodes:    parsed.ExcludeNodes,
		ExcludeTags:     parsed.ExcludeTags,
		CLIOptions:      parsed.CLIOpts,
		AllowDNSResolve: true,
		AllowAdHocRules: true,
	}
	req := engine.BatchExecRequest{
		Selection:                algebraic.Some(selReq),
		CLIOptions:               parsed.CLIOpts,
		AllowDNSResolve:          true,
		AllowAdHocRules:          true,
		Command:                  builtCmd.plan,
		CommandIntent:            builtCmd.intent,
		ExecutionOverride:        builtCmd.execOverride,
		Privilege:                priv.Policy,
		UseNodePrivilegeFallback: priv.UseNodeDefault,
		PrivilegeTargetUser:      priv.TargetUser,
		PrivilegePasswordRef:     priv.PasswordRef,
		PrivilegePromptMode:      priv.PromptMode,
		Concurrency:              parsed.Concurrency,
		MaxOutputBytes:           parsed.MaxOutputBytes.OrElse(0),
		OutputDir:                parsed.OutputDir,
		FailFast:                 parsed.FailFast,
		OutputTransform:          parsed.Encoding.DecoderFunc(),
	}
	rep, trace, runErr, streamed := executeBatchWithOptionalStream(ctx, rt, clients.Streams, client, req, parsed.Stream && !jsonOut, jsonOut)
	return sshfmt.RenderBatchExecResultWithTrace(rt, rep, runErr, jsonOut, streamed, trace)
}

func executeBatchWithOptionalStream(
	ctx context.Context,
	rt *clikit.Runtime,
	streams clikit.OperationStreamClient,
	client batchExecClient,
	req engine.BatchExecRequest,
	stream, jsonOut bool,
) (engine.BatchExecReport, clikit.OperationTrace, error, bool) {
	if !stream {
		var rep engine.BatchExecReport
		trace, err := clikit.RunWithOperationStream(ctx, streams, jsonOut, func(runCtx context.Context, opStream *events.OperationStream) error {
			req.OperationStream = opStream
			var bErr error
			rep, bErr = client.BatchExec(runCtx, req)
			return bErr
		})
		return rep, trace, err, false
	}
	var rep engine.BatchExecReport
	var batchErr error
	var outMu sync.Mutex
	var streamedChunks atomic.Bool
	labelMap := sshfmt.NewNodeLabelMap()
	req.OnTargetsResolved = labelMap.SetAll
	waitErr := conc.RunWait(ctx, func(waitCtx context.Context, n *conc.Nursery) error {
		req.NodeStreamFactory = sshfmt.NewNodeStreamFactoryStyled(
			n, &outMu, rt.Stdout, rt.Stderr,
			rt.StdoutStyle(jsonOut), rt.StderrStyle(jsonOut),
			&streamedChunks, labelMap,
		)
		rep, batchErr = client.BatchExec(waitCtx, req)
		return nil
	})
	if batchErr == nil && waitErr != nil {
		batchErr = waitErr
	}
	return rep, clikit.OperationTrace{}, batchErr, streamedChunks.Load()
}
