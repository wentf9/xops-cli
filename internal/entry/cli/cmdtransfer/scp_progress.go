package cmdtransfer

import (
	"context"

	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/progressui"
)

const transferProgressStreamBuffer = 64

func newTransferProgressRenderer(rt *clikit.Runtime, quiet, noProgress, jsonOut bool, label string) *progressui.Renderer {
	return progressui.New(progressui.Config{
		Out:     rt.Stderr,
		IsTTY:   rt.IsStderrTTY(),
		Enabled: !noProgress,
		Quiet:   quiet,
		JSON:    jsonOut,
		Loc:     rt.Loc(),
		Label:   label,
	})
}

// runWithTransferProgress 在进度条激活且 runner 支持 OperationStreamClient 时为单次传输创建隔离事件流，
// 并经 progressui.RunWithStream 在 stderr 上渲染进度条；否则零开销直接执行 fn(ctx, nil)。
//
//xops:syncclosure
func runWithTransferProgress(
	ctx context.Context,
	runner clikit.SessionRunner,
	renderer *progressui.Renderer,
	fn func(ctx context.Context, stream *events.OperationStream) error,
) error {
	if renderer == nil || !renderer.Active() {
		return fn(ctx, nil)
	}
	streamClient, ok := runner.(clikit.OperationStreamClient)
	if !ok {
		return fn(ctx, nil)
	}
	stream, err := streamClient.NewOperationStream(ctx, transferProgressStreamBuffer)
	if err != nil || stream == nil {
		return fn(ctx, nil)
	}
	return renderer.RunWithStream(ctx, stream, func(runCtx context.Context) error {
		return fn(runCtx, stream)
	})
}
