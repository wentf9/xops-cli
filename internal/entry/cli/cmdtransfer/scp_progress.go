package cmdtransfer

import (
	"context"
	"io"

	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/progressui"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

const transferProgressStreamBuffer = 64

func newTransferProgressRenderer(rt *clikit.Runtime, quiet, noProgress, jsonOut bool, label string) *progressui.Renderer {
	var out io.Writer
	var style termstyle.Styler
	var termDumb bool
	if rt != nil {
		out = rt.Stderr
		style = rt.StderrStyle(jsonOut)
		termDumb = rt.HostColor.Env.IsTermDumb()
	}
	return progressui.New(progressui.Config{
		Out:             out,
		IsTTY:           rt.IsStderrTTY(),
		TermDumb:        termDumb,
		Enabled:         !noProgress,
		Quiet:           quiet,
		JSON:            jsonOut,
		Loc:             rt.Loc(),
		Label:           label,
		Style:           style,
		WidthFunc:       buildStderrWidthFunc(rt),
		BindPromptPause: rt.PromptPauseBinder(),
	})
}

func buildStderrWidthFunc(rt *clikit.Runtime) func() int {
	if rt == nil {
		return nil
	}
	return func() int {
		cols, ok := rt.StreamTTYCols(rt.Stderr)
		if !ok {
			return 0
		}
		return cols
	}
}

//xops:syncclosure
func runWithTransferProgress(
	ctx context.Context,
	streamClient clikit.OperationStreamClient,
	renderer *progressui.Renderer,
	jsonOut bool,
	fn func(ctx context.Context, stream *events.OperationStream) error,
) (clikit.OperationTrace, error) {
	if renderer == nil || !renderer.Active() {
		return clikit.RunWithOperationStream(ctx, streamClient, jsonOut, fn)
	}
	defer renderer.Close()
	if streamClient == nil {
		return clikit.OperationTrace{}, fn(ctx, nil)
	}
	stream, err := streamClient.NewOperationStream(ctx, transferProgressStreamBuffer)
	if err != nil || stream == nil {
		return clikit.OperationTrace{}, fn(ctx, nil)
	}
	return clikit.OperationTrace{}, renderer.RunWithStream(ctx, stream, func(runCtx context.Context) error {
		return fn(runCtx, stream)
	})
}
