package credutil

import (
	"context"
	"sync"
	"sync/atomic"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
)

//xops:syncclosure
//xops:borrowed
func PromptSecretBounded(
	ctx context.Context,
	clock ports.Clock,
	interaction ports.InteractionPort,
	timeoutOpt algebraic.Option[algebraic.Duration],
	prompt ports.SecretPromptRequest,
	fn func(box *secret.SecretBox) error,
) error {
	d, hasTimeout := timeoutOpt.Get()
	if !hasTimeout || !d.IsPositive() {
		return interaction.PromptSecret(ctx, prompt, func(box *secret.SecretBox) error { return fn(box) })
	}
	promptCtx, cancelPrompt := context.WithCancelCause(ctx)
	defer cancelPrompt(nil)
	var enteredCB, timedOut atomic.Bool
	inputDone := make(chan struct{})
	var closeOnce sync.Once
	markDone := func() { closeOnce.Do(func() { close(inputDone) }) }

	var promptErr error
	runErr := conc.RunScoped(ctx, func(_ context.Context, n *conc.Nursery) error {
		tm := clock.NewTimer(d.Std())
		if gErr := n.Go(func(tCtx context.Context) error {
			return watchPromptTimer(tCtx, tm, inputDone, &enteredCB, &timedOut, cancelPrompt)
		}); gErr != nil {
			tm.Stop()
			return gErr
		}
		promptErr = interaction.PromptSecret(promptCtx, prompt, func(box *secret.SecretBox) error {
			enteredCB.Store(true)
			markDone()
			return fn(box)
		})
		markDone()
		return nil
	})
	if !enteredCB.Load() && timedOut.Load() {
		return context.DeadlineExceeded
	}
	if promptErr != nil {
		return promptErr
	}
	return runErr
}

func watchPromptTimer(
	tCtx context.Context,
	tm ports.Timer,
	inputDone <-chan struct{},
	enteredCB, timedOut *atomic.Bool,
	cancelPrompt context.CancelCauseFunc,
) error {
	defer tm.Stop()
	select {
	case <-tm.C():
		if !enteredCB.Load() {
			timedOut.Store(true)
			cancelPrompt(context.DeadlineExceeded)
		}
	case <-inputDone:
	case <-tCtx.Done():
	}
	return nil
}
