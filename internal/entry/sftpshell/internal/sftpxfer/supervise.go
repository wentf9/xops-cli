package sftpxfer

import (
	"context"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/sftpparse"
)

func WireDisconnectChannel(n *conc.Nursery, sessCh, cfgCh <-chan struct{}) (<-chan struct{}, error) {
	switch {
	case sessCh == nil:
		return cfgCh, nil
	case cfgCh == nil:
		return sessCh, nil
	default:
		merged := make(chan struct{})
		if err := n.Go(func(wCtx context.Context) error {
			select {
			case <-sessCh:
				close(merged)
			case <-cfgCh:
				close(merged)
			case <-wCtx.Done():
			}
			return nil
		}); err != nil {
			return nil, err
		}
		return merged, nil
	}
}

func IsChannelClosed(ch <-chan struct{}) bool {
	if ch == nil {
		return false
	}
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

func IsInteractiveHandoffCmd(interactive bool, cmd string) bool {
	if !interactive {
		return false
	}
	switch cmd {
	case "shell", "lshell", "exec", "!", "lexec":
		return true
	default:
		return false
	}
}

//xops:syncclosure
func RunCancelableByInterrupt(sessionCtx context.Context, interruptCh <-chan struct{}, errCanceled error, fn func(context.Context) error) error {
	if interruptCh == nil {
		return fn(sessionCtx)
	}
	defer DrainInterrupts(interruptCh)
	runCtx, cancelCause := context.WithCancelCause(sessionCtx)
	defer cancelCause(nil)
	err := conc.RunScoped(runCtx, func(scopedCtx context.Context, nursery *conc.Nursery) error {
		if gErr := startInterruptWatcher(nursery, interruptCh, cancelCause, errCanceled); gErr != nil {
			return gErr
		}
		return fn(scopedCtx)
	})
	return sftpparse.ClassifyCommandError(sessionCtx, runCtx, err, errCanceled)
}

//xops:syncclosure
func RunCommandSupervised(
	sessionCtx context.Context,
	interruptCh <-chan struct{},
	timeout algebraic.Option[algebraic.Duration],
	handoff bool,
	errCanceled error,
	fn func(context.Context) error,
) error {
	DrainInterrupts(interruptCh)
	defer DrainInterrupts(interruptCh)
	cmdCtx, cancelCause := context.WithCancelCause(sessionCtx)
	defer cancelCause(nil)
	if d, ok := timeout.Get(); ok {
		var cancelTimeout context.CancelFunc
		cmdCtx, cancelTimeout = context.WithTimeout(cmdCtx, d.Std())
		defer cancelTimeout()
	}
	err := conc.RunScoped(cmdCtx, func(runCtx context.Context, nursery *conc.Nursery) error {
		if !handoff {
			if gErr := startInterruptWatcher(nursery, interruptCh, cancelCause, errCanceled); gErr != nil {
				return gErr
			}
		}
		return fn(runCtx)
	})
	return sftpparse.ClassifyCommandError(sessionCtx, cmdCtx, err, errCanceled)
}

func startInterruptWatcher(nursery *conc.Nursery, interruptCh <-chan struct{}, cancelCause context.CancelCauseFunc, errCanceled error) error {
	if interruptCh == nil {
		return nil
	}
	return nursery.Go(func(wCtx context.Context) error {
		select {
		case _, ok := <-interruptCh:
			if ok {
				cancelCause(errCanceled)
			}
		case <-wCtx.Done():
		}
		return nil
	})
}

func DrainInterrupts(ch <-chan struct{}) {
	if ch == nil {
		return
	}
	for {
		select {
		case _, ok := <-ch:
			if !ok {
				return
			}
		default:
			return
		}
	}
}
