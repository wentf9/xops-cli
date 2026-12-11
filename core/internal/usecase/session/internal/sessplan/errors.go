// Package sessplan 提供 session 用例的无环规划、校验与纯辅助组件。
package sessplan

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/opstream"
	"github.com/wentf9/xops-cli/core/ports"
)

var (
	ErrNilContext             = domi18n.Sentinel(domi18n.KeyUCSessNilContext)
	ErrInvalidConfig          = domi18n.Sentinel(domi18n.KeyUCSessInvalidConfig)
	ErrServiceNotInitialized  = domi18n.Sentinel(domi18n.KeyUCSessNotInitialized)
	ErrInvalidRequest         = domi18n.Sentinel(domi18n.KeyUCSessInvalidRequest)
	ErrInvalidRequestTTY      = domi18n.Sentinel(domi18n.KeyUCSessInvalidReqTTY)
	ErrPortUnavailable        = domi18n.Sentinel(domi18n.KeyUCSessPortUnavailable)
	ErrInvalidProbeResult     = domi18n.Sentinel(domi18n.KeyUCSessInvalidProbe)
	ErrEscalationScopeChanged = domi18n.Sentinel(domi18n.KeyUCSessEscScopeChanged)
	ErrPTYClosed              = domi18n.Sentinel(domi18n.KeyUCSessPTYClosed)
	ErrControlMasterDisabled  = domi18n.Sentinel(domi18n.KeyUCSessMuxDisabled)
	ErrMuxMasterUnavailable   = domi18n.Sentinel(domi18n.KeyUCSessMuxUnavailable)
	ErrMuxPersistExpired      = domi18n.Sentinel(domi18n.KeyUCSessMuxPersistExp)
	ErrEscapeDisconnected     = domi18n.Sentinel(domi18n.KeyUCSessEscapeDisconnected)
)

func CloseClosers(cs ...io.Closer) error {
	var errs []error
	for _, c := range cs {
		if c != nil {
			errs = append(errs, c.Close())
		}
	}
	return errors.Join(errs...)
}

func IsRemotePipeClosedErr(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrClosedPipe) || errors.Is(err, net.ErrClosed) || errors.Is(err, ports.ErrClosed)
}

type FirstErr struct {
	mu  sync.Mutex
	err error
}

func (e *FirstErr) Record(err error) {
	if err != nil {
		e.mu.Lock()
		if e.err == nil {
			e.err = err
		}
		e.mu.Unlock()
	}
}

func (e *FirstErr) Get() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.err
}

func ApplyOptionalTimeout(ctx context.Context, durOpt algebraic.Option[algebraic.Duration]) (context.Context, context.CancelFunc) {
	return opstream.ApplyOptionalTimeout(ctx, durOpt)
}

func RegisterSyncAbort(ctx context.Context, abort func()) func() {
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { defer close(done); abort() })
	return func() {
		if !stop() {
			<-done
		}
	}
}

func DeriveHandshakeContext(leaseCtx, revokeCtx context.Context) (context.Context, func()) {
	hsCtx, cancel := context.WithCancelCause(leaseCtx)
	if revokeCtx == nil || revokeCtx.Err() != nil {
		if revokeCtx != nil {
			cancel(context.Cause(revokeCtx))
		}
		return hsCtx, func() { cancel(nil) }
	}
	stop := RegisterSyncAbort(revokeCtx, func() { cancel(context.Cause(revokeCtx)) })
	return hsCtx, func() { stop(); cancel(nil) }
}

func NotStartedOutcome(phase execution.StartPhase, code string, err error) execution.ExecutionOutcome {
	return opstream.NotStartedOutcome(phase, code, err)
}

func OutcomeForAbortedRun(ctx context.Context, err error) execution.ExecutionOutcome {
	return opstream.ClassifyPostStartOutcome(ctx, nil, err)
}
