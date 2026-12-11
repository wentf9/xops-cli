package dns

import (
	"context"
	"errors"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domdns "github.com/wentf9/xops-cli/core/domain/dns"
	"github.com/wentf9/xops-cli/core/ports"
)

//xops:failclosed
type outcomeKind uint8

const (
	outcomeInvalid outcomeKind = iota
	outcomeAbsence
	outcomeHardError
	outcomeInvalidInput
	outcomeCanceled
	outcomeHit
)

type queryOutcome[T any] struct {
	kind            outcomeKind
	value           T
	err             error
	noSystemServers bool
}

func hitOutcome[T any](v T) queryOutcome[T] {
	return queryOutcome[T]{kind: outcomeHit, value: v}
}

func absenceOutcome[T any](err error, noSystemServers bool) queryOutcome[T] {
	if err == nil {
		err = ports.ErrNotFound
	}
	return queryOutcome[T]{kind: outcomeAbsence, err: err, noSystemServers: noSystemServers}
}

func hardErrorOutcome[T any](err error) queryOutcome[T] {
	if err == nil {
		err = ports.ErrDialFailed
	}
	return queryOutcome[T]{kind: outcomeHardError, err: err}
}

func canceledOutcome[T any](err error) queryOutcome[T] {
	if err == nil {
		err = context.Canceled
	}
	return queryOutcome[T]{kind: outcomeCanceled, err: err}
}

func classifyOutcome[T any](ctx context.Context, err error) queryOutcome[T] {
	if cErr := callerContextErr(ctx); cErr != nil {
		return canceledOutcome[T](cErr)
	}
	if err == nil {
		return hardErrorOutcome[T](ports.ErrDialFailed)
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return canceledOutcome[T](err)
	}
	if errors.Is(err, ports.ErrInvalidArgument) || errors.Is(err, ports.ErrNilContext) || errors.Is(err, ports.ErrClosed) {
		return queryOutcome[T]{kind: outcomeInvalidInput, err: err}
	}
	if errors.Is(err, ports.ErrNotFound) {
		return absenceOutcome[T](err, false)
	}
	return hardErrorOutcome[T](err)
}

func shouldStopChain(kind outcomeKind) bool {
	return kind == outcomeHit || kind == outcomeInvalidInput || kind == outcomeCanceled
}

func joinNonHit[T any](primary, secondary queryOutcome[T]) queryOutcome[T] {
	if primary.kind == outcomeHit {
		return primary
	}
	if secondary.kind == outcomeHit {
		return secondary
	}
	if primary.kind == outcomeInvalid {
		return secondary
	}
	if secondary.kind == outcomeInvalid {
		return primary
	}
	if secondary.kind > primary.kind {
		return secondary
	}
	if primary.kind > secondary.kind {
		return primary
	}
	if primary.kind == outcomeAbsence && secondary.noSystemServers {
		primary.noSystemServers = true
	}
	return primary
}

func combineFallbackOutcome[T any](primary, fallback queryOutcome[T]) queryOutcome[T] {
	if fallback.kind == outcomeHit {
		return fallback
	}
	return joinNonHit(primary, fallback)
}

func runOnServers[T any](
	ctx context.Context,
	servers []domdns.ServerSpec,
	queryFn func(context.Context, domdns.ServerSpec) queryOutcome[T],
) queryOutcome[T] {
	var acc queryOutcome[T]
	for _, srv := range servers {
		if ctxErr := callerContextErr(ctx); ctxErr != nil {
			return canceledOutcome[T](ctxErr)
		}
		out := queryFn(ctx, srv)
		if ctxErr := callerContextErr(ctx); ctxErr != nil {
			return canceledOutcome[T](ctxErr)
		}
		if shouldStopChain(out.kind) {
			return out
		}
		acc = joinNonHit(acc, out)
	}
	if acc.kind == outcomeInvalid {
		return absenceOutcome[T](ports.ErrNotFound, false)
	}
	return acc
}

func transferNonHit[Dst, Src any](src queryOutcome[Src]) queryOutcome[Dst] {
	return queryOutcome[Dst]{
		kind:            src.kind,
		err:             src.err,
		noSystemServers: src.noSystemServers,
	}
}

func (o queryOutcome[T]) toResult() (T, error) {
	if o.kind == outcomeHit {
		return o.value, nil
	}
	if o.err != nil {
		return algebraic.Zero[T](), o.err
	}
	if o.kind == outcomeAbsence {
		return algebraic.Zero[T](), ports.ErrNotFound
	}
	return algebraic.Zero[T](), ports.ErrDialFailed
}
