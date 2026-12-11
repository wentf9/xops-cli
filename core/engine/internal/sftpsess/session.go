package sftpsess

import (
	"context"
	"sync/atomic"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/engine/internal/engineutil"
	"github.com/wentf9/xops-cli/core/events"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	uctrans "github.com/wentf9/xops-cli/core/internal/usecase/transfer"
	"github.com/wentf9/xops-cli/core/ports"
)

//xops:opaque
//xops:failclosed
type Session struct {
	valid     bool
	deps      Deps
	target    ucinv.ResolvedTarget
	privilege uctrans.PrivilegeOptions
	lease     uctrans.SFTPSessionLease

	closeMu    *conc.CtxMutex
	closed     atomic.Bool
	closeErr   atomic.Pointer[error]
	disconnErr atomic.Pointer[error]
}

func New(
	deps Deps,
	target ucinv.ResolvedTarget,
	priv uctrans.PrivilegeOptions,
	lease uctrans.SFTPSessionLease,
) (*Session, error) {
	if !depsValid(deps) || !target.IsValid() || !lease.IsValid() {
		return nil, domi18n.EF(engineutil.ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "SFTPSession"))
	}
	return &Session{
		valid:     true,
		deps:      deps,
		target:    target,
		privilege: priv,
		lease:     lease,
		closeMu:   conc.NewCtxMutex(),
	}, nil
}

func depsValid(d Deps) bool {
	return d.Transfer != nil && d.IsEngineClosed != nil && d.RunOp != nil &&
		d.Exec != nil && d.ExecPrivileged != nil && d.InteractiveSSH != nil &&
		d.LocalFsOp != nil && d.RunLocalShellCommand != nil && d.RunInteractiveLocalShell != nil
}

func (s *Session) IsValid() bool {
	return s != nil && s.valid && !s.closed.Load() && !s.deps.IsEngineClosed()
}

func (s *Session) IsClosed() bool {
	return !s.IsValid()
}

func (s *Session) IsPrivileged() bool {
	return s != nil && s.valid && s.privilege.IsActive()
}

func (s *Session) NodeID() string {
	if s == nil || !s.valid {
		return ""
	}
	return s.target.NodeID()
}

func (s *Session) Target() ucinv.ResolvedTarget {
	if s == nil || !s.valid {
		return algebraic.Zero[ucinv.ResolvedTarget]()
	}
	return s.target
}

func (s *Session) Privilege() uctrans.PrivilegeOptions {
	if s == nil || !s.valid {
		return algebraic.Zero[uctrans.PrivilegeOptions]()
	}
	return s.privilege
}

func (s *Session) TargetSummary() TargetSummary {
	if s == nil || !s.valid {
		return TargetSummary{}
	}
	sum := TargetSummary{
		NodeID:     s.target.NodeID(),
		Privileged: s.privilege.IsActive(),
		Target:     s.target,
	}
	if hop, ok := s.target.Plan().Target(); ok {
		sum.Endpoint = hop.Endpoint().String()
		sum.Username = hop.Username().String()
	}
	sum.DisplayName = sum.NodeID
	if sum.DisplayName == "" && sum.Endpoint != "" {
		sum.DisplayName = sum.Endpoint
		if sum.Username != "" {
			sum.DisplayName = sum.Username + "@" + sum.Endpoint
		}
	}
	if pol, ok := s.privilege.Policy.Get(); ok && s.privilege.IsActive() {
		sum.PrivilegeMode = pol.Method().String()
	}
	if u, ok := s.privilege.TargetUser.Get(); ok && u.IsValid() {
		sum.TargetUser = u.String()
	}
	return sum
}

func (s *Session) Disconnected() <-chan struct{} {
	if s == nil || !s.valid || s.closed.Load() {
		return closedChan()
	}
	return s.lease.Disconnected()
}

func (s *Session) DisconnectErr() error {
	if s == nil || !s.valid {
		return engineutil.ErrEngineNotInitialized
	}
	if p := s.disconnErr.Load(); p != nil {
		return *p
	}
	if err := s.lease.DisconnectErr(); err != nil {
		return engineutil.MapEngineError(err)
	}
	if s.deps.IsEngineClosed() {
		return engineutil.ErrEngineClosed
	}
	if s.closed.Load() {
		return closedSessionErr()
	}
	return nil
}

func (s *Session) Close(ctx context.Context) error {
	switch {
	case s == nil || !s.valid:
		return engineutil.ErrEngineNotInitialized
	case ctx == nil:
		return engineutil.ErrNilContext
	case s.closed.Load():
		return s.cachedCloseErr()
	}
	_ = s.closeMu.Lock(context.Background())
	defer s.closeMu.Unlock()
	if s.closed.Load() {
		return s.cachedCloseErr()
	}
	prior := s.lease.DisconnectErr()
	err := s.deps.Transfer.CloseSFTPSession(context.WithoutCancel(ctx), s.lease.Handle())
	if s.deps.Unregister != nil {
		s.deps.Unregister(s)
	}
	fallback := closedSessionErr()
	if s.deps.IsEngineClosed() {
		fallback = engineutil.ErrEngineClosed
		err = nil
	}
	s.recordDisconnectErr(prior, fallback)
	mapped := engineutil.MapEngineError(err)
	s.closeErr.Store(&mapped)
	s.closed.Store(true)
	return mapped
}

func (s *Session) MarkEngineClosed() {
	if s == nil || !s.valid {
		return
	}
	prior := s.lease.DisconnectErr()
	s.recordDisconnectErr(prior, engineutil.ErrEngineClosed)
	var nilErr error
	s.closeErr.CompareAndSwap(nil, &nilErr)
	s.closed.Store(true)
}

func (s *Session) NewOperationStream(ctx context.Context, buffer int) (*events.OperationStream, error) {
	if err := s.checkOpenCtx(ctx); err != nil {
		return nil, err
	}
	if s.deps.NewOperationStream == nil {
		return nil, engineutil.ErrEngineNotInitialized
	}
	return s.deps.NewOperationStream(ctx, buffer)
}

func (s *Session) cachedCloseErr() error {
	if p := s.closeErr.Load(); p != nil {
		return *p
	}
	return nil
}

func (s *Session) recordDisconnectErr(prior, fallback error) {
	cause := fallback
	if prior != nil {
		cause = engineutil.MapEngineError(prior)
	}
	s.disconnErr.CompareAndSwap(nil, &cause)
}

func (s *Session) checkOpenCtx(ctx context.Context) error {
	switch {
	case s == nil || !s.valid:
		return engineutil.ErrEngineNotInitialized
	case ctx == nil:
		return engineutil.ErrNilContext
	case s.deps.IsEngineClosed():
		return engineutil.ErrEngineClosed
	case s.closed.Load():
		return closedSessionErr()
	default:
		return ctx.Err()
	}
}

func (s *Session) callBase(req engineutil.CallOptions) uctrans.CallBase {
	return uctrans.CallBase{
		Plan:            s.target.Plan(),
		NodeID:          s.target.NodeID(),
		Privilege:       s.privilege,
		SessionHandle:   algebraic.Some(s.lease.Handle()),
		Risk:            req.Risk,
		Approver:        req.Approver,
		OperationStream: req.OperationStream,
	}
}

//xops:syncclosure
func runSessionTrans[T any](
	s *Session,
	ctx context.Context,
	opts engineutil.CallOptions,
	fn func(context.Context, uctrans.CallBase) (T, error),
) (T, error) {
	defer engineutil.CloseStreamIfNonNil(opts.OperationStream)
	if err := s.checkOpenCtx(ctx); err != nil {
		return algebraic.Zero[T](), err
	}
	var out T
	err := s.deps.RunOp(ctx, func(runCtx context.Context) error {
		if s.closed.Load() {
			return closedSessionErr()
		}
		var rErr error
		out, rErr = fn(runCtx, s.callBase(opts))
		return rErr
	})
	return out, err
}

//xops:syncclosure
func runSessionTransErr(
	s *Session,
	ctx context.Context,
	opts engineutil.CallOptions,
	fn func(context.Context, uctrans.CallBase) error,
) error {
	_, err := runSessionTrans(s, ctx, opts, func(c context.Context, b uctrans.CallBase) (struct{}, error) {
		return struct{}{}, fn(c, b)
	})
	return err
}

func closedSessionErr() error {
	return domi18n.WrapSentinel(engineutil.ErrHandleRevoked, ports.ErrClosed)
}

func closedChan() <-chan struct{} {
	ch := make(chan struct{})
	close(ch)
	return ch
}
