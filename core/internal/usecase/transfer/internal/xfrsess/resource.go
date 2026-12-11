package xfrsess

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/internal/xfrcore"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	DefaultKeepAliveInterval        = 30 * time.Second
	DefaultKeepAliveCountMax uint32 = 3
)

type Config struct {
	PlanDigest            plan.PlanDigest
	PinnedConn            ports.TransportConn
	RevokeCtx             context.Context
	Clock                 ports.Clock
	RFS                   ports.RemoteFSPort
	Privilege             xfrcore.ResolvedTransferPrivilege
	MaterializedStreamReq ports.PrivilegeStreamRequest
	PrivRemoteFS          ports.PrivilegedRemoteFSPort
	KeepAliveInterval     time.Duration
	KeepAliveCountMax     uint32
	OnDisconnect          func()
}

type disconnectState struct {
	ch   chan struct{}
	err  atomic.Pointer[error]
	once sync.Once
}

func newDisconnectState() *disconnectState {
	return &disconnectState{ch: make(chan struct{})}
}

func (d *disconnectState) setErr(cause error) {
	if cause == nil {
		cause = ports.ErrClosed
	}
	d.err.CompareAndSwap(nil, &cause)
}

func (d *disconnectState) closeCh() {
	d.once.Do(func() { close(d.ch) })
}

//xops:opaque
//xops:failclosed
type Observer struct {
	state *disconnectState
	valid bool
}

func (o Observer) IsValid() bool { return o.valid && o.state != nil }

func (o Observer) IsZero() bool { return !o.IsValid() }

func (o Observer) Disconnected() <-chan struct{} {
	if !o.valid || o.state == nil {
		return closedSignalChan()
	}
	return o.state.ch
}

func (o Observer) DisconnectErr() error {
	if !o.valid || o.state == nil {
		return ports.ErrClosed
	}
	if p := o.state.err.Load(); p != nil {
		return *p
	}
	return nil
}

//xops:opaque
//xops:failclosed
type SessionResource struct {
	planDigest      plan.PlanDigest
	pinnedConn      ports.TransportConn
	revokeCtx       context.Context
	clock           ports.Clock
	priv            xfrcore.ResolvedTransferPrivilege
	materializedReq ports.PrivilegeStreamRequest
	privRemoteFS    ports.PrivilegedRemoteFSPort
	onDisconnect    func()

	state      *disconnectState
	notifyOnce sync.Once

	mu          *conc.CtxMutex
	rfs         ports.RemoteFSPort
	gen         uint64
	inFlight    int
	idleCh      chan struct{}
	invalidated bool
	rebuilding  bool
	rebuildCh   chan struct{}
	closed      atomic.Bool

	lifeNursery *conc.Nursery
	closeOnce   sync.Once
	closeErr    error
	valid       bool
}

var _ pool.ManagedResource = (*SessionResource)(nil)

func New(cfg Config) (*SessionResource, error) {
	if !cfg.PlanDigest.IsValid() || cfg.PinnedConn == nil || cfg.RevokeCtx == nil || cfg.Clock == nil || cfg.RFS == nil {
		return nil, domi18n.EF(xfrcore.ErrInvalidRequest, domi18n.KeyCommonFieldNil, domi18n.Str("field", "SessionResource.Config"))
	}
	if cfg.KeepAliveInterval < 0 {
		return nil, domi18n.EF(xfrcore.ErrInvalidRequest, domi18n.KeyCommonFieldNegative, domi18n.Str("field", "KeepAliveInterval"))
	}
	if cfg.Privilege.Active && cfg.PrivRemoteFS == nil {
		return nil, domi18n.EF(ports.ErrUnsupported, domi18n.KeyCommonMissingDep, domi18n.Str("component", "PrivilegedRemoteFSPort"))
	}
	lifeN, err := conc.NewNursery(context.Background())
	if err != nil {
		return nil, err
	}
	idleCh := make(chan struct{})
	close(idleCh)
	matReq := cfg.MaterializedStreamReq
	if cfg.Privilege.Active && !matReq.IsValid() {
		matReq = cfg.Privilege.StreamReq
	}
	res := &SessionResource{
		planDigest:      cfg.PlanDigest,
		pinnedConn:      cfg.PinnedConn,
		revokeCtx:       cfg.RevokeCtx,
		clock:           cfg.Clock,
		priv:            cfg.Privilege,
		materializedReq: matReq,
		privRemoteFS:    cfg.PrivRemoteFS,
		onDisconnect:    cfg.OnDisconnect,
		state:           newDisconnectState(),
		mu:              conc.NewCtxMutex(),
		rfs:             cfg.RFS,
		gen:             1,
		idleCh:          idleCh,
		lifeNursery:     lifeN,
		valid:           true,
	}
	waitDone := extractWaitDone(cfg.PinnedConn)
	if err := res.startSupervisors(waitDone, cfg.KeepAliveInterval, cfg.KeepAliveCountMax); err != nil {
		_ = res.Close()
		return nil, err
	}
	return res, nil
}

func (s *SessionResource) IsValid() bool {
	return s != nil && s.valid && !s.closed.Load() && s.pinnedConn != nil && s.mu != nil && s.revokeCtx != nil
}

func (s *SessionResource) Disconnected() <-chan struct{} {
	if s == nil || !s.valid || s.state == nil {
		return closedSignalChan()
	}
	return s.state.ch
}

func (s *SessionResource) DisconnectErr() error {
	if s == nil || !s.valid || s.state == nil {
		return ports.ErrClosed
	}
	if p := s.state.err.Load(); p != nil {
		return *p
	}
	return nil
}

func (s *SessionResource) Observer() Observer {
	if s == nil || !s.valid || s.state == nil {
		return Observer{}
	}
	return Observer{state: s.state, valid: true}
}

func (s *SessionResource) MarkClosed() {
	if s == nil || !s.valid {
		return
	}
	s.closed.Store(true)
	cause := pool.ErrHandleRevoked
	if s.revokeCtx != nil && s.revokeCtx.Err() != nil {
		if c := context.Cause(s.revokeCtx); c != nil {
			cause = c
		}
	}
	s.recordDisconnect(cause)
}

func (s *SessionResource) MatchesPlanAndPrivilege(pd plan.PlanDigest, priv xfrcore.ResolvedTransferPrivilege) bool {
	if !s.IsValid() || !pd.IsValid() || !s.planDigest.Equal(pd) {
		return false
	}
	return s.priv.Equal(priv)
}

//xops:syncclosure
func (s *SessionResource) WithRemoteFS(ctx context.Context, fn func(context.Context, ports.RemoteFSPort) error) error {
	if !s.IsValid() {
		return s.disconnectOrClosedErr()
	}
	if ctx == nil {
		return xfrcore.ErrNilContext
	}
	if fn == nil {
		return ports.ErrNilCallback
	}
	rfs, gen, err := s.acquireSubsystem(ctx)
	if err != nil {
		return err
	}
	var fnErr error
	completed := false
	defer func() {
		s.releaseSubsystem(rfs, gen, fnErr, !completed)
	}()
	fnErr = fn(ctx, rfs)
	completed = true
	return fnErr
}

func (s *SessionResource) Close() error {
	if s == nil || !s.valid {
		return nil
	}
	s.closed.Store(true)
	cause := ports.ErrClosed
	if s.revokeCtx != nil && s.revokeCtx.Err() != nil {
		if c := context.Cause(s.revokeCtx); c != nil {
			cause = c
		}
	}
	s.recordDisconnect(cause)
	s.closeOnce.Do(func() {
		nErr := s.lifeNursery.Close()
		var rfs ports.RemoteFSPort
		if s.mu != nil && s.mu.Lock(context.Background()) == nil {
			rfs = s.rfs
			s.rfs = nil
			s.mu.Unlock()
		}
		var rfsErr error
		if rfs != nil {
			rfsErr = rfs.Close()
		}
		connErr := s.pinnedConn.Close()
		s.closeErr = errors.Join(nErr, rfsErr, connErr)
	})
	return s.closeErr
}

type acquireStepResult struct {
	rfs       ports.RemoteFSPort
	gen       uint64
	waitCh    <-chan struct{}
	rebuild   bool
	oldRFS    ports.RemoteFSPort
	rebuildCh chan struct{}
}

func (s *SessionResource) acquireSubsystem(ctx context.Context) (ports.RemoteFSPort, uint64, error) {
	for {
		step, err := s.tryAcquireStep(ctx)
		if err != nil {
			return nil, 0, err
		}
		if step.rfs != nil {
			return step.rfs, step.gen, nil
		}
		if step.waitCh != nil {
			if err := s.waitSignal(ctx, step.waitCh); err != nil {
				return nil, 0, err
			}
			continue
		}
		if step.rebuild {
			if err := s.rebuildSubsystem(ctx, step.oldRFS, step.rebuildCh); err != nil {
				return nil, 0, err
			}
		}
	}
}

func (s *SessionResource) tryAcquireStep(ctx context.Context) (acquireStepResult, error) {
	if err := s.checkOpenCtx(ctx); err != nil {
		return acquireStepResult{}, err
	}
	if err := s.mu.Lock(ctx); err != nil {
		return acquireStepResult{}, err
	}
	defer s.mu.Unlock()
	if s.closed.Load() || s.revokeCtx.Err() != nil {
		return acquireStepResult{}, s.disconnectOrClosedErr()
	}
	if s.rfs != nil && !s.invalidated && !isSubsystemAlive(s.rfs) {
		s.invalidated = true
	}
	if waitCh, waiting := s.pendingWaitLocked(); waiting {
		return acquireStepResult{waitCh: waitCh}, nil
	}
	if s.invalidated || s.rfs == nil {
		oldRFS := s.rfs
		s.rfs = nil
		s.rebuilding = true
		rebuildCh := make(chan struct{})
		s.rebuildCh = rebuildCh
		return acquireStepResult{rebuild: true, oldRFS: oldRFS, rebuildCh: rebuildCh}, nil
	}
	rfs, gen := s.rfs, s.gen
	if s.inFlight == 0 {
		s.idleCh = make(chan struct{})
	}
	s.inFlight++
	return acquireStepResult{rfs: rfs, gen: gen}, nil
}

func (s *SessionResource) pendingWaitLocked() (<-chan struct{}, bool) {
	if s.rebuilding {
		return s.rebuildCh, true
	}
	if (s.invalidated || s.rfs == nil) && s.inFlight > 0 {
		return s.idleCh, true
	}
	return nil, false
}

func (s *SessionResource) rebuildSubsystem(ctx context.Context, oldRFS ports.RemoteFSPort, rebuildCh chan struct{}) error {
	done := false
	defer func() {
		if !done {
			_ = s.finishRebuild(rebuildCh, nil, ports.ErrClosed)
		}
	}()
	if oldRFS != nil {
		_ = oldRFS.Close()
	}
	if !s.pinnedConn.IsAlive() {
		s.triggerDisconnect(ports.ErrClosed, true)
		done = true
		return s.finishRebuild(rebuildCh, nil, s.disconnectOrClosedErr())
	}
	newRFS, openErr := s.openFreshSubsystem(ctx)
	done = true
	return s.finishRebuild(rebuildCh, newRFS, openErr)
}

func (s *SessionResource) finishRebuild(rebuildCh chan struct{}, newRFS ports.RemoteFSPort, openErr error) error {
	_ = s.mu.Lock(context.Background())
	s.rebuilding = false
	s.rebuildCh = nil
	close(rebuildCh)
	if openErr != nil || s.closed.Load() || s.revokeCtx.Err() != nil {
		s.mu.Unlock()
		if newRFS != nil {
			_ = newRFS.Close()
		}
		if openErr != nil {
			if !s.pinnedConn.IsAlive() {
				s.triggerDisconnect(openErr, true)
			}
			return openErr
		}
		return s.disconnectOrClosedErr()
	}
	s.rfs = newRFS
	s.gen++
	s.invalidated = false
	s.mu.Unlock()
	return nil
}

func (s *SessionResource) openFreshSubsystem(ctx context.Context) (ports.RemoteFSPort, error) {
	if !s.priv.Active {
		return s.pinnedConn.OpenRemoteFS(ctx)
	}
	req := s.materializedReq
	if !req.IsValid() {
		req = s.priv.StreamReq
	}
	if !req.NonInteractive() {
		err := domi18n.EF(ports.ErrInteractionUnavailable, domi18n.KeyPrivPasswordRequired)
		s.triggerDisconnect(err, false)
		return nil, err
	}
	return s.privRemoteFS.OpenPrivilegedRemoteFS(ctx, s.pinnedConn, req, nil)
}

func (s *SessionResource) releaseSubsystem(rfs ports.RemoteFSPort, gen uint64, fnErr error, panicked bool) {
	broken := !panicked && (isSubsystemBrokenErr(fnErr) || !isSubsystemAlive(rfs))
	if broken && !s.closed.Load() && !s.pinnedConn.IsAlive() {
		cause := fnErr
		if cause == nil || errors.Is(cause, context.Canceled) || errors.Is(cause, context.DeadlineExceeded) {
			cause = ports.ErrClosed
		}
		s.triggerDisconnect(cause, true)
	}
	var oldRFS ports.RemoteFSPort
	_ = s.mu.Lock(context.Background())
	s.inFlight--
	if s.inFlight == 0 && s.idleCh != nil {
		close(s.idleCh)
		s.idleCh = nil
	}
	if broken && s.gen == gen && !s.closed.Load() {
		s.invalidated = true
	}
	if s.inFlight == 0 && s.invalidated && !s.rebuilding && s.rfs != nil {
		oldRFS = s.rfs
		s.rfs = nil
	}
	s.mu.Unlock()
	if oldRFS != nil {
		_ = oldRFS.Close()
	}
}
