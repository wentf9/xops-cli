package xfrsess

import (
	"cmp"
	"context"
	"errors"
	"io"
	"net"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/ports"
)

type waitDoneProvider interface {
	WaitDone() <-chan struct{}
}

type subsystemLiveness interface {
	IsAlive() bool
}

func isSubsystemAlive(rfs ports.RemoteFSPort) bool {
	if rfs == nil {
		return false
	}
	if live, ok := rfs.(subsystemLiveness); ok {
		return live.IsAlive()
	}
	return true
}

func (s *SessionResource) startSupervisors(waitDone <-chan struct{}, interval time.Duration, countMax uint32) error {
	if err := s.lifeNursery.Go(func(nCtx context.Context) error {
		return s.runDisconnectWatcher(nCtx, waitDone)
	}); err != nil {
		return err
	}
	if interval > 0 {
		maxMisses := countMax
		if maxMisses == 0 {
			maxMisses = DefaultKeepAliveCountMax
		}
		if err := s.lifeNursery.Go(func(nCtx context.Context) error {
			return s.runKeepAlive(nCtx, interval, maxMisses)
		}); err != nil {
			return err
		}
	}
	return nil
}

func (s *SessionResource) runDisconnectWatcher(nCtx context.Context, waitDone <-chan struct{}) error {
	if nCtx.Err() != nil || s.closed.Load() {
		return nil
	}
	if s.revokeCtx.Err() != nil {
		s.triggerDisconnect(s.revokeCause(), false)
		return nil
	}
	select {
	case <-nCtx.Done():
		return nil
	case <-s.revokeCtx.Done():
		s.triggerDisconnect(s.revokeCause(), false)
		return nil
	case <-waitDone:
		if nCtx.Err() != nil || s.closed.Load() {
			return nil
		}
		if s.revokeCtx.Err() != nil {
			s.triggerDisconnect(s.revokeCause(), false)
			return nil
		}
		s.triggerDisconnect(ports.ErrClosed, true)
		return nil
	}
}

func (s *SessionResource) revokeCause() error {
	if s != nil && s.revokeCtx != nil {
		if cause := context.Cause(s.revokeCtx); cause != nil {
			return cause
		}
	}
	return pool.ErrHandleRevoked
}

func (s *SessionResource) runKeepAlive(nCtx context.Context, interval time.Duration, maxMisses uint32) error {
	tm := s.clock.NewTimer(interval)
	defer tm.Stop()
	var misses uint32
	for {
		select {
		case <-nCtx.Done():
			return nil
		case <-s.state.ch:
			return nil
		case <-tm.C():
		}
		if s.closed.Load() || nCtx.Err() != nil {
			return nil
		}
		err := s.sendBoundedKeepAlive(nCtx, interval)
		if err == nil {
			misses = 0
			tm.Reset(interval)
			continue
		}
		if nCtx.Err() != nil || s.closed.Load() {
			return nil
		}
		misses++
		if misses >= maxMisses {
			s.triggerDisconnect(domi18n.WrapSentinel(ports.ErrClosed, err), true)
			return nil
		}
		tm.Reset(interval)
	}
}

func (s *SessionResource) sendBoundedKeepAlive(ctx context.Context, timeout time.Duration) error {
	probeCtx, cancelProbe := context.WithCancelCause(ctx)
	defer cancelProbe(nil)
	var probeErr error
	runErr := conc.RunScoped(probeCtx, func(_ context.Context, n *conc.Nursery) error {
		ptm := s.clock.NewTimer(timeout)
		if gErr := n.Go(func(wCtx context.Context) error {
			defer ptm.Stop()
			select {
			case <-wCtx.Done():
				return nil
			case <-s.state.ch:
				cancelProbe(ports.ErrClosed)
				return nil
			case <-ptm.C():
				cancelProbe(context.DeadlineExceeded)
				return nil
			}
		}); gErr != nil {
			ptm.Stop()
			return gErr
		}
		probeErr = s.pinnedConn.SendKeepalive(probeCtx)
		if cause := context.Cause(probeCtx); cause != nil && (probeErr == nil || errors.Is(probeErr, context.Canceled)) {
			probeErr = cause
		}
		return nil
	})
	return cmp.Or(probeErr, runErr)
}

func (s *SessionResource) triggerDisconnect(cause error, notifyPool bool) {
	if s.revokeCtx != nil && s.revokeCtx.Err() != nil {
		cause = s.revokeCause()
		notifyPool = false
	}
	alreadyClosed := s.closed.Swap(true)
	s.setDisconnectErr(cause)
	var oldRFS ports.RemoteFSPort
	if s.mu != nil && s.mu.Lock(context.Background()) == nil {
		oldRFS = s.rfs
		s.rfs = nil
		s.mu.Unlock()
	}
	if oldRFS != nil {
		_ = oldRFS.Close()
	}
	if !alreadyClosed && notifyPool && s.onDisconnect != nil {
		s.notifyOnce.Do(s.onDisconnect)
	}
	s.closeDisconnectCh()
}

func (s *SessionResource) recordDisconnect(cause error) {
	s.setDisconnectErr(cause)
	s.closeDisconnectCh()
}

func (s *SessionResource) setDisconnectErr(cause error) {
	if s.state != nil {
		s.state.setErr(cause)
	}
}

func (s *SessionResource) closeDisconnectCh() {
	if s.state != nil {
		s.state.closeCh()
	}
}

func (s *SessionResource) checkOpenCtx(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.closed.Load() || s.revokeCtx.Err() != nil {
		return s.disconnectOrClosedErr()
	}
	return nil
}

func (s *SessionResource) waitSignal(ctx context.Context, ch <-chan struct{}) error {
	if ch == nil {
		return nil
	}
	select {
	case <-ch:
		return nil
	case <-s.state.ch:
		return s.disconnectOrClosedErr()
	case <-s.revokeCtx.Done():
		return s.disconnectOrClosedErr()
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *SessionResource) disconnectOrClosedErr() error {
	if err := s.DisconnectErr(); err != nil {
		return err
	}
	if s != nil && s.revokeCtx != nil {
		if cause := context.Cause(s.revokeCtx); cause != nil {
			return cause
		}
	}
	return ports.ErrClosed
}

func extractWaitDone(conn ports.TransportConn) <-chan struct{} {
	if conn == nil {
		return closedSignalChan()
	}
	if wp, ok := conn.(waitDoneProvider); ok {
		return wp.WaitDone()
	}
	return nil
}

func isSubsystemBrokenErr(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, ports.ErrClosed) ||
		errors.Is(err, ports.ErrCorruptData) ||
		errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, io.ErrClosedPipe) ||
		errors.Is(err, io.ErrShortWrite) ||
		errors.Is(err, net.ErrClosed) ||
		domi18n.HasErrorID(err, domi18n.KeySFTPUnexpectedPacket) ||
		domi18n.HasErrorID(err, domi18n.KeySFTPPacketTruncated) ||
		domi18n.HasErrorID(err, domi18n.KeySFTPPrivStreamFailed)
}

func closedSignalChan() <-chan struct{} {
	ch := make(chan struct{})
	close(ch)
	return ch
}
