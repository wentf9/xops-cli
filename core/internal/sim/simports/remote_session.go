package simports

import (
	"context"
	"io"
	"sync"
	"sync/atomic"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/internal/sim/memtree"
	"github.com/wentf9/xops-cli/core/ports"
)

//xops:opaque
//xops:failclosed
type RemoteSession struct {
	inner            *memtree.RemoteSession
	aliveFn          func() bool
	onClose          func()
	initialized      bool
	closed           atomic.Bool
	directNativeTTY  atomic.Bool
	closeOnce        sync.Once
	mu               sync.Mutex
	lastSubsystem    string
	lastForwardAgent algebraic.Option[inventory.AgentSpec]
	lastEscapeChar   algebraic.Option[option.EscapeCharSpec]
}

func NewRemoteSession(aliveFn func() bool, cfg memtree.SessionFaultConfig, onClose func()) *RemoteSession {
	return &RemoteSession{
		inner:       memtree.NewRemoteSession(aliveFn, cfg),
		aliveFn:     aliveFn,
		onClose:     onClose,
		initialized: true,
	}
}

func (s *RemoteSession) isReady() bool { return s != nil && s.initialized && s.inner != nil }

func (s *RemoteSession) StdinPipe() (io.WriteCloser, error) {
	if !s.isReady() {
		return nil, ports.ErrClosed
	}
	return s.inner.StdinPipe()
}

func (s *RemoteSession) StdoutPipe() (io.Reader, error) {
	if !s.isReady() {
		return nil, ports.ErrClosed
	}
	return s.inner.StdoutPipe()
}

func (s *RemoteSession) StderrPipe() (io.Reader, error) {
	if !s.isReady() {
		return nil, ports.ErrClosed
	}
	return s.inner.StderrPipe()
}

func (s *RemoteSession) BeginStartLocked(streams ports.ExecStreams) error {
	if !s.isReady() {
		return ports.ErrClosed
	}
	return s.inner.BeginStartLocked(streams)
}

func validateExecStreamsOptions(streams ports.ExecStreams) error {
	if ag, ok := streams.ForwardAgent.Get(); ok && !ag.IsValid() {
		return ports.ErrInvalidArgument
	}
	if esc, ok := streams.EscapeChar.Get(); ok && !esc.IsValid() {
		return ports.ErrInvalidArgument
	}
	return nil
}

func (s *RemoteSession) Start(ctx context.Context, cmd execution.CommandPlan, streams ports.ExecStreams) error {
	if !s.isReady() {
		return ports.ErrClosed
	}
	if err := validateExecStreamsOptions(streams); err != nil {
		return err
	}
	if err := s.inner.Start(ctx, cmd, streams); err != nil {
		return err
	}
	s.mu.Lock()
	s.lastForwardAgent = streams.ForwardAgent
	s.lastEscapeChar = streams.EscapeChar
	s.mu.Unlock()
	return nil
}

func (s *RemoteSession) StartShell(ctx context.Context, streams ports.ExecStreams) error {
	if !s.isReady() {
		return ports.ErrClosed
	}
	if err := validateExecStreamsOptions(streams); err != nil {
		return err
	}
	if err := s.inner.StartShell(ctx, streams); err != nil {
		return err
	}
	s.mu.Lock()
	s.lastForwardAgent = streams.ForwardAgent
	s.lastEscapeChar = streams.EscapeChar
	s.mu.Unlock()
	return nil
}

func (s *RemoteSession) StartSubsystem(ctx context.Context, subsystem string, streams ports.ExecStreams) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !s.isReady() || s.closed.Load() || s.aliveFn == nil || !s.aliveFn() {
		return ports.ErrClosed
	}
	if !execution.IsValidSubsystemName(subsystem) {
		return ports.ErrInvalidArgument
	}
	if err := validateExecStreamsOptions(streams); err != nil {
		return err
	}
	if err := s.inner.StartShell(ctx, streams); err != nil {
		return err
	}
	s.mu.Lock()
	s.lastSubsystem = subsystem
	s.lastForwardAgent = streams.ForwardAgent
	s.lastEscapeChar = streams.EscapeChar
	s.mu.Unlock()
	return nil
}

func (s *RemoteSession) SetDirectNativeTTY(enabled bool) {
	if s.isReady() {
		s.directNativeTTY.Store(enabled)
	}
}

func (s *RemoteSession) UsesDirectNativeTTY() bool {
	return s.isReady() && s.directNativeTTY.Load()
}

func (s *RemoteSession) ResizePTY(ctx context.Context, size ports.TerminalSize) error {
	if !s.isReady() {
		return ports.ErrClosed
	}
	return s.inner.ResizePTY(ctx, size)
}

func (s *RemoteSession) Signal(ctx context.Context, sig string) error {
	if !s.isReady() {
		return ports.ErrClosed
	}
	return s.inner.Signal(ctx, sig)
}

func (s *RemoteSession) Wait(ctx context.Context) (execution.ExecutionOutcome, error) {
	if !s.isReady() {
		return nil, ports.ErrClosed
	}
	return s.inner.Wait(ctx)
}

func (s *RemoteSession) Close() error {
	if !s.isReady() {
		return nil
	}
	s.closed.Store(true)
	err := s.inner.Close()
	s.closeOnce.Do(func() {
		if s.onClose != nil {
			s.onClose()
		}
	})
	return err
}

func (s *RemoteSession) LastSubsystem() string {
	if !s.isReady() {
		return ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastSubsystem
}

func (s *RemoteSession) LastForwardAgent() algebraic.Option[inventory.AgentSpec] {
	if !s.isReady() {
		return algebraic.None[inventory.AgentSpec]()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastForwardAgent
}

func (s *RemoteSession) LastEscapeChar() algebraic.Option[option.EscapeCharSpec] {
	if !s.isReady() {
		return algebraic.None[option.EscapeCharSpec]()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastEscapeChar
}
