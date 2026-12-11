package vaultagent

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/sys"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type Spec struct {
	RunDir        pathalg.LocalDir
	Entropy       ports.Entropy
	Executable    string
	HandshakeFlag string
}

//xops:opaque
//xops:failclosed
type Transport struct {
	runDir        pathalg.LocalDir
	handshakeFlag string
	spawner       *sys.DetachedMuxSpawner
	spawnMu       *conc.CtxMutex
	closed        atomic.Bool
	closeOnce     sync.Once
	closeErr      error
	valid         bool
}

func NewTransport(spec Spec) (*Transport, error) {
	if !spec.RunDir.IsValid() || !spec.RunDir.IsAbs() {
		return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "RunDir"))
	}
	flag, err := resolveHandshakeFlag(spec.HandshakeFlag)
	if err != nil {
		return nil, err
	}
	spawner, err := sys.NewDetachedMuxSpawner(sys.DetachedMuxSpawnerSpec{
		RunDir:     spec.RunDir,
		Entropy:    spec.Entropy,
		Executable: spec.Executable,
	})
	if err != nil {
		return nil, err
	}
	return &Transport{
		runDir:        spec.RunDir,
		handshakeFlag: flag,
		spawner:       spawner,
		spawnMu:       conc.NewCtxMutex(),
		valid:         true,
	}, nil
}

func resolveHandshakeFlag(raw string) (string, error) {
	flag := strings.TrimSpace(raw)
	if flag == "" {
		return DefaultHandshakeFlag, nil
	}
	if !strings.HasPrefix(flag, "-") || strings.ContainsAny(flag, " \t\r\n=") || security.HasForbiddenStrictText(flag) {
		return "", i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "HandshakeFlag"))
	}
	return flag, nil
}

func (t *Transport) SocketPath() (osfs.ControlSocketPath, error) {
	if t == nil || !t.valid {
		return algebraic.Zero[osfs.ControlSocketPath](), i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNotInitialized, i18n.Str("component", "Transport"))
	}
	joined, err := t.runDir.JoinComponent(socketFileName)
	if err != nil {
		return algebraic.Zero[osfs.ControlSocketPath](), err
	}
	src, err := pathalg.ParseLocalSourcePath(joined.String())
	if err != nil {
		return algebraic.Zero[osfs.ControlSocketPath](), err
	}
	return osfs.ControlSocketPathFromSource(src)
}

func (t *Transport) Dial(ctx context.Context) (io.ReadWriteCloser, error) {
	if err := t.checkReady(ctx); err != nil {
		return nil, err
	}
	sockPath, err := t.SocketPath()
	if err != nil {
		return nil, err
	}
	conn, _, err := osfs.DialUnixVerified(ctx, sockPath)
	if err != nil {
		return nil, mapDialErr(ctx, err)
	}
	return conn, nil
}

func (t *Transport) EnsureStarted(ctx context.Context) error {
	if err := t.checkReady(ctx); err != nil {
		return err
	}
	if err := t.verifyLiveDial(ctx); err == nil {
		return nil
	} else if !errors.Is(err, ports.ErrNotFound) {
		return err
	}
	return t.spawnMu.WithLock(ctx, func() error {
		return t.ensureStartedLocked(ctx)
	})
}

func (t *Transport) Close() error {
	if t == nil || !t.valid {
		return nil
	}
	t.closeOnce.Do(func() {
		t.closed.Store(true)
		if t.spawner != nil {
			t.closeErr = t.spawner.Close()
		}
	})
	return t.closeErr
}

func (t *Transport) checkReady(ctx context.Context) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if t == nil || !t.valid {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNotInitialized, i18n.Str("component", "Transport"))
	}
	if t.closed.Load() {
		return ports.ErrClosed
	}
	return ctx.Err()
}

func (t *Transport) verifyLiveDial(ctx context.Context) error {
	conn, err := t.Dial(ctx)
	if err != nil {
		return err
	}
	_ = conn.Close()
	return nil
}

func (t *Transport) ensureStartedLocked(ctx context.Context) error {
	if err := t.checkReady(ctx); err != nil {
		return err
	}
	if err := t.verifyLiveDial(ctx); err == nil {
		return nil
	} else if !errors.Is(err, ports.ErrNotFound) {
		return err
	}

	sockPath, err := t.SocketPath()
	if err != nil {
		return err
	}
	status, err := osfs.PruneStaleUnixSocket(ctx, sockPath)
	if err != nil {
		return err
	}
	if status == osfs.SocketProbeLive {
		return t.verifyLiveDial(ctx)
	}
	if status == osfs.SocketProbeNotSocket {
		return osfs.ErrNotSocket
	}

	payload, err := MarshalHandshakeSpec(HandshakeSpec{
		Version:     HandshakeVersion,
		SocketPath:  sockPath.NativePath(),
		IdleSweepMs: DefaultIdleSweepMs,
	})
	if err != nil {
		return err
	}
	res, spawnErr := t.spawner.Spawn(ctx, sys.DetachedSpawnRequest{
		ArgsSpec: &sys.DetachedFixedArgs{
			HandshakeFlag: t.handshakeFlag,
		},
		Payload: payload,
	})
	if spawnErr != nil {
		return t.handleSpawnError(ctx, spawnErr)
	}
	return t.handleSpawnReceipt(ctx, res.Receipt)
}

func (t *Transport) handleSpawnError(ctx context.Context, spawnErr error) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	if errors.Is(spawnErr, osfs.ErrSlotOccupied) {
		if dErr := t.verifyLiveDial(ctx); dErr == nil {
			return nil
		}
	}
	return spawnErr
}

func (t *Transport) handleSpawnReceipt(ctx context.Context, raw []byte) error {
	rec, err := UnmarshalHandshakeReceipt(raw)
	if err != nil {
		return err
	}
	if rec.Ready {
		return nil
	}
	if rec.ErrorCode == ErrCodeSlotOccupied {
		if dErr := t.verifyLiveDial(ctx); dErr == nil {
			return nil
		} else {
			return domi18n.WrapSentinel(osfs.ErrSlotOccupied, dErr)
		}
	}
	detail := strings.TrimSpace(rec.Error)
	if detail == "" {
		detail = strings.TrimSpace(rec.ErrorCode)
	}
	return domi18n.WrapSentinel(ports.ErrDialFailed, domi18n.E(domi18n.KeyCommonFieldInvalid,
		domi18n.Str("field", "vault_agent"),
		domi18n.BoundStr("value", detail)))
}

func mapDialErr(ctx context.Context, err error) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	if isSocketUnavailableErr(err) {
		if errors.Is(err, ports.ErrNotFound) {
			return err
		}
		return domi18n.WrapSentinel(ports.ErrNotFound, err)
	}
	if errors.Is(err, osfs.ErrUnauthorizedPeer) {
		return domi18n.WrapSentinel(ports.ErrPermissionDenied, err)
	}
	return err
}

func Serve(
	ctx context.Context,
	sockPath osfs.ControlSocketPath,
	onReady func() error,
	handleConn func(context.Context, io.ReadWriteCloser),
) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !sockPath.IsValid() {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "sockPath"))
	}
	if handleConn == nil {
		return ports.ErrNilCallback
	}
	slotOpts := osfs.SocketSlotOptions{
		ReplaceStale: true,
		FilePerm:     0o600,
		PeerPolicy:   osfs.SocketPeerOwnerOnly,
	}
	return osfs.WithSocketSlot(ctx, sockPath, slotOpts, func(slot *osfs.SocketSlot) error {
		if onReady != nil {
			if err := onReady(); err != nil {
				return err
			}
		}
		return serveSocketSlot(ctx, slot, handleConn)
	})
}

func serveSocketSlot(
	ctx context.Context,
	//xops:borrowed
	slot *osfs.SocketSlot,
	handleConn func(context.Context, io.ReadWriteCloser),
) error {
	if err := ctx.Err(); err != nil {
		return mapServeExitCtxErr(err)
	}
	sem := make(chan struct{}, defaultMaxConcurrentConns)
	return conc.RunScoped(ctx, func(sCtx context.Context, n *conc.Nursery) error {
		return runAcceptAbortWatchdog(sCtx, func() { _ = slot.Listener().Close() }, func() error {
			return acceptVerifiedLoop(sCtx, n, slot, sem, handleConn)
		})
	})
}

//xops:syncclosure
func runAcceptAbortWatchdog(
	ctx context.Context,
	onAbort func(),
	op func() error,
) error {
	var completed atomic.Bool
	doneCh := make(chan struct{})
	var opErr error
	triggerAbort := func() {
		if !completed.Load() && onAbort != nil {
			onAbort()
		}
	}
	scopeErr := conc.RunScoped(ctx, func(_ context.Context, n *conc.Nursery) error {
		if err := n.Go(func(wCtx context.Context) error {
			select {
			case <-doneCh:
			case <-wCtx.Done():
				triggerAbort()
			}
			return nil
		}); err != nil {
			return err
		}
		opErr = op()
		completed.Store(true)
		close(doneCh)
		return nil
	})
	if opErr != nil {
		return opErr
	}
	if completed.Load() && ctx.Err() == nil {
		return nil
	}
	return scopeErr
}

func acceptVerifiedLoop(
	ctx context.Context,
	n *conc.Nursery,
	//xops:borrowed
	slot *osfs.SocketSlot,
	sem chan struct{},
	handleConn func(context.Context, io.ReadWriteCloser),
) error {
	for {
		conn, _, err := slot.AcceptVerified()
		if err != nil {
			cont, retErr := classifyAcceptVerifiedErr(ctx, err)
			if cont {
				continue
			}
			return retErr
		}
		if !acquireConnSlot(ctx, sem) {
			_ = conn.Close()
			return mapServeExitCtxErr(ctx.Err())
		}
		if err := spawnVerifiedConnWorker(n, conn, sem, handleConn); err != nil {
			return mapServeDispatchErr(ctx, err)
		}
	}
}

func classifyAcceptVerifiedErr(ctx context.Context, err error) (cont bool, retErr error) {
	if errors.Is(err, osfs.ErrUnauthorizedPeer) && ctx.Err() == nil {
		return true, nil
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return false, mapServeExitCtxErr(ctxErr)
	}
	if isBenignListenerCloseErr(err) {
		return false, nil
	}
	return false, err
}

func mapServeDispatchErr(ctx context.Context, err error) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return mapServeExitCtxErr(ctxErr)
	}
	return err
}

func acquireConnSlot(ctx context.Context, sem chan struct{}) bool {
	select {
	case sem <- struct{}{}:
		return true
	case <-ctx.Done():
		return false
	}
}

func spawnVerifiedConnWorker(
	n *conc.Nursery,
	conn *net.UnixConn,
	sem chan struct{},
	handleConn func(context.Context, io.ReadWriteCloser),
) error {
	if err := n.Go(func(cCtx context.Context) error {
		defer func() { <-sem }()
		closedByCancel := make(chan struct{})
		stopCancel := context.AfterFunc(cCtx, func() {
			defer close(closedByCancel)
			_ = conn.Close()
		})
		defer func() {
			if !stopCancel() {
				<-closedByCancel
			}
			_ = conn.Close()
		}()
		handleConn(cCtx, conn)
		return nil
	}); err != nil {
		<-sem
		_ = conn.Close()
		return err
	}
	return nil
}

func mapServeExitCtxErr(err error) error {
	if errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	return nil
}

func isBenignListenerCloseErr(err error) bool {
	return errors.Is(err, net.ErrClosed) ||
		errors.Is(err, os.ErrClosed) ||
		errors.Is(err, ports.ErrClosed) ||
		errors.Is(err, ports.ErrHandleExpired)
}
