package detachrt

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type SpawnerSpec struct {
	RunDir     pathalg.LocalDir
	Entropy    ports.Entropy
	Executable string
}

type SpawnArgsSpec interface {
	sealedSpawnArgsSpec()
}

type FixedSpawnArgs struct {
	Args          []string
	HandshakeFlag string
}

func (*FixedSpawnArgs) sealedSpawnArgsSpec() {}

type DynamicSpawnArgs struct {
	Build func(socketPath string) []string
}

func (*DynamicSpawnArgs) sealedSpawnArgsSpec() {}

type InteractiveStdio struct {
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
}

type SpawnRequest struct {
	ArgsSpec      SpawnArgsSpec
	Env           map[string]string
	WorkDir       algebraic.Option[pathalg.LocalDir]
	InteractiveIO algebraic.Option[InteractiveStdio]
	Payload       []byte
}

type SpawnResult struct {
	PID      int
	Receipt  []byte
	PeerCred osfs.PeerCred
}

//xops:opaque
//xops:failclosed
type Spawner struct {
	runDir     pathalg.LocalDir
	entropy    io.Reader
	executable string
	reaper     detachedChildReaper
	closed     atomic.Bool
	closeOnce  sync.Once
	closeErr   error
	valid      bool
}

func NewSpawner(spec SpawnerSpec) (*Spawner, error) {
	if !spec.RunDir.IsValid() || !spec.RunDir.IsAbs() {
		return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "RunDir"))
	}
	ent := rand.Reader
	if spec.Entropy != nil {
		ent = spec.Entropy
	}
	execPath := strings.TrimSpace(spec.Executable)
	if execPath != "" {
		verified, err := verifyAbsExecutable(execPath)
		if err != nil {
			return nil, err
		}
		execPath = verified
	}
	return &Spawner{
		runDir:     spec.RunDir,
		entropy:    ent,
		executable: execPath,
		valid:      true,
	}, nil
}

func (s *Spawner) Spawn(ctx context.Context, req SpawnRequest) (SpawnResult, error) {
	if err := s.checkSpawnArgs(ctx, req); err != nil {
		return SpawnResult{}, err
	}
	execPath, err := s.resolveExecutable()
	if err != nil {
		return SpawnResult{}, err
	}
	if err := osfs.EnsureOwnerOnlyDir(s.runDir); err != nil {
		return SpawnResult{}, err
	}
	sockPath, err := s.allocateHandshakeSocketPath()
	if err != nil {
		return SpawnResult{}, err
	}
	if err := s.reaper.ensureStarted(); err != nil {
		return SpawnResult{}, err
	}

	var result SpawnResult
	err = osfs.WithSocketSlot(ctx, sockPath, osfs.DefaultSocketSlotOptions(), func(slot *osfs.SocketSlot) error {
		res, hErr := s.spawnAndHandshake(ctx, slot, execPath, req)
		if hErr != nil {
			return hErr
		}
		result = res
		return nil
	})
	if err != nil {
		return SpawnResult{}, err
	}
	return result, nil
}

func (s *Spawner) Close() error {
	if s == nil || !s.valid {
		return nil
	}
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		s.closeErr = s.reaper.close()
	})
	return s.closeErr
}

func (s *Spawner) checkSpawnArgs(ctx context.Context, req SpawnRequest) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if s == nil || !s.valid {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNotInitialized, i18n.Str("component", "DetachedMuxSpawner"))
	}
	if s.closed.Load() {
		return ports.ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if wd, ok := req.WorkDir.Get(); ok && !wd.IsValid() {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "WorkDir"))
	}
	return validateHandshakeJSONPayload(req.Payload, "Payload")
}

func (s *Spawner) resolveExecutable() (string, error) {
	if s.executable != "" {
		return s.executable, nil
	}
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	return verifyAbsExecutable(exe)
}

func (s *Spawner) allocateHandshakeSocketPath() (osfs.ControlSocketPath, error) {
	var rnd [8]byte
	if _, err := io.ReadFull(s.entropy, rnd[:]); err != nil {
		return algebraic.Zero[osfs.ControlSocketPath](), err
	}
	name := "h-" + hex.EncodeToString(rnd[:]) + ".sock"
	joined, err := s.runDir.JoinComponent(name)
	if err != nil {
		return algebraic.Zero[osfs.ControlSocketPath](), err
	}
	src, err := pathalg.ParseLocalSourcePath(joined.String())
	if err != nil {
		return algebraic.Zero[osfs.ControlSocketPath](), err
	}
	return osfs.ControlSocketPathFromSource(src)
}

func buildDetachedChildArgs(req SpawnRequest, nativeSocketPath string) []string {
	switch spec := req.ArgsSpec.(type) {
	case *DynamicSpawnArgs:
		if spec != nil && spec.Build != nil {
			return slices.Clone(spec.Build(nativeSocketPath))
		}
		return []string{defaultDetachedHandshakeFlag, nativeSocketPath}
	case *FixedSpawnArgs:
		if spec == nil {
			return []string{defaultDetachedHandshakeFlag, nativeSocketPath}
		}
		flagName := strings.TrimSpace(spec.HandshakeFlag)
		if flagName == "" {
			flagName = defaultDetachedHandshakeFlag
		}
		out := make([]string, 0, len(spec.Args)+2)
		out = append(out, spec.Args...)
		out = append(out, flagName, nativeSocketPath)
		return out
	default:
		return []string{defaultDetachedHandshakeFlag, nativeSocketPath}
	}
}

func (s *Spawner) spawnAndHandshake(
	ctx context.Context,
	//xops:borrowed
	slot *osfs.SocketSlot,
	execPath string,
	req SpawnRequest,
) (SpawnResult, error) {
	args := buildDetachedChildArgs(req, slot.Path().NativePath())
	cmd, err := startDetachedCmdOS(execPath, args, req)
	if err != nil {
		return SpawnResult{}, err
	}
	pid := cmd.Process.Pid
	tracked, err := s.reaper.track(cmd.Process)
	if err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return SpawnResult{}, err
	}

	waitCtx, cancelWait := context.WithCancel(ctx)
	defer cancelWait()

	var (
		conn *net.UnixConn
		cred osfs.PeerCred
	)
	handshakeErr := runDetachedHandshakeScope(ctx, waitCtx, cancelWait, tracked.exitedCh, func() { _ = slot.Listener().Close() }, func() error {
		var aErr error
		conn, cred, aErr = slot.AcceptVerified()
		if aErr != nil {
			return aErr
		}
		defer func() { _ = conn.Close() }()
		if wErr := writeHandshakeJSONFrame(ctx, conn, req.Payload); wErr != nil {
			return wErr
		}
		receipt, rErr := readHandshakeJSONFrame(ctx, conn)
		if rErr != nil {
			return rErr
		}
		s.reaper.markDetached(tracked)
		tracked.receipt = receipt
		return nil
	})
	if handshakeErr != nil {
		s.reaper.abortAndReap(tracked)
		return SpawnResult{}, mapDetachedSpawnErr(ctx, tracked, handshakeErr)
	}
	return SpawnResult{
		PID:      pid,
		Receipt:  tracked.receipt,
		PeerCred: cred,
	}, nil
}

//xops:syncclosure
func runDetachedHandshakeScope(
	parentCtx context.Context,
	waitCtx context.Context,
	cancelWait context.CancelFunc,
	exitedCh <-chan struct{},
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
	scopeErr := conc.RunScoped(waitCtx, func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(wCtx context.Context) error {
			return watchDetachedHandshakeAbort(wCtx, doneCh, exitedCh, cancelWait, triggerAbort)
		}); gErr != nil {
			return gErr
		}
		opErr = op()
		completed.Store(true)
		close(doneCh)
		return nil
	})
	if opErr != nil {
		return opErr
	}
	if completed.Load() && parentCtx.Err() == nil {
		return nil
	}
	return scopeErr
}

func watchDetachedHandshakeAbort(
	wCtx context.Context,
	doneCh, exitedCh <-chan struct{},
	cancelWait context.CancelFunc,
	triggerAbort func(),
) error {
	select {
	case <-doneCh:
	case <-exitedCh:
		cancelWait()
		triggerAbort()
	case <-wCtx.Done():
		triggerAbort()
	}
	return nil
}

func mapDetachedSpawnErr(ctx context.Context, tracked *trackedDetachedChild, err error) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	if tracked != nil && isClosedChan(tracked.exitedCh) {
		return domi18n.WrapSentinel(ports.ErrClosed, err)
	}
	if errors.Is(err, net.ErrClosed) {
		return domi18n.WrapSentinel(ports.ErrClosed, err)
	}
	return err
}
