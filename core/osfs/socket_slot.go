package osfs

import (
	"context"
	"errors"
	"io/fs"
	"net"
	"os"
	"sync/atomic"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/osfs/internal/osfsutil"
	"github.com/wentf9/xops-cli/core/osfs/internal/unixipc"
	"github.com/wentf9/xops-cli/core/ports"
)

const defaultSocketProbeTimeout = 2 * time.Second

type SocketProbeStatus = osfsutil.SocketProbeStatus

const (
	SocketProbeUnknown   = osfsutil.SocketProbeUnknown
	SocketProbeMissing   = osfsutil.SocketProbeMissing
	SocketProbeNotSocket = osfsutil.SocketProbeNotSocket
	SocketProbeLive      = osfsutil.SocketProbeLive
	SocketProbeStale     = osfsutil.SocketProbeStale
)

type PeerCred = osfsutil.PeerCred

func QueryUnixPeerCred(c *net.UnixConn) (PeerCred, error) {
	return unixipc.RunUnixRawControl(c, queryPeerCredFD, ErrUnauthorizedPeer)
}
func VerifyUnixPeerCurrentUser(c *net.UnixConn) (PeerCred, error) {
	return unixipc.RunUnixRawControl(c, verifyPeerCurrentUserFD, ErrUnauthorizedPeer)
}

type SocketPeerPolicy = osfsutil.SocketPeerPolicy

const (
	SocketPeerPolicyUnset    = osfsutil.SocketPeerPolicyUnset
	SocketPeerOwnerOnly      = osfsutil.SocketPeerOwnerOnly
	SocketPeerFilesystemPerm = osfsutil.SocketPeerFilesystemPerm
)

type SocketSlotOptions = osfsutil.SocketSlotOptions

func DefaultSocketSlotOptions() SocketSlotOptions { return osfsutil.DefaultSocketSlotOptions() }

type resolvedSocketSlotOptions struct {
	replaceStale bool
	filePerm     fs.FileMode
	peerPolicy   SocketPeerPolicy
	confineRoot  string
}

//xops:opaque
//xops:failclosed
type SocketSlot struct {
	path        ControlSocketPath
	ln          *net.UnixListener
	origID      socketFileID
	peerPolicy  SocketPeerPolicy
	confineRoot string
	active      atomic.Bool
}

func (s *SocketSlot) IsActive() bool { return s != nil && s.active.Load() && s.ln != nil }
func (s *SocketSlot) Path() ControlSocketPath {
	if s == nil {
		return algebraic.Zero[ControlSocketPath]()
	}
	return s.path
}
func (s *SocketSlot) Listener() net.Listener {
	if s == nil {
		return &unixipc.BorrowedUnixListener{}
	}
	acceptFn := func(conn *net.UnixConn, err error) (*net.UnixConn, error) {
		if s.peerPolicy == SocketPeerFilesystemPerm {
			if err != nil {
				return nil, osfsutil.MapOSError(err)
			}
			return conn, nil
		}
		c, _, vErr := verifyUnixConnPeer(conn, err)
		return c, vErr
	}
	return unixipc.NewBorrowedUnixListener(s.ln, &s.active, &net.UnixAddr{Net: "unix", Name: s.path.NativePath()}, acceptFn)
}

// AcceptVerified always enforces same-user peer verification regardless of PeerPolicy, closing unauthorized connections.
func (s *SocketSlot) AcceptVerified() (*net.UnixConn, PeerCred, error) {
	if !s.IsActive() {
		return nil, algebraic.Zero[PeerCred](), ports.ErrHandleExpired
	}
	return verifyUnixConnPeer(s.ln.AcceptUnix())
}
func verifyUnixConnPeer(conn *net.UnixConn, err error) (*net.UnixConn, PeerCred, error) {
	if err != nil {
		return nil, algebraic.Zero[PeerCred](), osfsutil.MapOSError(err)
	}
	cred, err := VerifyUnixPeerCurrentUser(conn)
	if err != nil {
		_ = conn.Close()
		return nil, algebraic.Zero[PeerCred](), err
	}
	return conn, cred, nil
}

//xops:syncclosure
//xops:borrowed
func WithSocketSlot(ctx context.Context, path ControlSocketPath, opts SocketSlotOptions, fn func(slot *SocketSlot) error) (retErr error) {
	if err := osfsutil.CheckSocketSlotEntry(ctx, path.IsValid(), fn == nil, ErrInvalidControlPath); err != nil {
		return err
	}
	filePerm, effPolicyCode, confineRoot, err := osfsutil.ResolveSocketSlotConfig(
		opts.FilePerm, uint8(opts.PeerPolicy), opts.ConfineRoot, nativeControlBase, ErrInvalidControlPath, ErrInsecurePermissions,
	)
	if err != nil {
		return err
	}
	resolved := resolvedSocketSlotOptions{opts.ReplaceStale, filePerm, osfsutil.SocketPeerPolicyFromCode(effPolicyCode), confineRoot}
	var slot *SocketSlot
	if err := withSocketDirLockConfinedOS(ctx, path.Dir(), resolved.confineRoot, true, func(dirTok socketDirToken) error {
		if err := prepareSocketSlotLocked(ctx, path, resolved.replaceStale); err != nil {
			return err
		}
		ln, origID, err := listenSocketLockedOS(ctx, path, resolved, dirTok)
		if err == nil {
			slot = &SocketSlot{path: path, ln: ln, origID: origID, peerPolicy: resolved.peerPolicy, confineRoot: resolved.confineRoot}
		}
		return err
	}); err != nil {
		return err
	}
	slot.active.Store(true)
	defer func() {
		slot.active.Store(false)
		retErr = errors.Join(retErr, releaseSocketSlot(slot.path, slot.origID, slot.ln, slot.confineRoot))
	}()
	return fn(slot)
}

//xops:syncclosure
func withSocketDirLockOS(ctx context.Context, dir string, createDir bool, fn func() error) error {
	return withSocketDirLockConfinedOS(ctx, dir, "", createDir, func(socketDirToken) error { return fn() })
}

func releaseSocketSlot(path ControlSocketPath, origID socketFileID, uln *net.UnixListener, confineRoot string) error {
	lockFn := func(c context.Context, d string, cr bool, f func() error) error {
		return withSocketDirLockConfinedOS(c, d, confineRoot, cr, func(socketDirToken) error { return f() })
	}
	return osfsutil.ReleaseSocketSlot(lockFn, path.Dir(),
		func() error { return unlinkSameSocket(path.NativePath(), origID) },
		func() error { return unixipc.CloseUnixListenerSafe(uln) },
		isSocketUnlinkRetryableOS)
}

func inspectSocketCode(nativePath string) (socketFileID, uint8, error) {
	id, s, err := inspectSocketEntryOS(nativePath)
	return id, uint8(s), err
}

func ProbeStaleUnixSocket(ctx context.Context, path ControlSocketPath) (SocketProbeStatus, error) {
	if err := osfsutil.ValidateSocketCtxPath(ctx, path.IsValid(), ErrInvalidControlPath); err != nil {
		return SocketProbeUnknown, err
	}
	st, err := osfsutil.ProbeSocketState(ctx, defaultSocketProbeTimeout,
		func() (socketFileID, uint8, error) { return inspectSocketCode(path.NativePath()) },
		func(pCtx context.Context) error { return unixipc.DialUnixProbe(pCtx, path.NativePath()) },
		isConnRefusedOS, sameSocketFileID)
	return osfsutil.SocketProbeStatusFromCode(st), err
}

func PruneStaleUnixSocket(ctx context.Context, path ControlSocketPath) (SocketProbeStatus, error) {
	if err := osfsutil.ValidateSocketCtxPath(ctx, path.IsValid(), ErrInvalidControlPath); err != nil {
		return SocketProbeUnknown, err
	}
	st, err := osfsutil.PruneStaleSocketState(ctx, path.Dir(),
		func() (socketFileID, uint8, error) { return inspectSocketCode(path.NativePath()) },
		withSocketDirLockOS,
		func() (uint8, error) { s, pErr := ProbeStaleUnixSocket(ctx, path); return uint8(s), pErr },
		func(id socketFileID) error { return unlinkSameSocket(path.NativePath(), id) })
	return osfsutil.SocketProbeStatusFromCode(st), err
}

func DialUnixVerified(ctx context.Context, path ControlSocketPath) (*net.UnixConn, PeerCred, error) {
	if err := osfsutil.ValidateSocketCtxPath(ctx, path.IsValid(), ErrInvalidControlPath); err != nil {
		return nil, algebraic.Zero[PeerCred](), err
	}
	if err := verifySocketTargetBeforeDialOS(path.NativePath()); err != nil {
		return nil, algebraic.Zero[PeerCred](), err
	}
	var dialer net.Dialer
	return verifyUnixConnPeer(dialer.DialUnix(ctx, "unix", nil, &net.UnixAddr{Net: "unix", Name: path.NativePath()}))
}
func prepareSocketSlotLocked(ctx context.Context, path ControlSocketPath, replaceStale bool) error {
	return osfsutil.PrepareSocketSlot(path.NativePath(), replaceStale,
		func() (socketFileID, uint8, error) { return inspectSocketCode(path.NativePath()) },
		func() (uint8, error) { s, pErr := ProbeStaleUnixSocket(ctx, path); return uint8(s), pErr },
		func(id socketFileID) error { return unlinkSameSocket(path.NativePath(), id) },
		ErrNotSocket, ErrSlotOccupied)
}
func listenUnixWithConfig(ctx context.Context, addr string, lc net.ListenConfig) (*net.UnixListener, error) {
	ln, err := lc.Listen(ctx, "unix", addr)
	if err != nil {
		if isAddrInUseOS(err) || errors.Is(err, os.ErrExist) {
			return nil, osfsutil.WrapS(ErrSlotOccupied, err)
		}
		return nil, osfsutil.MapOSError(err)
	}
	uln, ok := ln.(*net.UnixListener)
	if !ok {
		_ = ln.Close()
		return nil, osfsutil.ErrField(ErrNotSocket, "unix_listener")
	}
	disableUnixListenerAutoUnlinkOS(uln)
	return uln, nil
}
func unlinkSameSocket(target string, origID socketFileID) error {
	if target == "" {
		return nil
	}
	if currID, status, err := inspectSocketEntryOS(target); err != nil || status != SocketProbeUnknown || !sameSocketFileID(origID, currID) {
		return err
	}
	err := os.Remove(target)
	if err == nil || errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return osfsutil.MapOSError(err)
}
func cleanupSocketBind(uln *net.UnixListener, addr string, err error) error {
	_ = errors.Join(uln.Close(), os.Remove(addr))
	return err
}
