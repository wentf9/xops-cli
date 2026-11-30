package osfs

import (
	"context"
	"errors"
	"io/fs"
	"net"
	"os"
	"sync/atomic"
	"time"

	"github.com/wentf9/xops-cli/core/osfs/internal/osfsutil"
	"github.com/wentf9/xops-cli/core/osfs/internal/unixipc"
	"github.com/wentf9/xops-cli/core/ports"
)

const defaultSocketProbeTimeout = 2 * time.Second

// SocketProbeStatus 描述 ProbeStaleUnixSocket 的探活分类结果；零值 SocketProbeUnknown 严格失败关闭（定义收口于 osfsutil）。
type SocketProbeStatus = osfsutil.SocketProbeStatus

// SocketProbeStatus 枚举值（零值 SocketProbeUnknown 失败关闭，语义见 osfsutil 同名常量）。
const (
	SocketProbeUnknown   = osfsutil.SocketProbeUnknown
	SocketProbeMissing   = osfsutil.SocketProbeMissing
	SocketProbeNotSocket = osfsutil.SocketProbeNotSocket
	SocketProbeLive      = osfsutil.SocketProbeLive
	SocketProbeStale     = osfsutil.SocketProbeStale
)

// PeerCred 表示经内核查询到的本地 AF_UNIX 连接对端身份凭据快照；零值恒无效（定义收口于 osfsutil）。
type PeerCred = osfsutil.PeerCred

// QueryUnixPeerCred / VerifyUnixPeerCurrentUser 通过内核套接字选项查询或强校验对端身份（fail-closed）。
func QueryUnixPeerCred(c *net.UnixConn) (PeerCred, error) {
	return unixipc.RunUnixRawControl(c, queryPeerCredFD, ErrUnauthorizedPeer)
}
func VerifyUnixPeerCurrentUser(c *net.UnixConn) (PeerCred, error) {
	return unixipc.RunUnixRawControl(c, verifyPeerCurrentUserFD, ErrUnauthorizedPeer)
}

// SocketPeerPolicy 声明本地 AF_UNIX 套接字监听器的跨用户对端接入策略（定义收口于 osfsutil）。
// 零值 SocketPeerPolicyUnset 强制归一为最严 SocketPeerOwnerOnly（同 UID/同 SID，INV-A3）。
type SocketPeerPolicy = osfsutil.SocketPeerPolicy

// SocketPeerPolicy 枚举值：Unset（零值，归一为 OwnerOnly）/ OwnerOnly（内核级同 UID/SID 校验）/
// FilesystemPerm（仅 Unix StreamLocal 放宽掩码时委托 VFS 权限裁决），语义见 osfsutil 同名常量。
const (
	SocketPeerPolicyUnset    = osfsutil.SocketPeerPolicyUnset
	SocketPeerOwnerOnly      = osfsutil.SocketPeerOwnerOnly
	SocketPeerFilesystemPerm = osfsutil.SocketPeerFilesystemPerm
)

// SocketSlotOptions 控制 WithSocketSlot 绑定本地 AF_UNIX 套接字时的冲突处置、权限位、对端接入策略与可选内核沙箱根。
// 零值最严：ReplaceStale=false、FilePerm 归一为 0o600、PeerPolicy 归一为 SocketPeerOwnerOnly（INV-A3）。
type SocketSlotOptions = osfsutil.SocketSlotOptions

// DefaultSocketSlotOptions 返回最严默认本地套接字槽位选项（0o600 + SocketPeerOwnerOnly + ReplaceStale=false）。
func DefaultSocketSlotOptions() SocketSlotOptions { return osfsutil.DefaultSocketSlotOptions() }

type resolvedSocketSlotOptions struct {
	replaceStale bool
	filePerm     fs.FileMode
	peerPolicy   SocketPeerPolicy
	confineRoot  string
}

// SocketSlot 表示 WithSocketSlot 在同步作用域内借出的独占本地 AF_UNIX 监听槽位（INV-A3）。
//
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
	return osfsutil.PickIf(s != nil, s.path, osfsutil.Zero[ControlSocketPath]())
}
func (s *SocketSlot) Listener() net.Listener {
	if s == nil {
		return &unixipc.BorrowedUnixListener{}
	}
	// 与 AcceptVerified 同源 fail-closed 核验对端用户凭证，确保未显式放权时绝无未授权接入旁路。
	acceptFn := func(conn *net.UnixConn, err error) (*net.UnixConn, error) {
		if s.peerPolicy == SocketPeerFilesystemPerm {
			return osfsutil.PickIf[*net.UnixConn](err == nil, conn, nil), osfsutil.MapOSError(err)
		}
		c, _, vErr := verifyUnixConnPeer(conn, err)
		return c, vErr
	}
	return unixipc.NewBorrowedUnixListener(s.ln, &s.active, &net.UnixAddr{Net: "unix", Name: s.path.NativePath()}, acceptFn)
}

// AcceptVerified 接受本地 AF_UNIX 连接并强制核验对端用户身份（无视 PeerPolicy，失败立即关连并返回 ErrUnauthorizedPeer）。
func (s *SocketSlot) AcceptVerified() (*net.UnixConn, PeerCred, error) {
	if !s.IsActive() {
		return nil, osfsutil.Zero[PeerCred](), ports.ErrHandleExpired
	}
	return verifyUnixConnPeer(s.ln.AcceptUnix())
}
func verifyUnixConnPeer(conn *net.UnixConn, err error) (*net.UnixConn, PeerCred, error) {
	if err != nil {
		return nil, osfsutil.Zero[PeerCred](), osfsutil.MapOSError(err)
	}
	cred, err := VerifyUnixPeerCurrentUser(conn)
	if err != nil {
		_ = conn.Close()
		return nil, osfsutil.Zero[PeerCred](), err
	}
	return conn, cred, nil
}

// WithSocketSlot 在目录锁保护下独占绑定本地 AF_UNIX 套接字并在同步闭包内借出 SocketSlot；
// 退出时无条件按 INV-A3 固定顺序「加目录锁 -> 身份校验 -> unlink -> close -> 解锁」释放。
//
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

// ProbeStaleUnixSocket 对本地 AF_UNIX 套接字执行 fail-closed 存活/陈旧探测。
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

// PruneStaleUnixSocket 在目录锁内复核并安全清理已确证过期的本地 AF_UNIX 套接字；父目录缺失时零副作用返回 Missing。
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

// DialUnixVerified 连接至经安全核验的本地 AF_UNIX 控制套接字并强制核验对端用户身份（fail-closed）。
func DialUnixVerified(ctx context.Context, path ControlSocketPath) (*net.UnixConn, PeerCred, error) {
	if err := osfsutil.ValidateSocketCtxPath(ctx, path.IsValid(), ErrInvalidControlPath); err != nil {
		return nil, osfsutil.Zero[PeerCred](), err
	}
	if err := verifySocketTargetBeforeDialOS(path.NativePath()); err != nil {
		return nil, osfsutil.Zero[PeerCred](), err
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
		return nil, osfsutil.PickIf(isAddrInUseOS(err) || errors.Is(err, os.ErrExist), osfsutil.WrapS(ErrSlotOccupied, err), osfsutil.MapOSError(err))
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
	return osfsutil.PickIf[error](err == nil || errors.Is(err, os.ErrNotExist), nil, osfsutil.MapOSError(err))
}
func cleanupSocketBind(uln *net.UnixListener, addr string, err error) error {
	_ = errors.Join(uln.Close(), os.Remove(addr))
	return err
}
