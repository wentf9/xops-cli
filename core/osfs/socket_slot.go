package osfs

import (
	"context"
	"errors"
	"io/fs"
	"net"
	"os"
	"strconv"
	"sync/atomic"
	"time"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/osfs/internal/osfsutil"
	"github.com/wentf9/xops-cli/core/ports"
)

const defaultSocketProbeTimeout = 2 * time.Second

// SocketProbeStatus 描述 ProbeStaleUnixSocket 的探活分类结果；零值 SocketProbeUnknown 严格失败关闭。
//
//xops:opaque
//xops:failclosed
type SocketProbeStatus uint8

const (
	SocketProbeUnknown   SocketProbeStatus = SocketProbeStatus(osfsutil.SocketProbeUnknownCode)   // 探测未完成或异常（零值失败关闭）
	SocketProbeMissing   SocketProbeStatus = SocketProbeStatus(osfsutil.SocketProbeMissingCode)   // 目标路径不存在
	SocketProbeNotSocket SocketProbeStatus = SocketProbeStatus(osfsutil.SocketProbeNotSocketCode) // 存在但非本地 AF_UNIX 套接字
	SocketProbeLive      SocketProbeStatus = SocketProbeStatus(osfsutil.SocketProbeLiveCode)      // 存在且活跃监听进程响应连接
	SocketProbeStale     SocketProbeStatus = SocketProbeStatus(osfsutil.SocketProbeStaleCode)     // 确认为套接字且连接被明确拒绝（可安全清理）
)

// String 返回 SocketProbeStatus 的可读名称。
func (s SocketProbeStatus) String() string { return osfsutil.SocketProbeStatusString(uint8(s)) }

// IsValid 报告 s 是否为已判明的有效探测状态（零值 SocketProbeUnknown 返回 false）。
func (s SocketProbeStatus) IsValid() bool { return s >= SocketProbeMissing && s <= SocketProbeStale }

// PeerCred 表示经内核查询到的本地 AF_UNIX 连接对端身份凭据快照；零值恒无效。
//
//xops:opaque
//xops:failclosed
type PeerCred struct {
	uid, gid, pid                 uint32
	hasUID, hasGID, hasPID, valid bool
}

func credUint32(ok bool, v uint32) (uint32, bool) { return osfsutil.PickIf(ok, v, 0), ok }
func (c PeerCred) IsValid() bool                  { return c.valid }
func (c PeerCred) IsZero() bool                   { return !c.valid }
func (c PeerCred) HasUID() bool                   { return c.valid && c.hasUID }
func (c PeerCred) HasGID() bool                   { return c.valid && c.hasGID }
func (c PeerCred) HasPID() bool                   { return c.valid && c.hasPID }
func (c PeerCred) UID() (uint32, bool)            { return credUint32(c.valid && c.hasUID, c.uid) }
func (c PeerCred) GID() (uint32, bool)            { return credUint32(c.valid && c.hasGID, c.gid) }
func (c PeerCred) PID() (uint32, bool)            { return credUint32(c.valid && c.hasPID, c.pid) }
func (c PeerCred) Equal(o PeerCred) bool          { return c.valid && o.valid && c == o }

// QueryUnixPeerCred / VerifyUnixPeerCurrentUser 通过内核套接字选项查询或强校验对端身份（fail-closed）。
func QueryUnixPeerCred(c *net.UnixConn) (PeerCred, error) {
	return runPeerCredControl(c, queryPeerCredFD)
}
func VerifyUnixPeerCurrentUser(c *net.UnixConn) (PeerCred, error) {
	return runPeerCredControl(c, verifyPeerCurrentUserFD)
}

//xops:syncclosure
func runPeerCredControl(conn *net.UnixConn, op func(fd uintptr) (PeerCred, error)) (PeerCred, error) {
	if conn == nil {
		return PeerCred{}, osfsutil.ErrFieldNil(ports.ErrInvalidArgument, "unix_conn")
	}
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return PeerCred{}, osfsutil.WrapOp(ErrUnauthorizedPeer, err, "SyscallConn")
	}
	var cred PeerCred
	var opErr error
	if ctrlErr := rawConn.Control(func(fd uintptr) { cred, opErr = op(fd) }); ctrlErr != nil {
		return PeerCred{}, osfsutil.WrapOp(ErrUnauthorizedPeer, ctrlErr, "RawConn.Control")
	}
	return cred, opErr
}

// SocketSlotOptions 控制 WithSocketSlot 绑定本地 AF_UNIX 套接字时的冲突处置与权限策略。
type SocketSlotOptions struct {
	ReplaceStale bool        // 在目录锁内确证为 SocketProbeStale 后允许清理接管
	FilePerm     fs.FileMode // 可选 Unix 套接字权限位（零值默认 0o600；仅允许低 9 位 <= 0o777，拒绝特殊模式位；Windows 维持 Owner-Only DACL）
}

// SocketSlot 表示 WithSocketSlot 在同步作用域内借出的独占本地 AF_UNIX 监听槽位（INV-A3）。
//
//xops:opaque
//xops:failclosed
type SocketSlot struct {
	path   ControlSocketPath
	ln     *net.UnixListener
	origID socketFileID
	active atomic.Bool
}

func (s *SocketSlot) IsActive() bool { return s != nil && s.active.Load() && s.ln != nil }
func (s *SocketSlot) Path() ControlSocketPath {
	if s == nil {
		return ControlSocketPath{}
	}
	return s.path
}
func (s *SocketSlot) Listener() net.Listener {
	if s == nil {
		return &borrowedUnixListener{}
	}
	return &borrowedUnixListener{ln: s.ln, active: &s.active}
}

// AcceptVerified 接受本地 AF_UNIX 连接并强制核验对端用户身份（失败立即关连并返回 ErrUnauthorizedPeer）。
func (s *SocketSlot) AcceptVerified() (*net.UnixConn, PeerCred, error) {
	if !s.IsActive() {
		return nil, PeerCred{}, ports.ErrHandleExpired
	}
	return verifyUnixConnPeer(s.ln.AcceptUnix())
}
func verifyUnixConnPeer(conn *net.UnixConn, err error) (*net.UnixConn, PeerCred, error) {
	if err != nil {
		return nil, PeerCred{}, osfsutil.MapOSError(err)
	}
	cred, err := VerifyUnixPeerCurrentUser(conn)
	if err != nil {
		_ = conn.Close()
		return nil, PeerCred{}, err
	}
	return conn, cred, nil
}

// WithSocketSlot 在目录锁保护下独占绑定本地 AF_UNIX 套接字并在同步闭包内借出 SocketSlot；
// 退出时无条件按 INV-A3 固定顺序「加目录锁 -> 身份校验 -> unlink -> close -> 解锁」释放。
//
//xops:syncclosure
//xops:borrowed
func WithSocketSlot(ctx context.Context, path ControlSocketPath, opts SocketSlotOptions, fn func(slot *SocketSlot) error) (retErr error) {
	if fn == nil {
		return ports.ErrNilCallback
	}
	if err := osfsutil.ValidateSocketCtxPath(ctx, path.IsValid(), ErrInvalidControlPath); err != nil {
		return err
	}
	filePerm, err := resolveSocketFilePerm(opts.FilePerm)
	if err != nil {
		return err
	}
	var slot *SocketSlot
	if err := withSocketDirLockOS(ctx, path.Dir(), true, func() error {
		if err := prepareSocketSlotLocked(ctx, path, opts.ReplaceStale); err != nil {
			return err
		}
		ln, origID, err := listenSocketLockedOS(ctx, path, filePerm)
		if err == nil {
			slot = &SocketSlot{path: path, ln: ln, origID: origID}
		}
		return err
	}); err != nil {
		return err
	}
	slot.active.Store(true)
	defer func() {
		slot.active.Store(false)
		retErr = errors.Join(retErr, releaseSocketSlot(slot.path, slot.origID, slot.ln))
	}()
	return fn(slot)
}
func resolveSocketFilePerm(perm fs.FileMode) (fs.FileMode, error) {
	if perm == 0 {
		return defaultFilePerm, nil
	}
	if perm&^fs.ModePerm != 0 {
		return 0, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonPermInvalid,
			domi18n.Str("perm", "0"+strconv.FormatUint(uint64(perm), 8)))
	}
	return perm, nil
}

func releaseSocketSlot(path ControlSocketPath, origID socketFileID, uln *net.UnixListener) error {
	return osfsutil.ReleaseSocketSlot(
		withSocketDirLockOS,
		path.Dir(),
		func() error { return unlinkSameSocket(path.NativePath(), origID) },
		func() error { return closeUnixListenerSafe(uln) },
		isSocketUnlinkRetryableOS,
	)
}

// ProbeStaleUnixSocket 对本地 AF_UNIX 套接字执行 fail-closed 存活/陈旧探测。
func ProbeStaleUnixSocket(ctx context.Context, path ControlSocketPath) (SocketProbeStatus, error) {
	if err := osfsutil.ValidateSocketCtxPath(ctx, path.IsValid(), ErrInvalidControlPath); err != nil {
		return SocketProbeUnknown, err
	}
	st, err := osfsutil.ProbeSocketState(ctx, defaultSocketProbeTimeout,
		func() (socketFileID, uint8, error) {
			id, s, iErr := inspectSocketEntryOS(path.NativePath())
			return id, uint8(s), iErr
		},
		func(pCtx context.Context) error {
			var dialer net.Dialer
			conn, dErr := dialer.DialUnix(pCtx, "unix", nil, &net.UnixAddr{Net: "unix", Name: path.NativePath()})
			if dErr == nil {
				_ = conn.Close()
			}
			return dErr
		},
		isConnRefusedOS, sameSocketFileID)
	return SocketProbeStatus(st), err
}

// PruneStaleUnixSocket 在目录锁内复核并安全清理已确证过期的本地 AF_UNIX 套接字；父目录缺失时零副作用返回 Missing。
func PruneStaleUnixSocket(ctx context.Context, path ControlSocketPath) (SocketProbeStatus, error) {
	if err := osfsutil.ValidateSocketCtxPath(ctx, path.IsValid(), ErrInvalidControlPath); err != nil {
		return SocketProbeUnknown, err
	}
	st, err := osfsutil.PruneStaleSocketState(ctx, path.Dir(),
		func() (socketFileID, uint8, error) {
			id, s, iErr := inspectSocketEntryOS(path.NativePath())
			return id, uint8(s), iErr
		},
		withSocketDirLockOS,
		func() (uint8, error) { s, pErr := ProbeStaleUnixSocket(ctx, path); return uint8(s), pErr },
		func(id socketFileID) error { return unlinkSameSocket(path.NativePath(), id) })
	return SocketProbeStatus(st), err
}

// DialUnixVerified 连接至经安全核验的本地 AF_UNIX 控制套接字并强制核验对端用户身份（fail-closed）。
func DialUnixVerified(ctx context.Context, path ControlSocketPath) (*net.UnixConn, PeerCred, error) {
	if err := osfsutil.ValidateSocketCtxPath(ctx, path.IsValid(), ErrInvalidControlPath); err != nil {
		return nil, PeerCred{}, err
	}
	if err := verifySocketTargetBeforeDialOS(path.NativePath()); err != nil {
		return nil, PeerCred{}, err
	}
	var dialer net.Dialer
	return verifyUnixConnPeer(dialer.DialUnix(ctx, "unix", nil, &net.UnixAddr{Net: "unix", Name: path.NativePath()}))
}
func prepareSocketSlotLocked(ctx context.Context, path ControlSocketPath, replaceStale bool) error {
	origID, status, err := inspectSocketEntryOS(path.NativePath())
	if err != nil || status == SocketProbeMissing {
		return err
	}
	if err := osfsutil.CheckPrepareSocketStatus(path.NativePath(), uint8(status), replaceStale, ErrNotSocket, ErrSlotOccupied); err != nil {
		return err
	}
	probed, pErr := ProbeStaleUnixSocket(ctx, path)
	if err := osfsutil.CheckStaleProbeOutcome(path.NativePath(), uint8(probed), pErr, ErrSlotOccupied); err != nil {
		return err
	}
	return unlinkSameSocket(path.NativePath(), origID)
}
func listenUnixNoAutoUnlink(ctx context.Context, addr string) (*net.UnixListener, error) {
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "unix", addr)
	if err != nil {
		return nil, osfsutil.PickIf(isAddrInUseOS(err) || errors.Is(err, os.ErrExist), osfsutil.WrapS(ErrSlotOccupied, err), osfsutil.MapOSError(err))
	}
	uln, ok := ln.(*net.UnixListener)
	if !ok {
		_ = ln.Close()
		return nil, osfsutil.ErrField(ErrNotSocket, "unix_listener")
	}
	uln.SetUnlinkOnClose(false)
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
	_ = uln.Close()
	_ = os.Remove(addr)
	return err
}
func closeUnixListenerSafe(uln *net.UnixListener) error {
	if uln == nil {
		return nil
	}
	err := uln.Close()
	return osfsutil.PickIf[error](errors.Is(err, net.ErrClosed), nil, err)
}

type borrowedUnixListener struct {
	ln     *net.UnixListener
	active *atomic.Bool
}

func (b *borrowedUnixListener) isActive() bool {
	return b != nil && b.active != nil && b.active.Load() && b.ln != nil
}
func (b *borrowedUnixListener) Accept() (net.Conn, error) {
	if !b.isActive() {
		return nil, ports.ErrHandleExpired
	}
	// 与 AcceptVerified 同源 fail-closed 核验对端用户凭证，确保 net.Listener 视图绝无未授权接入旁路。
	conn, _, err := verifyUnixConnPeer(b.ln.AcceptUnix())
	if err != nil {
		return nil, err
	}
	return conn, nil
}
func (b *borrowedUnixListener) Close() error {
	if !b.isActive() {
		return ports.ErrHandleExpired
	}
	return b.ln.Close()
}
func (b *borrowedUnixListener) Addr() net.Addr {
	if b == nil || b.ln == nil {
		return &net.UnixAddr{Net: "unix"}
	}
	return b.ln.Addr()
}
