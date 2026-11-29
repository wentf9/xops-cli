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
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/osfs/internal/osfsutil"
	"github.com/wentf9/xops-cli/core/osfs/internal/unixipc"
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
	return unixipc.RunUnixRawControl(c, queryPeerCredFD, ErrUnauthorizedPeer)
}
func VerifyUnixPeerCurrentUser(c *net.UnixConn) (PeerCred, error) {
	return unixipc.RunUnixRawControl(c, verifyPeerCurrentUserFD, ErrUnauthorizedPeer)
}

// SocketPeerPolicy 声明本地 AF_UNIX 套接字监听器的跨用户对端接入策略。
// 零值 SocketPeerPolicyUnset 强制归一为最严 SocketPeerOwnerOnly（同 UID/同 SID，INV-A3）。
//
//xops:opaque
//xops:failclosed
type SocketPeerPolicy uint8

const (
	// SocketPeerPolicyUnset 为零值默认策略，强制归一为最严 SocketPeerOwnerOnly（INV-A3）。
	SocketPeerPolicyUnset SocketPeerPolicy = SocketPeerPolicy(osfsutil.SocketPeerPolicyUnsetCode)
	// SocketPeerOwnerOnly 强制每次 Accept 执行内核级同 UID（Unix）或同 SID（Windows）对端校验，
	// 且要求套接字文件权限禁止任何非属主位（filePerm & 0o077 == 0）。
	SocketPeerOwnerOnly SocketPeerPolicy = SocketPeerPolicy(osfsutil.SocketPeerOwnerOnlyCode)
	// SocketPeerFilesystemPerm 显式授权在 Unix StreamLocal 本地转发放宽掩码时委托内核 VFS 文件权限裁决；
	// ControlMaster 管理面与 SocketSlot.AcceptVerified 严禁受其影响，Windows 平台恒拒绝本策略。
	SocketPeerFilesystemPerm SocketPeerPolicy = SocketPeerPolicy(osfsutil.SocketPeerFilesystemPermCode)
)

// String 返回 SocketPeerPolicy 的规范小写名称。
func (p SocketPeerPolicy) String() string { return osfsutil.SocketPeerPolicyString(uint8(p)) }

// IsValid 报告 p 是否为已登记的合法策略值（含零值 SocketPeerPolicyUnset）。
func (p SocketPeerPolicy) IsValid() bool { return uint8(p) <= osfsutil.SocketPeerPolicyMaxKnownCode }

// Effective 返回归一后的有效对端策略：零值与未知非法值一律 fail-closed 收敛为 SocketPeerOwnerOnly。
func (p SocketPeerPolicy) Effective() SocketPeerPolicy {
	return osfsutil.PickIf(p == SocketPeerFilesystemPerm, SocketPeerFilesystemPerm, SocketPeerOwnerOnly)
}

// SocketSlotOptions 控制 WithSocketSlot 绑定本地 AF_UNIX 套接字时的冲突处置、权限位、对端接入策略与可选内核沙箱根。
// 零值最严：ReplaceStale=false、FilePerm 归一为 0o600、PeerPolicy 归一为 SocketPeerOwnerOnly（INV-A3）。
type SocketSlotOptions struct {
	ReplaceStale bool                               // 在目录锁内确证为 SocketProbeStale 后允许清理接管
	FilePerm     fs.FileMode                        // 可选 Unix 套接字权限位（零值默认 0o600；仅允许低 9 位 <= 0o777，拒绝特殊模式位；非属主位须显式配 SocketPeerFilesystemPerm）
	PeerPolicy   SocketPeerPolicy                   // 本地对端身份校验策略（零值 SocketPeerPolicyUnset 归一为 SocketPeerOwnerOnly）
	ConfineRoot  algebraic.Option[pathalg.LocalDir] // 可选：内核级防软链逃逸沙箱根目录（ADR-019 v2.2 S3-Q4b，非空须为非根绝对目录）
}

// DefaultSocketSlotOptions 返回最严默认本地套接字槽位选项（0o600 + SocketPeerOwnerOnly + ReplaceStale=false）。
func DefaultSocketSlotOptions() SocketSlotOptions {
	return SocketSlotOptions{FilePerm: defaultFilePerm, PeerPolicy: SocketPeerOwnerOnly}
}

// EffectiveFilePerm 返回归一后的有效套接字权限位（零值返回 0o600，含非法特殊权限位返回 0）。
func (o SocketSlotOptions) EffectiveFilePerm() fs.FileMode {
	return osfsutil.EffectiveSocketFilePerm(o.FilePerm)
}

// EffectivePeerPolicy 返回归一后的有效对端接入策略（零值与未知值一律 fail-closed 收敛为 SocketPeerOwnerOnly）。
func (o SocketSlotOptions) EffectivePeerPolicy() SocketPeerPolicy { return o.PeerPolicy.Effective() }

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
	return osfsutil.PickIf(s != nil, s.path, ControlSocketPath{})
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
	if err := osfsutil.CheckSocketSlotEntry(ctx, path.IsValid(), fn == nil, ErrInvalidControlPath); err != nil {
		return err
	}
	filePerm, effPolicyCode, confineRoot, err := osfsutil.ResolveSocketSlotConfig(
		opts.FilePerm, uint8(opts.PeerPolicy), opts.ConfineRoot, nativeControlBase, ErrInvalidControlPath, ErrInsecurePermissions,
	)
	if err != nil {
		return err
	}
	resolved := resolvedSocketSlotOptions{opts.ReplaceStale, filePerm, SocketPeerPolicy(effPolicyCode), confineRoot}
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
	return SocketProbeStatus(st), err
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
