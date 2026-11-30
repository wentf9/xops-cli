package osfsutil

import (
	"io/fs"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
)

// 本文件收口父包 osfs 本地 AF_UNIX 套接字相关的纯值对象（探活状态、对端策略、槽位选项、对端凭据）；
// 父包经类型别名原样对外导出，本包导出的 *FromCode / NewPeerCred 构造器仅供父包 osfs 将已判定的底层值提升为强类型。

// SocketProbeStatus 描述 ProbeStaleUnixSocket 的探活分类结果；零值 SocketProbeUnknown 严格失败关闭。
//
//xops:opaque
//xops:failclosed
type SocketProbeStatus uint8

const (
	SocketProbeUnknown   SocketProbeStatus = SocketProbeStatus(SocketProbeUnknownCode)   // 探测未完成或异常（零值失败关闭）
	SocketProbeMissing   SocketProbeStatus = SocketProbeStatus(SocketProbeMissingCode)   // 目标路径不存在
	SocketProbeNotSocket SocketProbeStatus = SocketProbeStatus(SocketProbeNotSocketCode) // 存在但非本地 AF_UNIX 套接字
	SocketProbeLive      SocketProbeStatus = SocketProbeStatus(SocketProbeLiveCode)      // 存在且活跃监听进程响应连接
	SocketProbeStale     SocketProbeStatus = SocketProbeStatus(SocketProbeStaleCode)     // 确认为套接字且连接被明确拒绝（可安全清理）
)

// SocketProbeStatusFromCode 将本包探活流程（ProbeSocketState / PruneStaleSocketState）返回的底层码提升为强类型状态。
func SocketProbeStatusFromCode(code uint8) SocketProbeStatus { return SocketProbeStatus(code) }

// String 返回 SocketProbeStatus 的可读名称。
func (s SocketProbeStatus) String() string { return SocketProbeStatusString(uint8(s)) }

// IsValid 报告 s 是否为已判明的有效探测状态（零值 SocketProbeUnknown 返回 false）。
func (s SocketProbeStatus) IsValid() bool { return s >= SocketProbeMissing && s <= SocketProbeStale }

// SocketPeerPolicy 声明本地 AF_UNIX 套接字监听器的跨用户对端接入策略。
// 零值 SocketPeerPolicyUnset 强制归一为最严 SocketPeerOwnerOnly（同 UID/同 SID，INV-A3）。
//
//xops:opaque
//xops:failclosed
type SocketPeerPolicy uint8

const (
	// SocketPeerPolicyUnset 为零值默认策略，强制归一为最严 SocketPeerOwnerOnly（INV-A3）。
	SocketPeerPolicyUnset SocketPeerPolicy = SocketPeerPolicy(SocketPeerPolicyUnsetCode)
	// SocketPeerOwnerOnly 强制每次 Accept 执行内核级同 UID（Unix）或同 SID（Windows）对端校验，
	// 且要求套接字文件权限禁止任何非属主位（filePerm & 0o077 == 0）。
	SocketPeerOwnerOnly SocketPeerPolicy = SocketPeerPolicy(SocketPeerOwnerOnlyCode)
	// SocketPeerFilesystemPerm 显式授权在 Unix StreamLocal 本地转发放宽掩码时委托内核 VFS 文件权限裁决；
	// ControlMaster 管理面与 SocketSlot.AcceptVerified 严禁受其影响，Windows 平台恒拒绝本策略。
	SocketPeerFilesystemPerm SocketPeerPolicy = SocketPeerPolicy(SocketPeerFilesystemPermCode)
)

// SocketPeerPolicyFromCode 将 ResolveSocketSlotConfig 归一后的有效策略底层码提升为强类型策略。
func SocketPeerPolicyFromCode(code uint8) SocketPeerPolicy { return SocketPeerPolicy(code) }

// String 返回 SocketPeerPolicy 的规范小写名称。
func (p SocketPeerPolicy) String() string { return SocketPeerPolicyString(uint8(p)) }

// IsValid 报告 p 是否为已登记的合法策略值（含零值 SocketPeerPolicyUnset）。
func (p SocketPeerPolicy) IsValid() bool { return uint8(p) <= SocketPeerPolicyMaxKnownCode }

// Effective 返回归一后的有效对端策略：零值与未知非法值一律 fail-closed 收敛为 SocketPeerOwnerOnly。
func (p SocketPeerPolicy) Effective() SocketPeerPolicy {
	return PickIf(p == SocketPeerFilesystemPerm, SocketPeerFilesystemPerm, SocketPeerOwnerOnly)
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
	return SocketSlotOptions{FilePerm: DefaultFilePerm, PeerPolicy: SocketPeerOwnerOnly}
}

// EffectiveFilePerm 返回归一后的有效套接字权限位（零值返回 0o600，含非法特殊权限位返回 0）。
func (o SocketSlotOptions) EffectiveFilePerm() fs.FileMode {
	return EffectiveSocketFilePerm(o.FilePerm)
}

// EffectivePeerPolicy 返回归一后的有效对端接入策略（零值与未知值一律 fail-closed 收敛为 SocketPeerOwnerOnly）。
func (o SocketSlotOptions) EffectivePeerPolicy() SocketPeerPolicy { return o.PeerPolicy.Effective() }

// PeerCred 表示经内核查询到的本地 AF_UNIX 连接对端身份凭据快照；零值恒无效。
//
//xops:opaque
//xops:failclosed
type PeerCred struct {
	uid, gid, pid                 uint32
	hasUID, hasGID, hasPID, valid bool
}

// NewPeerCred 以内核套接字选项查询成功后的原始字段构造有效（valid=true）对端凭据快照，供父包 osfs 平台实现调用。
func NewPeerCred(uid, gid, pid uint32, hasUID, hasGID, hasPID bool) PeerCred {
	return PeerCred{uid: uid, gid: gid, pid: pid, hasUID: hasUID, hasGID: hasGID, hasPID: hasPID, valid: true}
}

// PeerCred 只读访问器：仅在凭据有效且对应字段存在时返回真实值，否则一律返回零值与 false（fail-closed）。
func credUint32(ok bool, v uint32) (uint32, bool) { return PickIf(ok, v, 0), ok }
func (c PeerCred) IsValid() bool                  { return c.valid }
func (c PeerCred) IsZero() bool                   { return !c.valid }
func (c PeerCred) HasUID() bool                   { return c.valid && c.hasUID }
func (c PeerCred) HasGID() bool                   { return c.valid && c.hasGID }
func (c PeerCred) HasPID() bool                   { return c.valid && c.hasPID }
func (c PeerCred) UID() (uint32, bool)            { return credUint32(c.valid && c.hasUID, c.uid) }
func (c PeerCred) GID() (uint32, bool)            { return credUint32(c.valid && c.hasGID, c.gid) }
func (c PeerCred) PID() (uint32, bool)            { return credUint32(c.valid && c.hasPID, c.pid) }
func (c PeerCred) Equal(o PeerCred) bool          { return c.valid && o.valid && c == o }
