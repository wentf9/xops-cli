package osfsutil

import (
	"io/fs"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
)

//xops:opaque
//xops:failclosed
type SocketProbeStatus uint8

const (
	SocketProbeUnknown   SocketProbeStatus = SocketProbeStatus(SocketProbeUnknownCode)
	SocketProbeMissing   SocketProbeStatus = SocketProbeStatus(SocketProbeMissingCode)
	SocketProbeNotSocket SocketProbeStatus = SocketProbeStatus(SocketProbeNotSocketCode)
	SocketProbeLive      SocketProbeStatus = SocketProbeStatus(SocketProbeLiveCode)
	SocketProbeStale     SocketProbeStatus = SocketProbeStatus(SocketProbeStaleCode)
)

func SocketProbeStatusFromCode(code uint8) SocketProbeStatus { return SocketProbeStatus(code) }

func (s SocketProbeStatus) String() string { return SocketProbeStatusString(uint8(s)) }

func (s SocketProbeStatus) IsValid() bool { return s >= SocketProbeMissing && s <= SocketProbeStale }

//xops:opaque
//xops:failclosed
type SocketPeerPolicy uint8

const (
	SocketPeerPolicyUnset    SocketPeerPolicy = SocketPeerPolicy(SocketPeerPolicyUnsetCode)
	SocketPeerOwnerOnly      SocketPeerPolicy = SocketPeerPolicy(SocketPeerOwnerOnlyCode)
	SocketPeerFilesystemPerm SocketPeerPolicy = SocketPeerPolicy(SocketPeerFilesystemPermCode)
)

func SocketPeerPolicyFromCode(code uint8) SocketPeerPolicy { return SocketPeerPolicy(code) }

func (p SocketPeerPolicy) String() string { return SocketPeerPolicyString(uint8(p)) }

func (p SocketPeerPolicy) IsValid() bool { return uint8(p) <= SocketPeerPolicyMaxKnownCode }

func (p SocketPeerPolicy) Effective() SocketPeerPolicy {
	if p == SocketPeerFilesystemPerm {
		return SocketPeerFilesystemPerm
	}
	return SocketPeerOwnerOnly
}

type SocketSlotOptions struct {
	ReplaceStale bool
	FilePerm     fs.FileMode
	PeerPolicy   SocketPeerPolicy
	ConfineRoot  algebraic.Option[pathalg.LocalDir]
}

func DefaultSocketSlotOptions() SocketSlotOptions {
	return SocketSlotOptions{FilePerm: DefaultFilePerm, PeerPolicy: SocketPeerOwnerOnly}
}

func (o SocketSlotOptions) EffectiveFilePerm() fs.FileMode {
	return EffectiveSocketFilePerm(o.FilePerm)
}

func (o SocketSlotOptions) EffectivePeerPolicy() SocketPeerPolicy { return o.PeerPolicy.Effective() }

//xops:opaque
//xops:failclosed
type PeerCred struct {
	uid, gid, pid                 uint32
	hasUID, hasGID, hasPID, valid bool
}

func NewPeerCred(uid, gid, pid uint32, hasUID, hasGID, hasPID bool) PeerCred {
	return PeerCred{uid: uid, gid: gid, pid: pid, hasUID: hasUID, hasGID: hasGID, hasPID: hasPID, valid: true}
}

func credUint32(ok bool, v uint32) (uint32, bool) {
	if !ok {
		return 0, false
	}
	return v, true
}

func (c PeerCred) IsValid() bool         { return c.valid }
func (c PeerCred) IsZero() bool          { return !c.valid }
func (c PeerCred) HasUID() bool          { return c.valid && c.hasUID }
func (c PeerCred) HasGID() bool          { return c.valid && c.hasGID }
func (c PeerCred) HasPID() bool          { return c.valid && c.hasPID }
func (c PeerCred) UID() (uint32, bool)   { return credUint32(c.valid && c.hasUID, c.uid) }
func (c PeerCred) GID() (uint32, bool)   { return credUint32(c.valid && c.hasGID, c.gid) }
func (c PeerCred) PID() (uint32, bool)   { return credUint32(c.valid && c.hasPID, c.pid) }
func (c PeerCred) Equal(o PeerCred) bool { return c.valid && o.valid && c == o }
