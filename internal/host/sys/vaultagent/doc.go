// Package vaultagent 实现离线库解锁代理的同 UID AF_UNIX 传输、守护进程派生与内存防转储加固。
package vaultagent

import "github.com/wentf9/xops-cli/internal/host/sys"

const (
	DefaultHandshakeFlag           = "--vault-agent-handshake"
	HandshakeVersion               = 1
	MaxHandshakePayloadBytes       = sys.MaxDetachedHandshakeBytes
	ErrCodeSlotOccupied            = "slot_occupied"
	DefaultIdleSweepMs       int64 = 1000

	socketFileName            = "va.sock"
	defaultMaxConcurrentConns = 32
)
