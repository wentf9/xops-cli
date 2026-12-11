// Package chanconn 为 ssh.Channel 提供受监督的截止时间看门狗、多路复用操作与 Agent 路由。
package chanconn

import "time"

const (
	MaxCopyChunk      = 32 * 1024
	CloseGraceTimeout = 5 * time.Millisecond
)

type Addr struct {
	network string
	address string
}

func NewAddr(network, address string) Addr {
	return Addr{network: network, address: address}
}

func (a Addr) Network() string { return a.network }

func (a Addr) String() string { return a.address }
