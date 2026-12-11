// Package nativemux 实现 Unix 原生 OpenSSH PROTOCOL.mux v4（SCM_RIGHTS FD 传递）双向互操作。
package nativemux

import (
	"context"
	"net"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	CNewSession    uint32 = 0x10000002
	CNewStdioFwd   uint32 = 0x10000008
	SExitMessage   uint32 = 0x80000004
	SSessionOpened uint32 = 0x80000006
	STTYAllocFail  uint32 = 0x80000008
	EscapeCharNone uint32 = 0xffffffff
)

type SessionRequest struct {
	NodeID     string
	Endpoint   algebraic.Option[netaddr.Endpoint]
	PlanDigest algebraic.Option[plan.PlanDigest]
	Command    string
	Subsystem  bool
	WantTTY    bool
	WantAgent  bool
	Term       string
	Env        map[string]string
}

type StdioFwdRequest struct {
	NodeID     string
	Endpoint   algebraic.Option[netaddr.Endpoint]
	PlanDigest algebraic.Option[plan.PlanDigest]
	Host       string
	Port       uint16
}

//xops:syncclosure
type AuthorizeSessionScope func(ctx context.Context, req SessionRequest, run func(authCtx context.Context) (execution.ExecutionOutcome, error)) error

//xops:syncclosure
type AuthorizeStdioScope func(ctx context.Context, req StdioFwdRequest, run func(authCtx context.Context) error) error

type ClientDeps struct {
	LifeNursery *conc.Nursery
	IsAlive     func() bool
	DialUnix    func(ctx context.Context) (*net.UnixConn, error)
	MasterPID   uint32
	Endpoint    string
	Terminal    ports.TerminalPort
	EmitDiag    func(ctx context.Context, level uint8, scope, hostLabel, msg string)
}

type ServerHooks struct {
	NodeID           string
	Endpoint         netaddr.Endpoint
	PlanDigest       algebraic.Option[plan.PlanDigest]
	Upstream         ports.TransportConn
	HandshakeTimeout time.Duration
	AgentEnabled     bool
	BoundAgent       algebraic.Option[inventory.AgentSpec]
	DisallowNative   bool
	AllowUnchecked   bool
	AuthorizeSession AuthorizeSessionScope
	AuthorizeStdio   AuthorizeStdioScope
	NextSessionID    func() uint32
	OnSessionDelta   func(delta int64)
	EmitDiag         func(ctx context.Context, level uint8, scope, hostLabel, msg string)
}
