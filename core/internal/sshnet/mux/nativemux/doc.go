// Package nativemux 实现 Unix 原生 OpenSSH PROTOCOL.mux v4（SCM_RIGHTS 单 FD 传递）双向互操作（ADR-019 D3 / v2.2 S3-Q3）：
//   - 出站客户端（xops → 原生 OpenSSH Master）：支持 MUX_C_NEW_SESSION（3 枚 FD、PTY 经 NativeTTYFDProvider 借用真实 TTY、
//     非 PTY/SFTP 走 os.Pipe）、MUX_C_NEW_STDIO_FWD（2 枚 FD）与 SIGWINCH 窗口缩放中继；
//   - 入站服务端（原生 OpenSSH 客户端 → xops Master）：严格失败关闭门控（DisallowNative + AllowUnchecked +
//     //xops:syncclosure 作用域授权回调 AuthorizeSessionScope / AuthorizeStdioScope 携带单实例 NodeID/Endpoint/PlanDigest）、
//     硬拒 X11、校验 Master ForwardAgent 策略、3/2 枚单 FD 零泄漏接收及 SIGWINCH+TIOCGWINSZ 中继；
//   - 全包严守 core/osfs.{SendUnixFD,RecvUnixFD,TerminalSizeOfFD} 边界，零 x/sys/unix 与零行内 lint 豁免。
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

// OpenSSH PROTOCOL.mux v4 原生会话与 stdio 转发报文常量（严格对齐 openssh-portable/PROTOCOL.mux）。
const (
	CNewSession    uint32 = 0x10000002
	CNewStdioFwd   uint32 = 0x10000008
	SExitMessage   uint32 = 0x80000004
	SSessionOpened uint32 = 0x80000006
	STTYAllocFail  uint32 = 0x80000008
	EscapeCharNone uint32 = 0xffffffff
)

// SessionRequest 描述入站原生 OpenSSH MUX_C_NEW_SESSION 的授权校验与目标身份绑定上下文（ADR-019 v2.2 S3-Q3）。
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

// StdioFwdRequest 描述入站原生 OpenSSH MUX_C_NEW_STDIO_FWD 的授权校验与目标身份绑定上下文（ADR-019 v2.2 S3-Q3）。
type StdioFwdRequest struct {
	NodeID     string
	Endpoint   algebraic.Option[netaddr.Endpoint]
	PlanDigest algebraic.Option[plan.PlanDigest]
	Host       string
	Port       uint16
}

// AuthorizeSessionScope 定义入站原生 OpenSSH MUX_C_NEW_SESSION 的同步作用域授权回调（ADR-019 v2.2 S3-Q3）：
// 在门控授权通过后同步调用 run(authCtx) 执行完整 RecvFDs -> OpenSession -> 会话生命周期并返回真实 ExecutionOutcome；
// 终态控制报文（MUX_S_EXIT_MESSAGE + 优雅半关闭、建链前 MUX_S_FAILURE 或进入前拒绝 MUX_S_PERMISSION_DENIED）
// 严格在回调返回之后发送，确保终态审计落盘与 .lock 清理恒先于客户端观测且慢客户端无法卡滞门控作用域。
//
//xops:syncclosure
type AuthorizeSessionScope func(ctx context.Context, req SessionRequest, run func(authCtx context.Context) (execution.ExecutionOutcome, error)) error

// AuthorizeStdioScope 定义入站原生 OpenSSH MUX_C_NEW_STDIO_FWD 的同步作用域授权回调（ADR-019 v2.2 S3-Q3）：
// 在门控授权通过后同步调用 run(authCtx) 执行完整 RecvFDs -> DialTCP -> stdio 桥接生命周期；
// 进入前拒绝（MUX_S_PERMISSION_DENIED）与建链前失败（MUX_S_FAILURE）严格在回调返回后发送，确保审计先于客户端确认。
//
//xops:syncclosure
type AuthorizeStdioScope func(ctx context.Context, req StdioFwdRequest, run func(authCtx context.Context) error) error

// ClientDeps 封装出站原生 OpenSSH PROTOCOL.mux v4 客户端操作所需的显式依赖（零全局状态）。
type ClientDeps struct {
	LifeNursery *conc.Nursery
	IsAlive     func() bool
	DialUnix    func(ctx context.Context) (*net.UnixConn, error)
	MasterPID   uint32
	Endpoint    string
	Terminal    ports.TerminalPort
	EmitDiag    func(ctx context.Context, level uint8, scope, hostLabel, msg string)
}

// ServerHooks 封装入站原生 OpenSSH PROTOCOL.mux v4 服务端分发所需的单实例身份、策略与作用域门控钩子。
type ServerHooks struct {
	NodeID             string
	Endpoint           netaddr.Endpoint
	PlanDigest         algebraic.Option[plan.PlanDigest]
	Upstream           ports.TransportConn
	HandshakeTimeout   time.Duration
	AgentEnabled       bool
	BoundAgent         algebraic.Option[inventory.AgentSpec]
	DisallowNative     bool
	AllowUnchecked     bool
	AuthorizeSession   AuthorizeSessionScope
	AuthorizeStdio     AuthorizeStdioScope
	OnAuthorizeSession func(ctx context.Context, req SessionRequest) error
	OnAuthorizeStdio   func(ctx context.Context, req StdioFwdRequest) error
	NextSessionID      func() uint32
	OnSessionDelta     func(delta int64)
	EmitDiag           func(ctx context.Context, level uint8, scope, hostLabel, msg string)
}
