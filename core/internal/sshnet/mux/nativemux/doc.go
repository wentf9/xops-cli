// Package nativemux 实现 Unix 原生 OpenSSH PROTOCOL.mux v4（SCM_RIGHTS 单 FD 传递）双向互操作（ADR-019 D3）：
//   - 出站客户端（xops → 原生 OpenSSH Master）：支持 MUX_C_NEW_SESSION（3 枚 FD、PTY 经 NativeTTYFDProvider 借用真实 TTY、
//     非 PTY/SFTP 走 os.Pipe）、MUX_C_NEW_STDIO_FWD（2 枚 FD）与 SIGWINCH 窗口缩放中继；
//   - 入站服务端（原生 OpenSSH 客户端 → xops Master）：严格失败关闭门控（AllowUnchecked + 授权回调）、
//     硬拒 X11、校验 Master ForwardAgent 策略、3/2 枚单 FD 零泄漏接收及 SIGWINCH+TIOCGWINSZ 中继；
//   - 全包严守 core/osfs.{SendUnixFD,RecvUnixFD,TerminalSizeOfFD} 边界，零 x/sys/unix 与零行内 lint 豁免。
package nativemux

import (
	"context"
	"net"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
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

// SessionRequest 描述入站原生 OpenSSH MUX_C_NEW_SESSION 的授权校验上下文。
type SessionRequest struct {
	Command   string
	Subsystem bool
	WantTTY   bool
	WantAgent bool
	Term      string
	Env       map[string]string
}

// StdioFwdRequest 描述入站原生 OpenSSH MUX_C_NEW_STDIO_FWD 的授权校验上下文。
type StdioFwdRequest struct {
	Host string
	Port uint16
}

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

// ServerHooks 封装入站原生 OpenSSH PROTOCOL.mux v4 服务端分发所需的上游、策略与门控钩子。
type ServerHooks struct {
	Upstream           ports.TransportConn
	HandshakeTimeout   time.Duration
	AgentEnabled       bool
	BoundAgent         algebraic.Option[inventory.AgentSpec]
	AllowUnchecked     bool
	OnAuthorizeSession func(ctx context.Context, req SessionRequest) error
	OnAuthorizeStdio   func(ctx context.Context, req StdioFwdRequest) error
	NextSessionID      func() uint32
	OnSessionDelta     func(delta int64)
	EmitDiag           func(ctx context.Context, level uint8, scope, hostLabel, msg string)
}
