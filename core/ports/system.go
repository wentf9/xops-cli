package ports

import (
	"context"
	"io"
	"net"
	"time"

	"github.com/wentf9/xops-cli/core/domain/security"
)

// Timer 表示由 Clock 创建的可取消单次定时器，支撑确定性仿真时钟与真实系统时钟一致抽象。
type Timer interface {
	C() <-chan time.Time
	Stop() bool
	Reset(d time.Duration) bool
}

// Clock 定义时钟与定时等待出站端口（ADR-002 / DST 确定性基础）。
type Clock interface {
	Now() time.Time
	Since(t time.Time) time.Duration
	NewTimer(d time.Duration) Timer
	Sleep(ctx context.Context, d time.Duration) error
}

// Entropy 定义显式密码学/确定性熵源出站端口（ADR-003）；所有实现必须并发安全。
type Entropy interface{ io.Reader }

// EnvPort 定义只读本机环境变量与本机主机/用户元信息出站端口（由 internal/host/sys 或 sim 实现，ADR-002）。
type EnvPort interface {
	LookupEnv(key string) (string, bool)
	Environ() map[string]string
	LookupLocalIdentity() (LocalIdentityInfo, error)
}

// ProcessPort 定义本机外部进程执行与 stdio 管道连接出站端口（仅由 internal/host/sys 或 sim 实现）。
type ProcessPort interface {
	Run(ctx context.Context, spec ProcessSpec, stdin io.Reader) (ProcessResult, error)
	DialStdio(ctx context.Context, spec ProcessSpec) (net.Conn, error)
}

// TerminalHandle 是 TerminalPort.WithRawTerminal 在同步作用域闭包内借出的原始终端句柄。
type TerminalHandle interface {
	io.Reader
	io.Writer
	Size() (TerminalSize, error)
	ResizeEvents() <-chan TerminalSize
	// Relay 在同步作用域内将本机输入/输出与缩放事件并发中继至远端（本机 EOF 半关闭并排空 remoteOut，
	// remoteOut EOF 或 ctx 取消时唤醒阻塞端并零泄漏收敛；nil ctx/流返回 ErrNilContext/ErrInvalidArgument，过期返回 ErrHandleExpired）。
	//xops:syncclosure
	Relay(ctx context.Context, remoteIn io.Writer, remoteOut io.Reader, onResize func(ctx context.Context, size TerminalSize) error) error
}

// TerminalPort 定义本机 PTY / Windows ConPTY 控制台与进程组挂起判定出站端口（仅由 internal/host/sys 或 sim 实现）。
type TerminalPort interface {
	IsInteractive() bool
	Size() (TerminalSize, error)
	// WithRawTerminal 进入原始终端/ConPTY 模式并在同步闭包内借出 TerminalHandle，退出前无条件恢复。
	//xops:syncclosure
	//xops:borrowed
	WithRawTerminal(ctx context.Context, fn func(term TerminalHandle) error) error
	// CanSuspendProcessGroup 执行 POSIX 孤儿进程组安全挂起判定（INV-E1：任何错误失败关闭返回 VerdictDeny + error）。
	CanSuspendProcessGroup() (security.Verdict, error)
}
