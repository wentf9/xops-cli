package ports

import (
	"context"
	"io"
	"net"
	"os"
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
// Write 实现必须支持与 Relay 并发调用（例如在 Relay 持续输出远端流期间并发写入本地提示或转义诊断），
// 严禁在并发 Write 下产生数据竞争（ADR-019 v2.2 S3-Q4a）。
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

// CanonicalResolverPort 定义只读主机名与 CNAME 解析出站端口（ADR-019 E1），
// 由 internal/host/sys 或 core/internal/sim 实现，用于资产解析期执行有界两轮 OpenSSH 规范化。
type CanonicalResolverPort interface {
	LookupHost(ctx context.Context, host string) ([]string, error)
	// LookupCNAME 查询主机名对应的规范名称（存在 CNAME 时返回下一跳或终态规范名，无 CNAME 但存在主机记录时返回主机自身规范名）。
	// 端口输出统一去除末尾 DNS 根点 '.'（适配标准库 net.Resolver.LookupCNAME 的宿主实现须在端口边界去除末尾 '.'），
	// 使 SimCanonicalResolver、TCK 与资产规范化调用方共享唯一无歧义契约。
	LookupCNAME(ctx context.Context, host string) (string, error)
}

// DiagnosticSink 定义面向 -v/-vv/-vvv 诊断输出的轻量可取消只写通道（ADR-019 C3），
// 独立于 core/events 避免扩充 Severity 枚举；调用方严禁在持有内部互斥锁期间调用 Emit，防止阻塞或死锁热路径。
type DiagnosticSink interface {
	Emit(ctx context.Context, rec DiagnosticRecord)
}

// SuspendableTerminalHandle 是 TerminalHandle 的具名可选扩展接口（ADR-019 C1），
// 供交互会话 ~^Z 转义在通过 TerminalPort.CanSuspendProcessGroup 安全判定（INV-E1）后执行可重入挂起与恢复；
// 严禁匿名接口断言（noimplicit）。
type SuspendableTerminalHandle interface {
	Suspend() error
}

// NativeTTYFile 是 *os.File 对应宿主真实控制终端文件对象的精确别名，
// 供 NativeTTYFDProvider 在同步闭包内借出真实控制 TTY 句柄并直传 core/osfs.{SendUnixFD,TerminalSizeOfFD}。
type NativeTTYFile = os.File

// NativeTTYFDProvider 是 TerminalPort / TerminalHandle 的具名可选扩展接口（ADR-019 D3），
// 供 Unix 原生 OpenSSH PROTOCOL.mux v4 出站 PTY 会话在同步闭包内借用真实控制 TTY（stdin/stdout/可选 stderr），
// 经 core/osfs.SendUnixFD 传递 SCM_RIGHTS；严禁借用句柄逃逸闭包或在回调内关闭，非真实 TTY 实现须返回 ErrUnsupported。
type NativeTTYFDProvider interface {
	// WithNativeTTYFiles 在同步作用域内借出真实控制终端的文件句柄：stdin 与 stdout 恒非 nil；
	// 当宿主终端仅持有 (stdin, stdout) 两句柄（如 NewFileTerminal）或进程 stderr 已重定向至非 TTY 时，
	// stderr 允许为 nil，调用方须显式检查 stderr == nil 并回退至 stdout 或受控空设备（core/osfs.OpenNullDevice）。
	// 不支持或非交互终端须失败关闭返回 ErrUnsupported，绝不向回调传入 nil 的 stdin 或 stdout。
	//xops:syncclosure
	//xops:borrowed
	WithNativeTTYFiles(ctx context.Context, fn func(stdin, stdout, stderr *NativeTTYFile) error) error
}
