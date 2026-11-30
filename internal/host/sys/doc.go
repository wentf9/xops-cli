// Package sys 实现 XOps v2 本机系统基础设施出站适配器（ADR-002 / ADR-011 / ADR-019）：
//   - ports.Clock（真实单调系统时钟与可取消定时器）
//   - ports.Entropy（基于 crypto/rand 的并发安全密码学熵源）
//   - ports.EnvPort（只读环境变量与本机主机/用户/UID/主目录快照）
//   - ports.CanonicalResolverPort（基于 net.DefaultResolver 的只读主机/CNAME 规范化解析，自动去除末尾 DNS 根点）
//   - ports.ProcessPort 与 LookPath（受控子进程执行、进程组/Windows JobObject 清理、stdio 管道连接与防 PATH TOCTOU 解析）
//   - ports.TerminalPort / SuspendableTerminalHandle / NativeTTYFDProvider（可重入 raw/cooked 切换、SIGTSTP/SIGCONT 挂起、原生控制 TTY FD 借出与 writeMu 并发写安全中继）
//   - DetachedMuxSpawner / DetachController / ConnectDetachedHandshake（基于 core/osfs 一次性 Owner-Only AF_UNIX 握手套接字与 OpenNullDevice 的四平台同构跨进程后台化与防僵尸回收）
//
// 本包是全仓唯一获准直接调用 os.Getenv / os/exec / PTY 原语的白名单包，但仍严格恪守：
//   - 零裸 go 语句（全部后台监听、中继泵与防僵尸回收循环均受 core/conc.Nursery 监督）；
//   - 平台差异实现拆入 _unix.go / _linux.go / _bsd.go / _windows.go 构建标签文件；
//   - 全包生产与测试源码零行内 //nolint:、零裸 OS 文件系统绕过、零包级可变句柄。
package sys

import "github.com/wentf9/xops-cli/internal/i18n"

// 本包导出的规范化哨兵错误，供上层以 errors.Is 精确区分系统适配层故障。
var (
	// ErrOrphanedProcessGroup 表示当前进程处于 POSIX 孤儿进程组或会话首进程，不可安全挂起（INV-E1）。
	ErrOrphanedProcessGroup = i18n.Sentinel(i18n.KeyHostSysOrphanedProcessGroup)
	// errInputCanceled 为内部哨兵，用于标识本机终端输入读取因 Relay 作用域结束而被主动唤醒取消。
	errInputCanceled = i18n.Sentinel(i18n.KeyHostSysInputCanceled)
)

func zeroVal[T any]() (z T) { return z }
