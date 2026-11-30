// Package simports 为 core/internal/sim 提供无环纯内存非明文端口仿真叶包（LayerCoreSim）：
//   - 存储、日志与导入仿真：InventoryStore、JournalStore、FormatImporter；
//   - 签名与主机信任仿真：KeySigner、HostTrust；
//   - 扩展会话与系统端口仿真：SSHAgent、ShellProbe、Forwarder、ProcessPort、RemoteSession；
//   - OpenSSH 规范化解析与诊断仿真：CanonicalResolver、DiagnosticSink、OpenSSHConfigSource；
//   - 虚拟时钟、终端与文件系统仿真：Clock、TerminalPort、OperatorReadFS、RemoteFS；
//   - 多凭据库控制面路由仿真：VaultControlRouter。
//
// 架构约束：零生产可达（xopsvet/archbound）、零反向导入父包 core/internal/sim、零明文 SecretBox 消费、
// 零 time.Now/time.Sleep/裸 go/crypto/rand/path/filepath/nolint；零值适配器统一失败关闭返回 ErrSimNotInitialized。
package simports

import (
	"context"
	"errors"
	"slices"
	"sync"

	"github.com/wentf9/xops-cli/core/internal/sim/memtree"
	"github.com/wentf9/xops-cli/core/ports"
)

// ErrSimNotInitialized 表示零值或未初始化仿真适配器被调用时的规范失败关闭哨兵错误，由父包 sim 只读重导出保持指针同一性。
var ErrSimNotInitialized = errors.New("sim: 仿真适配器未初始化")

// ErrSimulatedENOSPC 表示仿真磁盘空间不足（ENOSPC）故障的不可变哨兵错误，由父包 sim 只读重导出保持指针同一性。
var ErrSimulatedENOSPC = errors.New("sim: 模拟磁盘空间不足 (ENOSPC)")

// simBase 封装纯内存仿真端口共享的初始化门控、互斥锁与确定性故障注入器（未导出嵌入满足 //xops:failclosed）。
type simBase struct {
	mu          sync.Mutex
	initialized bool
	faults      *memtree.FaultInjector
}

func newSimBase() simBase {
	return simBase{initialized: true, faults: memtree.NewFaultInjector(nil)}
}

func (b *simBase) ok() bool { return b != nil && b.initialized }

// Faults 返回适配器关联的并发安全确定性故障注入器；零值未初始化返回 nil。
func (b *simBase) Faults() *memtree.FaultInjector {
	if b.ok() {
		return b.faults
	}
	return nil
}

func (b *simBase) withLock(fn func()) {
	if b.ok() {
		b.mu.Lock()
		fn()
		b.mu.Unlock()
	}
}

func withLockRet[T any](b *simBase, fallback T, fn func() T) T {
	if !b.ok() {
		return fallback
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return fn()
}

func (b *simBase) check(ctx context.Context, op string, valid ...bool) error {
	return b.checkFn(ctx, true, op, valid...)
}

// checkFn 按「初始化门控 -> nil/已取消上下文 -> 回调非空 -> 参数有效性 -> 故障注入」固定顺序失败关闭校验
// （与父包 sim.simBase.checkFn 判定顺序逐项一致）。
func (b *simBase) checkFn(ctx context.Context, hasFn bool, op string, valid ...bool) error {
	if !b.ok() {
		return ErrSimNotInitialized
	}
	if ctx == nil {
		return ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !hasFn {
		return ports.ErrNilCallback
	}
	if slices.Contains(valid, false) {
		return ports.ErrInvalidArgument
	}
	if op != "" {
		return b.faults.Check(op)
	}
	return nil
}

func firstErr(errs ...error) error {
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}
