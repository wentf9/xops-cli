// Package sessplan 提供 core/internal/usecase/session 的无环内部规划、校验与纯辅助组件：
// 涵盖提权规划与作用域评估、选项/路径展开、转发绑定拼装、门控请求构造、结果分类与流式事件发射。
// 有状态并发长会话资源驱动（ManagedPTY / ManagedMuxMaster）归属同级内部子包 sessrt；
// 本包不持有 Service 运行态或连接池租约，所有哨兵错误由父包 session 只读重导出以保持指针同一性。
package sessplan

import (
	"context"
	"errors"
	"io"
	"net"
	"slices"
	"sync"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/ports"
)

// 规范化哨兵错误，由父包 core/internal/usecase/session 原样重导出供外部 errors.Is 判定。
var (
	ErrNilContext             = domi18n.Sentinel(domi18n.KeyUCSessNilContext)
	ErrInvalidConfig          = domi18n.Sentinel(domi18n.KeyUCSessInvalidConfig)
	ErrServiceNotInitialized  = domi18n.Sentinel(domi18n.KeyUCSessNotInitialized)
	ErrInvalidRequest         = domi18n.Sentinel(domi18n.KeyUCSessInvalidRequest)
	ErrInvalidRequestTTY      = domi18n.Sentinel(domi18n.KeyUCSessInvalidReqTTY)
	ErrPortUnavailable        = domi18n.Sentinel(domi18n.KeyUCSessPortUnavailable)
	ErrInvalidProbeResult     = domi18n.Sentinel(domi18n.KeyUCSessInvalidProbe)
	ErrEscalationScopeChanged = domi18n.Sentinel(domi18n.KeyUCSessEscScopeChanged)
	ErrPTYClosed              = domi18n.Sentinel(domi18n.KeyUCSessPTYClosed)
	ErrControlMasterDisabled  = domi18n.Sentinel(domi18n.KeyUCSessMuxDisabled)
	ErrMuxMasterUnavailable   = domi18n.Sentinel(domi18n.KeyUCSessMuxUnavailable)
	ErrMuxPersistExpired      = domi18n.Sentinel(domi18n.KeyUCSessMuxPersistExp)
	ErrEscapeDisconnected     = domi18n.Sentinel(domi18n.KeyUCSessEscapeDisconnected)
)

// ZeroVal 返回任意类型 T 的零值。
func ZeroVal[T any]() (z T) { return z }

// FirstNonNilErr 返回入参序列中首个非 nil 错误。
func FirstNonNilErr(errs ...error) error {
	for _, e := range errs {
		if e != nil {
			return e
		}
	}
	return nil
}

// CloseClosers 依次关闭全部非 nil io.Closer 并以 errors.Join 聚合关闭错误。
func CloseClosers(cs ...io.Closer) error {
	var errs []error
	for _, c := range cs {
		if c != nil {
			errs = append(errs, c.Close())
		}
	}
	return errors.Join(errs...)
}

// IsRemotePipeClosedErr 判断错误是否属于远端流/管道/连接已关闭的常规终态错误。
func IsRemotePipeClosedErr(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrClosedPipe) || errors.Is(err, net.ErrClosed) || errors.Is(err, ports.ErrClosed)
}

// FirstErr 提供并发安全的首个错误记录器，保留最早出现的非 nil 故障原因。
type FirstErr struct {
	mu  sync.Mutex
	err error
}

// Record 在尚未记录错误时保存首个非 nil 错误。
func (e *FirstErr) Record(err error) {
	if err != nil {
		e.mu.Lock()
		if e.err == nil {
			e.err = err
		}
		e.mu.Unlock()
	}
}

// Get 返回已记录的首个错误。
func (e *FirstErr) Get() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.err
}

// ApplyOptionalTimeout 在存在正时长超时配置时派生带超时子上下文，否则原样返回。
func ApplyOptionalTimeout(ctx context.Context, durOpt algebraic.Option[algebraic.Duration]) (context.Context, context.CancelFunc) {
	if d, ok := durOpt.Get(); ok && d.IsPositive() {
		return context.WithTimeout(ctx, d.Std())
	}
	return ctx, func() {}
}

// RegisterSyncAbort 在 ctx 取消时同步触发 abort；返回的清理函数保证注销或等待已触发的回调完整收敛（0 泄漏）。
func RegisterSyncAbort(ctx context.Context, abort func()) func() {
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { defer close(done); abort() })
	return func() {
		if !stop() {
			<-done
		}
	}
}

// DeriveHandshakeContext 为单次同步建链握手合并 leaseCtx 与 revokeCtx 的取消信号，退出时同步回收 AfterFunc 防泄漏。
func DeriveHandshakeContext(leaseCtx, revokeCtx context.Context) (context.Context, func()) {
	hsCtx, cancel := context.WithCancelCause(leaseCtx)
	if revokeCtx == nil || revokeCtx.Err() != nil {
		if revokeCtx != nil {
			cancel(context.Cause(revokeCtx))
		}
		return hsCtx, func() { cancel(nil) }
	}
	stop := RegisterSyncAbort(revokeCtx, func() { cancel(context.Cause(revokeCtx)) })
	return hsCtx, func() { stop(); cancel(nil) }
}

// NotStartedOutcome 构造启动前失败的不可变 OutcomeNotStarted 结果。
func NotStartedOutcome(phase execution.StartPhase, code string, err error) execution.ExecutionOutcome {
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	out, _ := execution.NewOutcomeNotStarted(phase, code, msg)
	return out
}

// OutcomeForAbortedRun 将启动后中止或取消的会话映射为不可变 OutcomeUnknown（绝不降级为已退出或未启动）。
func OutcomeForAbortedRun(ctx context.Context, err error) execution.ExecutionOutcome {
	phase, code, msg := execution.ExecPhaseTransportLost, "session_aborted", "session aborted"
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		phase, code = execution.ExecPhaseTimedOut, "timed_out"
	} else if ctx.Err() != nil {
		phase, code = execution.ExecPhaseCanceled, "canceled"
	}
	if err != nil {
		msg = err.Error()
	}
	out, _ := execution.NewOutcomeUnknown(phase, code, msg)
	return out
}

// ResolvePrivilegeTimeout 取提权请求与内嵌命令两者中更紧的正超时预算。
func ResolvePrivilegeTimeout(priv ports.PrivilegeRequest) algebraic.Option[algebraic.Duration] {
	pDur, hasP := priv.Timeout().Get()
	cDur, hasC := priv.Command().Timeout().Get()
	if hasP && (!hasC || pDur.Std() <= cDur.Std()) {
		return algebraic.Some(pDur)
	}
	return priv.Command().Timeout()
}

// ClassifyPrivilegeOutcome 对提权端口返回结果实施兜底分类：识别已知启动前拒绝错误，其余缺省映射为 OutcomeUnknown。
func ClassifyPrivilegeOutcome(ctx context.Context, out execution.ExecutionOutcome, runErr error) execution.ExecutionOutcome {
	if out != nil && out.IsValid() {
		return out
	}
	if runErr == nil {
		return OutcomeForAbortedRun(ctx, domi18n.E(domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "outcome")))
	}
	if slices.ContainsFunc([]error{ports.ErrAuthFailed, ports.ErrVaultLocked, ports.ErrSecretNotFound, ports.ErrInteractionUnavailable, ports.ErrInteractionCanceled, ports.ErrInvalidArgument, ports.ErrUnsupported}, func(t error) bool { return errors.Is(runErr, t) }) {
		return NotStartedOutcome(execution.StartPhaseRequestRejected, "privilege_prestart_failed", runErr)
	}
	return OutcomeForAbortedRun(ctx, runErr)
}
