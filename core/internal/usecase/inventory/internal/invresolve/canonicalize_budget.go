package invresolve

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/foundation/trace"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	// DefaultDNSResolveBudget 是单次 ResolveTarget（跨全部 ProxyJump 跳板共享）的总 DNS 规范化预算上限（ADR-019 E1）。
	DefaultDNSResolveBudget = 5 * time.Second
	// MaxCNAMEHops 是单次 CNAME 追链允许的最大跳数上限（防环与防放大，ADR-019 E1）。
	MaxCNAMEHops = 8
)

// DNSBudget 管理单次 ResolveTarget 调用全链路（含多跳 ProxyJump）共享的有界 DNS 预算：
//   - 注入 ports.Clock 时经 Clock.Now/Since 与 Clock.NewTimer + conc.RunScoped 严格确定性计时（支持 DST 仿真）；
//   - 未注入 Clock 时按需懒创建共享 context.WithTimeout(ctx, total)（零 time.Now 调用，退出前须调用 Close 释放）；
//   - 预算耗尽后立即返回 context.DeadlineExceeded，绝不再向 CanonicalResolverPort 发起额外查询。
type DNSBudget struct {
	clock      ports.Clock
	total      time.Duration
	started    bool
	start      time.Time
	wallCtx    context.Context
	wallCancel context.CancelFunc
}

// NewDNSBudget 构造共享 DNS 预算器（budget <= 0 时自动回退为 DefaultDNSResolveBudget）。
func NewDNSBudget(clk ports.Clock, budget time.Duration) *DNSBudget {
	if budget <= 0 {
		budget = DefaultDNSResolveBudget
	}
	return &DNSBudget{clock: clk, total: budget}
}

// Close 释放未注入 Clock 模式下懒创建的壁钟超时上下文（幂等安全）。
func (b *DNSBudget) Close() {
	if b != nil && b.wallCancel != nil {
		b.wallCancel()
		b.wallCancel = nil
		b.wallCtx = nil
	}
}

// LookupHost 在共享 DNS 预算约束下调用 resolver.LookupHost。
func (b *DNSBudget) LookupHost(ctx context.Context, resolver ports.CanonicalResolverPort, host string) ([]string, error) {
	var addrs []string
	err := b.run(ctx, func(callCtx context.Context) error {
		var lErr error
		addrs, lErr = resolver.LookupHost(callCtx, host)
		return lErr
	})
	return addrs, err
}

// LookupCNAME 在共享 DNS 预算约束下调用 resolver.LookupCNAME。
func (b *DNSBudget) LookupCNAME(ctx context.Context, resolver ports.CanonicalResolverPort, host string) (string, error) {
	var cname string
	err := b.run(ctx, func(callCtx context.Context) error {
		var lErr error
		cname, lErr = resolver.LookupCNAME(callCtx, host)
		return lErr
	})
	return cname, err
}

func (b *DNSBudget) run(ctx context.Context, fn func(context.Context) error) error {
	if ctx == nil {
		return ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if b.clock == nil {
		callCtx, err := b.ensureWallCtx(ctx)
		if err != nil {
			return err
		}
		return fn(callCtx)
	}
	if !b.started {
		b.start = b.clock.Now()
		b.started = true
	}
	rem := b.total - b.clock.Since(b.start)
	if rem <= 0 {
		return context.DeadlineExceeded
	}
	return b.runWithClock(ctx, rem, fn)
}

func (b *DNSBudget) ensureWallCtx(ctx context.Context) (context.Context, error) {
	if b.wallCtx == nil {
		b.wallCtx, b.wallCancel = context.WithTimeout(ctx, b.total)
	}
	if err := b.wallCtx.Err(); err != nil {
		return nil, err
	}
	return b.wallCtx, nil
}

func (b *DNSBudget) runWithClock(ctx context.Context, rem time.Duration, fn func(context.Context) error) error {
	callCtx, cancelCall := context.WithCancelCause(ctx)
	defer cancelCall(nil)
	var finished, timedOut atomic.Bool
	done := make(chan struct{})
	var closeOnce sync.Once
	markDone := func() { closeOnce.Do(func() { close(done) }) }

	var callErr error
	runErr := conc.RunScoped(ctx, func(_ context.Context, n *conc.Nursery) error {
		// 先于解析器调用同步注册 Clock.NewTimer，保证 SimClock.Advance 确定性无竞态触发。
		tm := b.clock.NewTimer(rem)
		if gErr := n.Go(func(tCtx context.Context) error {
			return watchDNSTimer(tCtx, tm, done, &finished, &timedOut, cancelCall)
		}); gErr != nil {
			tm.Stop()
			return gErr
		}
		defer markDone()
		callErr = fn(callCtx)
		finished.Store(true)
		return nil
	})
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if callErr != nil && timedOut.Load() {
		return context.DeadlineExceeded
	}
	if callErr != nil {
		return callErr
	}
	return runErr
}

func watchDNSTimer(
	tCtx context.Context,
	tm ports.Timer,
	done <-chan struct{},
	finished, timedOut *atomic.Bool,
	cancelCall context.CancelCauseFunc,
) error {
	defer tm.Stop()
	select {
	case <-tm.C():
		if !finished.Load() {
			timedOut.Store(true)
			cancelCall(context.DeadlineExceeded)
		}
	case <-done:
	case <-tCtx.Done():
	}
	return nil
}

// EmitDiag 在无锁路径向可选 ports.DiagnosticSink 发射单条脱敏规范英文诊断记录（ADR-019 C3）；
// sink 为 nil 时零开销直接返回，绝不传递任何明文凭据。
func EmitDiag(ctx context.Context, sink ports.DiagnosticSink, level uint8, scope, hostLabel, msg string) {
	if sink == nil || msg == "" {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	traceOpt := algebraic.None[security.TraceID]()
	if tid, ok := trace.TraceIDFromContext(ctx); ok {
		traceOpt = algebraic.Some(tid)
	}
	rec, err := ports.NewDiagnosticRecord(ports.DiagnosticRecordSpec{
		Level:     level,
		Scope:     scope,
		TraceID:   traceOpt,
		HostLabel: hostLabel,
		Message:   msg,
	})
	if err != nil {
		return
	}
	sink.Emit(ctx, rec)
}
