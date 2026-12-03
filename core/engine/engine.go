package engine

import (
	"context"
	"errors"
	"sync"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine/internal/assembly"
	"github.com/wentf9/xops-cli/core/engine/internal/engineutil"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	ucauto "github.com/wentf9/xops-cli/core/internal/usecase/automation"
	uccred "github.com/wentf9/xops-cli/core/internal/usecase/credential"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	ucobs "github.com/wentf9/xops-cli/core/internal/usecase/observability"
	ucsess "github.com/wentf9/xops-cli/core/internal/usecase/session"
	uctrans "github.com/wentf9/xops-cli/core/internal/usecase/transfer"
	"github.com/wentf9/xops-cli/core/ports"
)

// Engine 是 XOps v2 六边形核心的唯一公开业务编排与运行期门面（ADR-001 / ADR-008 / ADR-009）；
// 零值恒未初始化且所有方法均严格失败关闭。
// Close(ctx) 按确定性逆序关闭：派生 MCPServer & Projection -> 在途 UseCase 排空 -> 连接池 Pool -> 自建 SystemBus。
//
//xops:opaque
//xops:failclosed
type Engine struct {
	initialized, ownsBus      bool // initialized 为非指针正向有效门控（满足 xopsvet/failclosed 零值最严约束）
	clock                     ports.Clock
	entropy                   ports.Entropy
	scopedFS                  ports.ScopedRootFS
	diagSink                  ports.DiagnosticSink
	bus                       *events.SystemBus
	hostTrustObs              *assembly.HostTrustObserver
	muxActivity               *assembly.MuxActivityHub
	nativeMuxAuth             *assembly.NativeMuxAuthHub
	lifecycle                 *assembly.OpLifecycle
	pool                      *pool.Pool
	gate                      *gate.Gate
	inventory, mcpInventory   *ucinv.Service // mcpInventory 经 ForMCPSandbox() 隔离（0 AdHocRules / 0 FileFormatImporter / 保留 guardAdHocRules）
	credential                *uccred.Service
	session, mcpSession       *ucsess.Service  // mcpSession 物理禁止 ForwardAgent/Terminal/Interaction/Process
	transfer, mcpTransfer     *uctrans.Service // mcpTransfer 共享活跃句柄表且物理 0 OperatorReadFS
	automation, mcpAutomation *ucauto.Service  // mcpAutomation 绑定 mcpInventory、物理 0 OperatorReadFS 且强制禁止 ForwardAgent
	observability             *ucobs.Service
	mcpServers                map[*MCPServer]struct{}
	projections               map[*Projection]struct{}
	closeOnce                 sync.Once
	closeErr                  error
}

// New 校验配置与出站依赖，装配拨号器（含透明 ControlMaster 复用与主机信任观测器）、连接池、安全门控与全部 6 大用例服务。
// 任意步骤失败均同步回滚已建后台资源，保证零 goroutine 泄漏。
func New(cfg Config) (eng *Engine, err error) {
	profile, policy, err := assembly.ValidateBaseConfig(cfg)
	if err != nil {
		return nil, err
	}
	muxActivity := assembly.NewMuxActivityHub()
	effectiveDisallowFA := cfg.DisallowForwardAgent || profile == gate.PolicyProfileStrictAgent
	allowNative := profile == gate.PolicyProfileDirectOperator
	nativeMuxAuth := assembly.NewNativeMuxAuthHub(allowNative)
	portsIn := assembly.ToPortsWireInput(cfg, muxActivity, effectiveDisallowFA, allowNative, nativeMuxAuth)
	rp, err := assembly.ResolveDefaultPorts(portsIn)
	if err != nil {
		return nil, err
	}
	dialer, hostTrustObs, err := assembly.BuildDialerPort(portsIn, rp)
	if err != nil {
		return nil, err
	}
	bus, ownsBus, err := engineutil.ResolveSystemBus(cfg.SystemBus, cfg.SystemBusBuffer)
	if err != nil {
		return nil, err
	}
	var p *pool.Pool
	var g *gate.Gate
	var opCancel context.CancelCauseFunc
	defer func() {
		if err != nil {
			engineutil.RollbackNew(opCancel, p, ownsBus, bus, err)
		}
	}()
	if pCfg, pErr := engineutil.BuildPoolConfig(assembly.ToPoolConfigInput(cfg, dialer, bus)); pErr != nil {
		return nil, pErr
	} else if p, err = pool.NewPool(context.Background(), pCfg); err != nil {
		return nil, engineutil.WrapInitErr("pool", err)
	}
	var onHalt func(gate.HaltInfo)
	if cfg.OnHalt != nil {
		userOnHalt := cfg.OnHalt
		onHalt = func(info gate.HaltInfo) { userOnHalt(assembly.HaltInfoFromGate(info)) }
	}
	if g, err = assembly.BuildGate(assembly.GateWireInput{
		Profile: profile, Policy: policy, AuditSink: cfg.AuditSink, Reconciler: cfg.Reconciler,
		Interaction: cfg.Interaction, Clock: cfg.Clock, Entropy: cfg.Entropy, SystemBus: bus, Pool: p, OnHalt: onHalt,
	}); err != nil {
		return nil, err
	}
	nativeMuxAuth.BindGate(g)
	lifecycle := assembly.NewOpLifecycle()
	opCancel = lifecycle.Cancel
	eng = &Engine{
		initialized: true, ownsBus: ownsBus, clock: cfg.Clock, entropy: cfg.Entropy, scopedFS: cfg.ScopedFS, diagSink: cfg.DiagnosticSink,
		bus: bus, hostTrustObs: hostTrustObs, muxActivity: muxActivity, nativeMuxAuth: nativeMuxAuth,
		lifecycle: lifecycle, pool: p, gate: g,
		mcpServers: map[*MCPServer]struct{}{}, projections: map[*Projection]struct{}{},
	}
	svcs, err := assembly.AssembleServices(assembly.ToServicesWireInput(cfg, eng.gate, eng.pool, eng.bus, rp, effectiveDisallowFA))
	if err != nil {
		return nil, err
	}
	eng.inventory, eng.mcpInventory, eng.credential = svcs.Inventory, svcs.MCPInventory, svcs.Credential
	eng.session, eng.mcpSession = svcs.Session, svcs.MCPSession
	eng.transfer, eng.mcpTransfer = svcs.Transfer, svcs.MCPTransfer
	eng.automation, eng.mcpAutomation, eng.observability = svcs.Automation, svcs.MCPAutomation, svcs.Observability
	eng.muxActivity.Bind(eng.session)
	return eng, nil
}

// ReconcileCrashedAudits 执行启动期 O(1) 跨进程崩溃审计对账（ADR-008 / RFC §3.4）。
func (e *Engine) ReconcileCrashedAudits(ctx context.Context) (ReconcileReport, error) {
	return runOp(e, ctx, func(c context.Context) (ReconcileReport, error) { return e.gate.ReconcileCrashedAudits(c) })
}

// NewOperationStream 从显式熵源分配唯一 TraceID/OperationID，构造单次操作隔离事件流（确定性 EOF）。
func (e *Engine) NewOperationStream(ctx context.Context, buffer int) (*events.OperationStream, error) {
	return runOp(e, ctx, func(context.Context) (*events.OperationStream, error) {
		return engineutil.NewOperationStream(e.entropy, buffer)
	})
}

// SystemBus / IsHalted / HaltInfo / IsClosed 提供 Engine 运行态只读查询（未初始化零值严格失败关闭）。
func (e *Engine) SystemBus() *events.SystemBus {
	if e == nil || !e.initialized {
		return nil
	}
	return e.bus
}
func (e *Engine) IsHalted() bool { return e == nil || !e.initialized || e.gate.IsHalted() }
func (e *Engine) HaltInfo() (HaltInfo, bool) {
	if e != nil && e.initialized {
		if info, ok := e.gate.HaltInfo(); ok {
			return assembly.HaltInfoFromGate(info), true
		}
	}
	return zeroVal[HaltInfo](), false
}
func (e *Engine) IsClosed() bool {
	if e == nil || !e.initialized {
		return true
	}
	return e.lifecycle.IsClosed()
}

// Close 按确定性逆序优雅关闭 Engine（幂等并发安全）：MCPServer & Projection -> UseCases 排空 -> Pool -> 自建 SystemBus。
func (e *Engine) Close(ctx context.Context) error {
	switch {
	case e == nil || !e.initialized:
		return ErrEngineNotInitialized
	case ctx == nil:
		return ErrNilContext
	}
	e.closeOnce.Do(func() { e.closeErr = e.shutdownReverseOrder(ctx) })
	return e.closeErr
}

func (e *Engine) shutdownReverseOrder(ctx context.Context) error {
	var servers []*MCPServer
	var projs []*Projection
	waitCh := e.lifecycle.BeginShutdown(func() {
		servers = engineutil.TakeMapKeys(e.mcpServers)
		projs = engineutil.TakeMapKeys(e.projections)
	})
	var errs []error
	for _, srv := range servers {
		errs = append(errs, srv.Close(ctx))
	}
	for _, proj := range projs {
		errs = append(errs, proj.Close())
	}
	e.lifecycle.Cancel(ErrEngineClosed)
	e.nativeMuxAuth.Clear()
	e.muxActivity.Clear()
	if drainErr := e.lifecycle.WaitDrain(ctx, waitCh); drainErr != nil {
		errs = append(errs, drainErr)
	}
	errs = append(errs, e.pool.Close())
	if e.ownsBus && e.bus != nil {
		e.bus.Close()
	}
	return errors.Join(errs...)
}

func closeStreamIfNonNil(s *events.OperationStream) { engineutil.CloseStreamIfNonNil(s) }

//xops:syncclosure
func runOpStream[T any](e *Engine, ctx context.Context, stream *events.OperationStream, fn func(context.Context) (T, error)) (T, error) {
	defer closeStreamIfNonNil(stream)
	runCtx, cleanup, err := e.beginOp(ctx)
	if err != nil {
		return zeroVal[T](), err
	}
	defer cleanup()
	v, runErr := fn(runCtx)
	mapped := mapEngineError(runErr)
	if mapped != nil && e.gate.IsHalted() && errors.Is(mapped, ports.ErrAuditPostWrite) && !errors.Is(mapped, ErrEngineHalted) {
		mapped = domi18n.WrapSentinel(ErrEngineHalted, mapped)
	}
	return v, mapped
}

//xops:syncclosure
func runOp[T any](e *Engine, ctx context.Context, fn func(context.Context) (T, error)) (T, error) {
	return runOpStream(e, ctx, nil, fn)
}

//xops:syncclosure
func runOpErr(e *Engine, ctx context.Context, fn func(context.Context) error) error {
	_, err := runOpStream(e, ctx, nil, func(c context.Context) (struct{}, error) { return struct{}{}, fn(c) })
	return err
}

//xops:syncclosure
func runTargetOp[T any](e *Engine, ctx context.Context, rc RemoteCall, fn func(context.Context, ResolvedTarget) (T, error)) (T, error) {
	return runOpStream(e, ctx, rc.OperationStream, func(c context.Context) (T, error) {
		resolved, err := e.resolveTargetInput(c, rc.TargetInput)
		if err != nil {
			return zeroVal[T](), err
		}
		return fn(c, resolved)
	})
}

func (e *Engine) beginOp(ctx context.Context) (context.Context, func(), error) {
	if e == nil || !e.initialized {
		return nil, nil, ErrEngineNotInitialized
	}
	return e.lifecycle.BeginOp(ctx)
}

func (e *Engine) resolveTargetInput(ctx context.Context, in TargetInput) (ResolvedTarget, error) {
	return e.resolveTargetForSession(ctx, in.Target, in.TargetSpec, in.CLIOptions, algebraic.None[option.OriginKind](), nil, in.AllowDNSResolve, in.AllowAdHocRules)
}
