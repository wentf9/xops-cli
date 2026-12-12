package engine

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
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

//xops:opaque
//xops:failclosed
type Engine struct {
	initialized, ownsBus      bool
	profile                   gate.PolicyProfileKind
	clock                     ports.Clock
	entropy                   ports.Entropy
	scopedFS                  ports.ScopedRootFS
	diagSink                  ports.DiagnosticSink
	interaction               ports.InteractionPort
	unlockMu                  *conc.CtxMutex
	bus                       *events.SystemBus
	hostTrustObs              *assembly.HostTrustObserver
	muxActivity               *assembly.MuxActivityHub
	nativeMuxAuth             *assembly.NativeMuxAuthHub
	lifecycle                 *assembly.OpLifecycle
	remember                  *assembly.RememberOrchestrator
	pool                      *pool.Pool
	gate                      *gate.Gate
	inventory, mcpInventory   *ucinv.Service
	credential                *uccred.Service
	session, mcpSession       *ucsess.Service
	transfer, mcpTransfer     *uctrans.Service
	automation, mcpAutomation *ucauto.Service
	observability             *ucobs.Service
	invFacade                 InventoryFacade
	vaultFacade               VaultFacade
	sessFacade                SessionFacade
	transFacade               TransferFacade
	autoFacade                AutomationFacade
	obsFacade                 ObservabilityFacade
	mcpServers                map[*MCPServer]struct{}
	projections               map[*Projection]struct{}
	sftpSessions              map[*SFTPSession]struct{}
	closeOnce                 sync.Once
	closeErr                  error
}

func initRememberHooks(
	cfg Config,
	profile gate.PolicyProfileKind,
	engPtr *atomic.Pointer[Engine],
) (*assembly.RememberOrchestrator, ports.VerifiedConnectionHook, ucsess.VerifiedPrivilegeHook) {
	strictAgent := profile == gate.PolicyProfileStrictAgent
	rem := assembly.NewRememberOrchestrator(cfg, strictAgent, func() bool {
		cur := engPtr.Load()
		return cur == nil || cur.isMCPSandboxRestricted()
	})
	if strictAgent {
		return rem, nil, nil
	}
	return rem, rem, rem
}

func New(cfg Config) (eng *Engine, err error) {
	profile, policy, err := assembly.ValidateBaseConfig(cfg)
	if err != nil {
		return nil, err
	}
	var engPtr atomic.Pointer[Engine]
	remember, verifiedConnHook, verifiedPrivHook := initRememberHooks(cfg, profile, &engPtr)
	muxActivity := assembly.NewMuxActivityHub()
	effectiveDisallowFA := cfg.Security.DisallowForwardAgent || profile == gate.PolicyProfileStrictAgent
	effectiveDisallowX11 := cfg.Security.DisallowForwardX11 || profile == gate.PolicyProfileStrictAgent
	allowNative := profile == gate.PolicyProfileDirectOperator
	nativeMuxAuth := assembly.NewNativeMuxAuthHub(allowNative)
	portsIn := assembly.ToPortsWireInput(cfg, muxActivity, effectiveDisallowFA, effectiveDisallowX11, allowNative, nativeMuxAuth, verifiedConnHook)
	rp, err := assembly.ResolveDefaultPorts(portsIn)
	if err != nil {
		return nil, err
	}
	dialer, hostTrustObs, err := assembly.BuildDialerPort(portsIn, rp)
	if err != nil {
		return nil, err
	}
	bus, ownsBus, err := engineutil.ResolveSystemBus(cfg.Runtime.SystemBus, cfg.Runtime.SystemBusBuffer)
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
	userOnHalt := cfg.Security.OnHalt
	onHalt := func(info gate.HaltInfo) {
		if cur := engPtr.Load(); cur != nil {
			cur.notifyMCPServersHalted(info.Cause())
		}
		if userOnHalt != nil {
			userOnHalt(assembly.HaltInfoFromGate(info))
		}
	}
	if g, err = assembly.BuildGate(assembly.GateWireInput{
		Profile: profile, Policy: policy, AuditSink: cfg.Security.AuditSink, Reconciler: cfg.Security.Reconciler,
		Approver: cfg.Security.Approver, Clock: cfg.Runtime.Clock, Entropy: cfg.Runtime.Entropy, SystemBus: bus, Pool: p, OnHalt: onHalt,
	}); err != nil {
		return nil, err
	}
	nativeMuxAuth.BindGate(g)
	lifecycle := assembly.NewOpLifecycle()
	opCancel = lifecycle.Cancel
	eng = &Engine{
		initialized: true, ownsBus: ownsBus, profile: profile, clock: cfg.Runtime.Clock, entropy: cfg.Runtime.Entropy, scopedFS: cfg.Runtime.ScopedFS, diagSink: cfg.Runtime.DiagnosticSink,
		interaction: cfg.Runtime.Interaction, unlockMu: conc.NewCtxMutex(),
		bus: bus, hostTrustObs: hostTrustObs, muxActivity: muxActivity, nativeMuxAuth: nativeMuxAuth,
		lifecycle: lifecycle, remember: remember, pool: p, gate: g,
		mcpServers: map[*MCPServer]struct{}{}, projections: map[*Projection]struct{}{}, sftpSessions: map[*SFTPSession]struct{}{},
	}
	engPtr.Store(eng)
	svcsIn := assembly.ToServicesWireInput(cfg, eng.gate, eng.pool, eng.bus, rp, effectiveDisallowFA, effectiveDisallowX11, verifiedPrivHook)
	svcsIn.EnsureStoresUnlocked = eng.ensureStoresUnlockedInteractive
	svcs, err := assembly.AssembleServices(svcsIn)
	if err != nil {
		return nil, err
	}
	eng.inventory, eng.mcpInventory, eng.credential = svcs.Inventory, svcs.MCPInventory, svcs.Credential
	eng.session, eng.mcpSession = svcs.Session, svcs.MCPSession
	eng.transfer, eng.mcpTransfer = svcs.Transfer, svcs.MCPTransfer
	eng.automation, eng.mcpAutomation, eng.observability = svcs.Automation, svcs.MCPAutomation, svcs.Observability
	eng.remember.BindRuntime(eng.bus, eng.inventory, eng.credential)
	eng.muxActivity.Bind(eng.session)
	eng.invFacade = InventoryFacade{e: eng}
	eng.vaultFacade = VaultFacade{e: eng}
	eng.sessFacade = SessionFacade{e: eng}
	eng.transFacade = TransferFacade{e: eng}
	eng.autoFacade = AutomationFacade{e: eng}
	eng.obsFacade = ObservabilityFacade{e: eng}
	return eng, nil
}

//xops:opaque
//xops:failclosed
type InventoryFacade struct{ e *Engine }

//xops:opaque
//xops:failclosed
type VaultFacade struct{ e *Engine }

//xops:opaque
//xops:failclosed
type SessionFacade struct{ e *Engine }

//xops:opaque
//xops:failclosed
type TransferFacade struct{ e *Engine }

//xops:opaque
//xops:failclosed
type AutomationFacade struct{ e *Engine }

//xops:opaque
//xops:failclosed
type ObservabilityFacade struct{ e *Engine }

func (f *InventoryFacade) engine() *Engine {
	if f == nil {
		return nil
	}
	return f.e
}

func (f *VaultFacade) engine() *Engine {
	if f == nil {
		return nil
	}
	return f.e
}

func (f *SessionFacade) engine() *Engine {
	if f == nil {
		return nil
	}
	return f.e
}

func (f *TransferFacade) engine() *Engine {
	if f == nil {
		return nil
	}
	return f.e
}

func (f *AutomationFacade) engine() *Engine {
	if f == nil {
		return nil
	}
	return f.e
}

func (f *ObservabilityFacade) engine() *Engine {
	if f == nil {
		return nil
	}
	return f.e
}

func (e *Engine) Inventory() *InventoryFacade {
	if e == nil || !e.initialized {
		return &InventoryFacade{}
	}
	return &e.invFacade
}

func (e *Engine) Vault() *VaultFacade {
	if e == nil || !e.initialized {
		return &VaultFacade{}
	}
	return &e.vaultFacade
}

func (e *Engine) Session() *SessionFacade {
	if e == nil || !e.initialized {
		return &SessionFacade{}
	}
	return &e.sessFacade
}

func (e *Engine) Transfer() *TransferFacade {
	if e == nil || !e.initialized {
		return &TransferFacade{}
	}
	return &e.transFacade
}

func (e *Engine) Automation() *AutomationFacade {
	if e == nil || !e.initialized {
		return &AutomationFacade{}
	}
	return &e.autoFacade
}

func (e *Engine) Observability() *ObservabilityFacade {
	if e == nil || !e.initialized {
		return &ObservabilityFacade{}
	}
	return &e.obsFacade
}

func (e *Engine) ReconcileCrashedAudits(ctx context.Context) (ReconcileReport, error) {
	return runOp(e, ctx, func(c context.Context) (ReconcileReport, error) { return e.gate.ReconcileCrashedAudits(c) })
}

func (e *Engine) NewOperationStream(ctx context.Context, buffer int) (*events.OperationStream, error) {
	return runOp(e, ctx, func(context.Context) (*events.OperationStream, error) {
		return engineutil.NewOperationStream(e.entropy, buffer)
	})
}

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
	return algebraic.Zero[HaltInfo](), false
}
func (e *Engine) IsClosed() bool {
	if e == nil || !e.initialized {
		return true
	}
	return e.lifecycle.IsClosed()
}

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
	var sftpSessions []*SFTPSession
	waitCh := e.lifecycle.BeginShutdown(func() {
		servers = engineutil.TakeMapKeys(e.mcpServers)
		projs = engineutil.TakeMapKeys(e.projections)
		sftpSessions = engineutil.TakeMapKeys(e.sftpSessions)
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
	for _, sess := range sftpSessions {
		sess.MarkEngineClosed()
	}
	if e.ownsBus && e.bus != nil {
		e.bus.Close()
	}
	return errors.Join(errs...)
}

func (e *Engine) isMCPSandboxRestricted() bool {
	return e == nil || !e.initialized || e.gate.Profile() == gate.PolicyProfileStrictAgent || e.nativeMuxAuth.IsMCPAttached()
}

func closeStreamIfNonNil(s *events.OperationStream) { engineutil.CloseStreamIfNonNil(s) }

//xops:syncclosure
func runOpStream[T any](e *Engine, ctx context.Context, stream *events.OperationStream, fn func(context.Context) (T, error)) (T, error) {
	defer closeStreamIfNonNil(stream)
	runCtx, cleanup, err := e.beginOp(ctx)
	if err != nil {
		return algebraic.Zero[T](), err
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
	return runTargetOpCore(e, ctx, rc, true, false, uctrans.PrivilegeOptions{}, fn)
}

//xops:syncclosure
func runTargetOpWithTransferPriv[T any](e *Engine, ctx context.Context, rc RemoteCall, priv uctrans.PrivilegeOptions, fn func(context.Context, ResolvedTarget) (T, error)) (T, error) {
	return runTargetOpCore(e, ctx, rc, true, true, priv, fn)
}

//xops:syncclosure
func runMuxTargetOp[T any](e *Engine, ctx context.Context, rc RemoteCall, fn func(context.Context, ResolvedTarget) (T, error)) (T, error) {
	return runTargetOpCore(e, ctx, rc, false, false, uctrans.PrivilegeOptions{}, fn)
}

//xops:syncclosure
func runTargetOpCore[T any](
	e *Engine,
	ctx context.Context,
	rc RemoteCall,
	preUnlock, withTransferPriv bool,
	priv uctrans.PrivilegeOptions,
	fn func(context.Context, ResolvedTarget) (T, error),
) (T, error) {
	return runOpStream(e, ctx, rc.OperationStream, func(c context.Context) (res T, err error) {
		resolved, err := e.resolveTargetInput(c, rc.TargetInput)
		if err != nil {
			return algebraic.Zero[T](), err
		}
		if preUnlock {
			var extraRefs []algebraic.Option[secret.Ref]
			if withTransferPriv {
				effPriv := engineutil.InheritTransferPrivilege(priv, resolved)
				extraRefs = []algebraic.Option[secret.Ref]{engineutil.ResolveTransferPrivilegeUnlockRef(resolved, effPriv), priv.PasswordRef}
			}
			if uErr := e.ensureTargetVaultsUnlockedInteractive(c, resolved, false, rc.Approver, extraRefs...); uErr != nil {
				return algebraic.Zero[T](), uErr
			}
		}
		remCtx, remFinish, remErr := e.remember.BeginOp(c, assembly.RememberOpSpec{
			Resolved:            resolved,
			CLIOptions:          rc.CLIOptions,
			ModeOverride:        rc.RememberMode,
			AllowNonInteractive: rc.RememberAllowNonInteractive,
			Alias:               rc.RememberAlias,
			Approver:            rc.Approver,
			Stream:              rc.OperationStream,
		})
		if remErr != nil {
			return algebraic.Zero[T](), remErr
		}
		defer func() { remFinish(err == nil) }()
		return fn(remCtx, resolved)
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

func (e *Engine) notifyMCPServersHalted(cause error) {
	if e == nil || e.lifecycle == nil {
		return
	}
	var servers []*MCPServer
	_ = e.lifecycle.WithLock(func(bool) error {
		if len(e.mcpServers) == 0 {
			return nil
		}
		servers = make([]*MCPServer, 0, len(e.mcpServers))
		for srv := range e.mcpServers {
			servers = append(servers, srv)
		}
		return nil
	})
	for _, srv := range servers {
		if srv != nil && srv.valid && srv.inner != nil {
			srv.inner.OnGateHalted(cause)
		}
	}
}
