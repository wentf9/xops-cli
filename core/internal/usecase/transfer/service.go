package transfer

import (
	"cmp"
	"context"
	"fmt"
	"io/fs"
	"maps"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/internal/xfrcore"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/internal/xfrsess"
	"github.com/wentf9/xops-cli/core/ports"
)

//xops:opaque
//xops:failclosed
type Service struct {
	gate                                  gate.Authorizer
	pool                                  *pool.Pool
	clock                                 ports.Clock
	entropy                               ports.Entropy
	scopedFS                              ports.ScopedRootFS
	operatorReadFS                        ports.OperatorReadFS
	journals                              ports.JournalStore
	privRemoteFS                          ports.PrivilegedRemoteFSPort
	shellProbe                            ports.ShellProbePort
	vault                                 ports.SecretVault
	interaction                           ports.InteractionPort
	verifiedPrivHook                      VerifiedPrivilegeHook
	bus                                   *events.SystemBus
	defaultChunkSize, defaultMaxReadBytes int64
	defaultConcurrency                    int
	handles                               *xfrcore.HandleTable
	localFlavor                           pathalg.LocalPathFlavor
	disallowLocalFsOp                     bool
	mcpSandbox                            bool
	valid                                 bool
}

func NewService(cfg ServiceConfig) (*Service, error) {
	if cfg.Gate == nil || cfg.Pool == nil || cfg.Pool.IsClosed() || cfg.Clock == nil || cfg.Entropy == nil || (cfg.SystemBus != nil && cfg.SystemBus.IsClosed()) {
		return nil, domi18n.EF(ErrInvalidConfig, domi18n.KeyCommonMissingDep, domi18n.Str("component", "Gate/Pool/Clock/Entropy"))
	}
	cs := cmp.Or(cfg.DefaultChunkSize, defaultChunkSize)
	conc := cmp.Or(cfg.DefaultConcurrency, defaultConcurrency)
	maxRead := cmp.Or(cfg.DefaultMaxReadBytes, defaultMaxReadBytes)
	if cs < minChunkSize || cs > int64(fsm.MaxTransferChunkBytes) || conc < 1 || conc > maxConcurrency || maxRead <= 0 || maxRead > maxAtomicReadBytes {
		return nil, domi18n.EF(ErrInvalidConfig, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "default_limits"))
	}
	return &Service{
		gate:                cfg.Gate,
		pool:                cfg.Pool,
		clock:               cfg.Clock,
		entropy:             cfg.Entropy,
		scopedFS:            cfg.ScopedFS,
		operatorReadFS:      cfg.OperatorReadFS,
		journals:            cfg.Journals,
		privRemoteFS:        cfg.PrivilegedRemoteFS,
		shellProbe:          cfg.ShellProbe,
		vault:               cfg.Vault,
		interaction:         cfg.Interaction,
		verifiedPrivHook:    cfg.VerifiedPrivilegeHook,
		bus:                 cfg.SystemBus,
		defaultChunkSize:    cs,
		defaultConcurrency:  conc,
		defaultMaxReadBytes: maxRead,
		handles:             xfrcore.NewHandleTable(),
		localFlavor:         ports.LocalPathFlavorOf(cfg.ScopedFS),
		valid:               true,
	}, nil
}

func (s *Service) WithoutOperatorReadFS() *Service {
	if s == nil || !s.valid {
		return s
	}
	cp := *s
	cp.operatorReadFS = nil
	cp.interaction = nil
	cp.verifiedPrivHook = nil
	cp.disallowLocalFsOp = true
	cp.mcpSandbox = true
	cp.localFlavor = pathalg.LocalPathFlavorWindows
	return &cp
}

func (s *Service) resolveWriteOverwritePolicy(
	hop plan.HopSpec,
	policy OverwritePolicy,
	noClobber bool,
	hasExpectedAnchor bool,
) (OverwritePolicy, error) {
	if s == nil || !s.valid {
		return OverwriteNoClobber, ErrServiceNotInitialized
	}
	ovPol, err := xfrcore.ResolveOverwritePolicy(policy, noClobber)
	if err != nil {
		return OverwriteNoClobber, err
	}
	if s.mcpSandbox && ovPol == OverwriteUnset && !noClobber && !hasExpectedAnchor {
		ovPol = OverwriteNoClobber
	}
	if ovPol == OverwriteAsk && hop.IsValid() && hop.Transport().BatchMode() {
		ovPol = OverwriteNoClobber
	}
	return ovPol, nil
}
func closeStream(st *events.OperationStream) {
	if st != nil {
		st.Close()
	}
}
func (s *Service) strictPaths() bool { return s.gate.Profile() != gate.PolicyProfileDirectOperator }
func (s *Service) checkReadyCtx(ctx context.Context) error {
	if s == nil || !s.valid {
		return ErrServiceNotInitialized
	}
	if ctx == nil {
		return ErrNilContext
	}
	return ctx.Err()
}
func (s *Service) privPorts() xfrcore.PrivilegePorts {
	return xfrcore.PrivilegePorts{PrivRemoteFS: s.privRemoteFS, ShellProbe: s.shellProbe, Vault: s.vault, Interaction: s.interaction, VerifiedPrivilegeHook: s.verifiedPrivHook}
}
func (s *Service) validateBaseCall(ctx context.Context, base CallBase) (plan.HopSpec, error) {
	if err := s.checkReadyCtx(ctx); err != nil {
		return algebraic.Zero[plan.HopSpec](), err
	}
	hop, ok := base.Plan.Target()
	r, hasR := base.Risk.Get()
	if !base.Plan.IsValid() || !ok || !hop.IsValid() || (hasR && !r.IsValid()) {
		return algebraic.Zero[plan.HopSpec](), domi18n.EF(
			ErrInvalidRequest,
			domi18n.KeyCommonFieldValueInvalid,
			domi18n.Str("field", "SealedConnectionPlan/RiskLevel"),
		)
	}
	if sh, hasSH := base.SessionHandle.Get(); hasSH && (!sh.IsValid() || !sh.MatchesPlan(base.Plan.PlanDigest())) {
		return algebraic.Zero[plan.HopSpec](), domi18n.EF(
			ErrInvalidRequest,
			domi18n.KeyCommonFieldValueInvalid,
			domi18n.Str("field", "SessionHandle"),
		)
	}
	if _, err := xfrcore.ResolveTransferPrivilege(s.privPorts(), base.Privilege); err != nil {
		return algebraic.Zero[plan.HopSpec](), err
	}
	return hop, nil
}
func (s *Service) validateRemotePathOp(ctx context.Context, base CallBase, p pathalg.RemotePath) (plan.HopSpec, error) {
	hop, err := s.validateBaseCall(ctx, base)
	if err != nil {
		return hop, err
	}
	if !p.IsValid() {
		return hop, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "RemotePath"))
	}
	return hop, nil
}
func (s *Service) resolveChunkAndConcurrency(chunkSize int64, concurrency int) (int64, int, error) {
	cs, conc := cmp.Or(chunkSize, s.defaultChunkSize), cmp.Or(concurrency, s.defaultConcurrency)
	if cs < minChunkSize || cs > int64(fsm.MaxTransferChunkBytes) || conc < 1 || conc > maxConcurrency {
		return cs, conc, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "ChunkSize/Concurrency"))
	}
	return cs, conc, nil
}
func (s *Service) resolveReadLimits(maxBytes int64) (ports.ReadLimits, error) {
	if s == nil || !s.valid {
		return algebraic.Zero[ports.ReadLimits](), ErrServiceNotInitialized
	}
	if lim := cmp.Or(maxBytes, s.defaultMaxReadBytes); lim > 0 && lim <= maxAtomicReadBytes {
		return ports.NewReadLimits(lim)
	}
	return algebraic.Zero[ports.ReadLimits](), domi18n.EF(
		ErrInvalidRequest,
		domi18n.KeyCommonFieldRange,
		domi18n.Str("field", "MaxBytes"),
		domi18n.Int64("value", maxBytes),
		domi18n.Int64("min", 1),
		domi18n.Int64("max", maxAtomicReadBytes),
	)
}
func resolvePerm(opt algebraic.Option[fs.FileMode], fallback fs.FileMode) (fs.FileMode, error) {
	perm, ok := opt.Get()
	if !ok {
		return fallback, nil
	}
	if perm == 0 || perm != perm.Perm() {
		return perm, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonPermInvalid, domi18n.Str("perm", fmt.Sprintf("%#o", perm)))
	}
	return perm, nil
}

type authOpSpec struct {
	base                  CallBase
	targetHop             plan.HopSpec
	tool, action, summary string
	paths, recursivePaths []pathalg.RemotePath
	expandTarget          pathalg.RemotePath
	expandBase            string
	extraPaths            []string
	extraRecursivePaths   []string
	params                map[string]string
	defaultRisk           security.RiskLevel
	canonicalize          bool
	customCanon           gate.CanonicalizeFunc
}

//xops:syncclosure
func runAuthorizedVal[C security.Capability, T any](
	ctx context.Context,
	s *Service,
	spec authOpSpec,
	fn func(context.Context, gate.Authorized[C], *xfrcore.Emitter) (T, error),
) (out T, finalErr error) {
	defer closeStream(spec.base.OperationStream)
	capKind := security.CapabilityKindOf[C]()
	nodeID := spec.base.NodeID
	if nodeID == "" {
		nodeID = spec.targetHop.NodeID()
	}
	gateReq, err := buildGateRequest[C](s, spec, capKind, nodeID)
	if err != nil {
		return out, err
	}
	var emitter *xfrcore.Emitter
	startedAt, entered := s.clock.Now().UTC().Round(0), false
	finalErr = gate.ErrOperationPanicked
	defer func() {
		if entered {
			emitter.EmitCompleted(ctx, startedAt, finalErr)
		}
	}()
	planDig := algebraic.None[plan.PlanDigest]()
	if spec.base.Plan.IsValid() {
		planDig = algebraic.Some(spec.base.Plan.PlanDigest())
	}
	finalErr = gate.WithAuthorized[C](ctx, s.gate, gateReq, func(authCtx context.Context, auth gate.Authorized[C]) (fErr error) {
		entered, startedAt, emitter = true, s.clock.Now().UTC().Round(0), xfrcore.NewEmitter(spec.base.OperationStream, s.clock, auth.TraceID(), auth.OperationID(), capKind, nodeID)
		emitter.EmitBuilt(authCtx, func(m events.EventMeta) (events.Event, error) {
			return events.NewOperationStartedEvent(events.OperationStartedSpec{Meta: m, Capability: capKind, Tool: spec.tool, Action: spec.action, PlanDigest: planDig, Summary: spec.summary})
		})
		out, fErr = fn(authCtx, auth, emitter)
		return fErr
	})
	return out, finalErr
}

//xops:syncclosure
func (s *Service) withLeasedRemoteFS(ctx context.Context, base CallBase, nodeID string, fn func(context.Context, ports.RemoteFSPort) error) error {
	resolved, err := xfrcore.ResolveTransferPrivilege(s.privPorts(), base.Privilege)
	if err != nil {
		return err
	}
	if handle, ok := base.SessionHandle.Get(); ok {
		return pool.WithManagedHandle[plan.KindSession, *xfrsess.SessionResource](ctx, s.pool, handle, func(hCtx context.Context, sess *xfrsess.SessionResource) error {
			if !sess.MatchesPlanAndPrivilege(base.Plan.PlanDigest(), resolved) {
				return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "SessionHandle"))
			}
			return sess.WithRemoteFS(hCtx, fn)
		})
	}
	return xfrcore.WithResolvedRemoteFS(ctx, s.pool, s.privPorts(), base.Plan, resolved, nodeID, fn)
}

//xops:syncclosure
func runAuthorizedRemoteFS[C security.Capability, T any](
	ctx context.Context,
	s *Service,
	spec authOpSpec,
	fn func(context.Context, gate.Authorized[C], ports.RemoteFSPort, *xfrcore.Emitter) (T, error),
) (T, error) {
	nodeID := spec.base.NodeID
	if nodeID == "" {
		nodeID = spec.targetHop.NodeID()
	}
	return runAuthorizedVal[C](ctx, s, spec, func(authCtx context.Context, auth gate.Authorized[C], emitter *xfrcore.Emitter) (out T, err error) {
		return out, s.withLeasedRemoteFS(authCtx, spec.base, nodeID, func(leaseCtx context.Context, rfs ports.RemoteFSPort) error {
			out, err = fn(leaseCtx, auth, rfs, emitter)
			return err
		})
	})
}

//xops:syncclosure
func runRemotePathOp[C security.Capability, T any](
	ctx context.Context,
	s *Service,
	base CallBase,
	tool, action string,
	p pathalg.RemotePath,
	defaultRisk security.RiskLevel,
	params map[string]string,
	preErr error,
	fn func(context.Context, ports.RemoteFSPort) (T, error),
) (T, error) {
	defer closeStream(base.OperationStream)
	hop, err := s.validateRemotePathOp(ctx, base, p)
	if err = cmp.Or(err, preErr); err != nil {
		return algebraic.Zero[T](), err
	}
	spec := authOpSpec{
		base:         base,
		targetHop:    hop,
		tool:         tool,
		action:       action,
		paths:        []pathalg.RemotePath{p},
		params:       params,
		defaultRisk:  defaultRisk,
		summary:      tool + " " + action + " " + p.String(),
		canonicalize: true,
	}
	return runAuthorizedRemoteFS[C](ctx, s, spec, func(opCtx context.Context, _ gate.Authorized[C], rfs ports.RemoteFSPort, _ *xfrcore.Emitter) (T, error) {
		return fn(opCtx, rfs)
	})
}
func buildGateRequest[C security.Capability](s *Service, spec authOpSpec, capKind security.CapabilityKind, nodeID string) (gate.GateRequest[C], error) {
	if spec.base.Privilege.IsActive() {
		params := make(map[string]string, len(spec.params)+6)
		maps.Copy(params, spec.params)
		xfrcore.AppendPrivilegeBindingParams(params, "", spec.base.Privilege)
		spec.params = params
	}
	pathStrs, recStrs := xfrcore.RemotePathsToStrings(spec.paths, spec.extraPaths), xfrcore.RemotePathsToStrings(spec.recursivePaths, spec.extraRecursivePaths)
	binding, err := buildOperationBinding(capKind, spec, nodeID, pathStrs, recStrs)
	if err != nil {
		return algebraic.Zero[gate.GateRequest[C]](), err
	}
	canonFn := spec.customCanon
	if canonFn == nil && spec.canonicalize && s.strictPaths() && (len(spec.paths) > 0 || len(spec.recursivePaths) > 0) {
		canonFn = func(c context.Context) (gate.CanonicalizeResult, error) {
			return s.canonicalizeRemoteTargets(c, capKind, spec, nodeID, spec.paths, spec.recursivePaths, spec.extraPaths)
		}
	}
	effRisk := security.EnforceMinRisk(spec.defaultRisk, spec.base.Risk)
	if spec.base.Privilege.IsActive() {
		effRisk = effRisk.Join(security.RiskDangerous)
	}
	return gate.NewGateRequest[C](gate.GateRequestSpec[C]{
		Binding:         binding,
		Risk:            effRisk,
		ScopeSummary:    spec.summary,
		Paths:           pathStrs,
		RecursivePaths:  recStrs,
		Canonicalize:    canonFn,
		Approver:        spec.base.Approver,
		OperationStream: spec.base.OperationStream,
	})
}
func buildOperationBinding(capKind security.CapabilityKind, spec authOpSpec, nodeID string, canonicalPaths, recursivePaths []string) (security.OperationBinding, error) {
	bSpec := security.OperationBindingSpec{
		Capability: capKind, Tool: spec.tool, Action: spec.action,
		CanonicalPaths: canonicalPaths, RecursivePaths: recursivePaths, Parameters: spec.params,
	}
	if spec.base.Plan.IsValid() {
		bound, err := plan.BindPlanTarget(spec.base.Plan, nodeID, bSpec)
		if err != nil {
			return algebraic.Zero[security.OperationBinding](), err
		}
		return security.NewOperationBinding(bound)
	}
	bSpec.NodeID = nodeID
	return security.NewOperationBinding(bSpec)
}
func (s *Service) emitDiagnostic(opID algebraic.Option[security.OperationID], sev events.Severity, code, msg string, attrs map[string]string) {
	if s.bus == nil || s.bus.IsClosed() {
		return
	}
	tid, e1 := security.ParseTraceID("transfer-service")
	meta, e2 := events.NewEventMeta(events.EventMetaSpec{TraceID: tid, OperationID: opID, OccurredAt: s.clock.Now().UTC().Round(0)})
	if ev, e3 := events.NewDiagnosticEvent(events.DiagnosticSpec{
		Meta:     meta,
		Scope:    events.DiagnosticScopeTransfer,
		Severity: sev,
		Code:     code,
		Message:  msg,
		Attrs:    attrs,
	}); cmp.Or(e1, e2, e3) == nil {
		_ = s.bus.Publish(ev)
	}
}
