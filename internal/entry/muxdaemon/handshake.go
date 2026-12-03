package muxdaemon

import (
	"context"
	"errors"
	"io"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// DetachedConfig 描述 muxdaemon.RunDetached 的完整运行参数。
type DetachedConfig struct {
	Config
	// Spec 为可选的预读取启动规格（若组合根已先调用 Transport.ReadSpec 初始化 Engine 则直接传入；
	// 当 Spec.Version == 0 时 RunDetached 自动调用 Transport.ReadSpec 读取）。
	Spec HandshakeSpec
	// Transport 为一次性握手通道（可为 nil，仅用于测试或无握手回执路径）。
	Transport HandshakeTransport
	// Detach 为可选跨平台终端脱离控制器（由 internal/host/sys.DetachSelf 实现）。
	Detach DetachController
	// ProcessPID 为当前守护进程 PID（由组合根传入，避免入口层导入 os 包）。
	ProcessPID uint32
	// ClassifyError 可选错误码分类回调，用于将前置失败映射为规范 error_code 写入失败回执。
	ClassifyError func(error) string
}

type detachedPreparedRun struct {
	cfg  Config
	plan muxStartPlan
	pol  option.EffectivePolicy
}

// RunDetached 执行跨进程脱离后台 muxdaemon 的完整生命周期（ADR-019 D1/C2）：
// 读取/校验非机密 HandshakeSpec -> 交互脱离前置准备 -> 启动 ControlMaster、策略转发与 CLI 转发/TUN
// （并在启用 PermitLocalCommand 时经 ExecuteLocalCommand.OnAuthorized 严守 gate 包裹 pool.WithLease）
// -> CompleteDetach 脱离控制终端与重定向空设备 -> 回传就绪 JSON 回执 -> 后台远端命令执行或常驻等待 -> LIFO 逆序清理。
func RunDetached(ctx context.Context, cfg DetachedConfig) error {
	if ctx == nil {
		return ErrNilContext
	}
	if cfg.Client == nil {
		return i18n.EF(ErrInvalidConfig, i18n.KeyMuxDaemonNilClient)
	}
	return runDetachedWithBackend(ctx, cfg, engineBackend{client: cfg.Client})
}

func runDetachedWithBackend(ctx context.Context, cfg DetachedConfig, backend daemonBackend) (retErr error) {
	if ctx == nil {
		return ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if backend == nil {
		return i18n.EF(ErrInvalidConfig, i18n.KeyMuxDaemonNilBackend)
	}
	trGuard := &handshakeTransportGuard{tr: cfg.Transport, classify: cfg.ClassifyError}
	defer trGuard.close()

	prep, err := prepareDetachedRun(ctx, cfg, backend)
	if err != nil {
		return trGuard.fail(ctx, err)
	}

	var (
		master           masterLease
		allForwards      []forwardLease
		masterSelfExited bool
	)
	defer func() {
		cleanErr := cleanupResources(ctx, prep.plan.shutTimeout, allForwards, master, masterSelfExited)
		retErr = errors.Join(retErr, cleanErr)
	}()

	if err := startDetachedResources(ctx, backend, prep.cfg, prep.plan, prep.pol, &master, &allForwards); err != nil {
		return trGuard.fail(ctx, err)
	}

	hasCmd, err := effectiveHasDetachedCommandWork(prep.cfg, prep.pol)
	if err != nil {
		return trGuard.fail(ctx, err)
	}

	completeDetachAndReady := newDetachAndReadyCallback(ctx, cfg, prep, trGuard, &master, &allForwards)
	if !hasCmd {
		if dErr := completeDetachAndReady(); dErr != nil {
			return trGuard.fail(ctx, dErr)
		}
	}
	if rErr := runPostDetachBody(ctx, backend, prep.cfg, prep.plan, prep.pol, master, allForwards, &masterSelfExited, completeDetachAndReady); rErr != nil {
		return trGuard.fail(ctx, rErr)
	}
	return nil
}

func newDetachAndReadyCallback(
	ctx context.Context,
	cfg DetachedConfig,
	prep detachedPreparedRun,
	trGuard *handshakeTransportGuard,
	master *masterLease,
	allForwards *[]forwardLease,
) func() error {
	var detachedOnce bool
	return func() error {
		if detachedOnce {
			return nil
		}
		detachedOnce = true
		if cfg.Detach != nil {
			if dErr := cfg.Detach.CompleteDetach(); dErr != nil {
				return i18n.WrapS(ErrDetachFailed, dErr, i18n.KeyMuxDaemonDetachFailed)
			}
		}
		ready := buildReadyInfo(prep.cfg.TargetSpec, *master, *allForwards)
		if sErr := trGuard.sendReady(ctx, buildReadyReceipt(ready, cfg.ProcessPID)); sErr != nil {
			return sErr
		}
		if cfg.OnReady != nil {
			cfg.OnReady(ready)
		}
		return nil
	}
}

type handshakeTransportGuard struct {
	tr       HandshakeTransport
	classify func(error) string
	closed   bool
}

func (g *handshakeTransportGuard) close() {
	if !g.closed && g.tr != nil {
		g.closed = true
		_ = g.tr.Close()
	}
}

func (g *handshakeTransportGuard) fail(ctx context.Context, err error) error {
	if !g.closed && g.tr != nil {
		g.closed = true
		code := ""
		if g.classify != nil {
			code = g.classify(err)
		}
		_ = WriteErrorReceipt(context.WithoutCancel(ctx), g.tr, code, err)
	}
	return err
}

func (g *handshakeTransportGuard) sendReady(ctx context.Context, receipt HandshakeReceipt) error {
	if g.tr == nil {
		return nil
	}
	if err := g.tr.WriteReceipt(ctx, receipt); err != nil {
		g.close()
		return i18n.WrapS(ErrHandshakeFailed, err, i18n.KeyMuxDaemonHandshakeFailed)
	}
	g.close()
	return nil
}

func prepareDetachedRun(ctx context.Context, cfg DetachedConfig, backend daemonBackend) (detachedPreparedRun, error) {
	spec, err := resolveHandshakeSpec(ctx, cfg)
	if err != nil {
		return detachedPreparedRun{}, err
	}
	if spec.InteractiveDetach && cfg.Detach != nil {
		if dErr := cfg.Detach.PrepareInteractiveDetach(); dErr != nil {
			return detachedPreparedRun{}, i18n.WrapS(ErrDetachFailed, dErr, i18n.KeyMuxDaemonDetachFailed)
		}
	}
	runCfg, err := mergeHandshakeSpecConfig(cfg.Config, spec)
	if err != nil {
		return detachedPreparedRun{}, err
	}
	plan, err := prepareStartPlan(runCfg)
	if err != nil {
		return detachedPreparedRun{}, err
	}
	pol, err := applyDaemonPolicyResolved(ctx, backend, runCfg, &plan)
	if err != nil {
		return detachedPreparedRun{}, err
	}
	return detachedPreparedRun{cfg: runCfg, plan: plan, pol: pol}, nil
}

func resolveHandshakeSpec(ctx context.Context, cfg DetachedConfig) (HandshakeSpec, error) {
	if cfg.Spec.Version != 0 {
		if err := cfg.Spec.Validate(); err != nil {
			return HandshakeSpec{}, err
		}
		return cfg.Spec, nil
	}
	if cfg.Transport == nil {
		return HandshakeSpec{}, i18n.EF(ErrHandshakeFailed, i18n.KeyMuxDaemonHandshakeDecode)
	}
	return cfg.Transport.ReadSpec(ctx)
}

func mergeHandshakeSpecConfig(base Config, spec HandshakeSpec) (Config, error) {
	out := base
	out.TargetSpec = strings.TrimSpace(spec.TargetSpec)
	out.CLIOptions = spec.CLIOptions
	out.Forwards = slices.Clone(spec.Forwards)
	out.CommandArgs = slices.Clone(spec.CommandArgs)
	out.Subsystem = strings.TrimSpace(spec.Subsystem)
	out.NoCommand = spec.NoCommand
	out.MasterOnly = spec.MasterOnly
	out.ExplicitForwardAgent = spec.ExplicitForwardAgent
	if strings.TrimSpace(spec.SocketPath) != "" {
		p, err := pathalg.ParseLocalSourcePath(strings.TrimSpace(spec.SocketPath))
		if err != nil {
			return Config{}, i18n.WrapS(ErrInvalidConfig, err, i18n.KeyMuxDaemonInvalidSocketPath)
		}
		out.SocketPath = algebraic.Some(p)
	}
	return out, nil
}

func startDetachedResources(
	ctx context.Context,
	backend daemonBackend,
	cfg Config,
	plan muxStartPlan,
	pol option.EffectivePolicy,
	masterOut *masterLease,
	forwardsOut *[]forwardLease,
) error {
	startupFn := func(authCtx context.Context) (string, error) {
		return executeDetachedStartup(authCtx, backend, cfg, plan, pol, masterOut, forwardsOut)
	}
	if _, err := effectiveHasDetachedCommandWork(cfg, pol); err != nil {
		return err
	}
	hasPolicyFwds, err := effectiveHasPolicyForwards(pol)
	if err != nil {
		return err
	}
	willStartMaster := !plan.skipMaster && (!pol.IsValid() || (pol.Control().IsEnabled() && pol.Control().EffectiveMaster() != option.ControlMasterNo))
	hasAnyForward := len(plan.forwards) > 0 || (!cfg.MasterOnly && hasPolicyFwds)

	// 若无自建/复用主控且无转发任务（即纯远端命令脱离执行），严禁在 SSH 鉴权前运行 LocalCommand。
	if !willStartMaster && !hasAnyForward {
		_, err := startupFn(ctx)
		return err
	}
	if !cfg.MasterOnly && pol.IsValid() && pol.PermitLocalCommand() && pol.LocalCommand().IsSome() {
		if lcBackend, ok := backend.(backendLocalCommand); ok {
			_, err := lcBackend.ExecuteLocalCommand(ctx, engine.LocalCommandRequest{
				RemoteCall:   plan.rc,
				ExplicitCLI:  true,
				Policy:       algebraic.Some(pol),
				OnAuthorized: startupFn,
			})
			return err
		}
	}
	_, err = startupFn(ctx)
	return err
}

func executeDetachedStartup(
	ctx context.Context,
	backend daemonBackend,
	cfg Config,
	plan muxStartPlan,
	pol option.EffectivePolicy,
	masterOut *masterLease,
	forwardsOut *[]forwardLease,
) (string, error) {
	master, err := startDetachedMaster(ctx, backend, cfg, plan)
	if err != nil {
		return "", err
	}
	*masterOut = master
	if cfg.MasterOnly {
		return "NONE", nil
	}
	hasPolicyFwds, err := effectiveHasPolicyForwards(pol)
	if err != nil {
		return "", err
	}
	var policyFailErr error
	if pfBackend, ok := backend.(backendPolicyForwards); ok && hasPolicyFwds {
		pRes, pErr := pfBackend.ActivatePolicyForwards(ctx, plan.rc, pol)
		if pErr != nil {
			return "", pErr
		}
		*forwardsOut = append(*forwardsOut, pRes.started...)
		policyFailErr = pRes.firstFailErr
	}
	cliFwds, fErr := startForwards(ctx, backend, plan.rc, plan.forwards, plan.bindOpts)
	*forwardsOut = append(*forwardsOut, cliFwds...)
	if fErr != nil {
		return "", fErr
	}
	// 无活跃主控且尝试激活的策略/CLI 转发全部失败时严禁视作已鉴权放行 LocalCommand 或返回 Ready: true 后台脱离。
	if master == nil && len(*forwardsOut) == 0 && policyFailErr != nil {
		return "", policyFailErr
	}
	return firstTUNLeaseDevice(*forwardsOut), nil
}

func startDetachedMaster(ctx context.Context, backend daemonBackend, cfg Config, plan muxStartPlan) (masterLease, error) {
	if plan.skipMaster {
		return nil, nil
	}
	var (
		master masterLease
		err    error
	)
	if optBackend, ok := backend.(backendMasterOptions); ok {
		master, err = optBackend.StartMasterWithOptions(ctx, engine.ControlMasterRequest{
			RemoteCall:           plan.rc,
			ExplicitForwardAgent: cfg.ExplicitForwardAgent,
			ForwardBindOptions:   plan.bindOpts,
		})
	} else {
		master, err = backend.StartMaster(ctx, plan.rc)
	}
	if err != nil && plan.allowFwdOnlyFB && errors.Is(err, engine.ErrControlMasterDisabled) {
		return nil, nil
	}
	return master, err
}

func runPostDetachBody(
	ctx context.Context,
	backend daemonBackend,
	cfg Config,
	plan muxStartPlan,
	pol option.EffectivePolicy,
	master masterLease,
	forwards []forwardLease,
	masterSelfExited *bool,
	completeDetach func() error,
) error {
	hasCmd, err := effectiveHasDetachedCommandWork(cfg, pol)
	if err != nil {
		return err
	}
	if hasCmd {
		return runPostDetachCommand(ctx, backend, cfg, plan, pol, master, forwards, masterSelfExited, completeDetach)
	}
	exited, wErr := waitForTermination(ctx, master, forwards)
	*masterSelfExited = exited
	return wErr
}

func runPostDetachCommand(
	ctx context.Context,
	backend daemonBackend,
	cfg Config,
	plan muxStartPlan,
	pol option.EffectivePolicy,
	master masterLease,
	forwards []forwardLease,
	masterSelfExited *bool,
	completeDetach func() error,
) error {
	ecBackend, ok := backend.(backendExplicitSession)
	if !ok {
		return engine.ErrUnsupported
	}
	polOpt := algebraic.None[option.EffectivePolicy]()
	if pol.IsValid() {
		polOpt = algebraic.Some(pol)
	}
	hasPolicyFwds, err := effectiveHasPolicyForwards(pol)
	if err != nil {
		return err
	}
	willStartMaster := !plan.skipMaster && (!pol.IsValid() || (pol.Control().IsEnabled() && pol.Control().EffectiveMaster() != option.ControlMasterNo))
	hasAnyForward := len(plan.forwards) > 0 || (!cfg.MasterOnly && hasPolicyFwds)
	runLocalCmdPostAuth := !willStartMaster && !hasAnyForward && pol.IsValid() && pol.PermitLocalCommand() && pol.LocalCommand().IsSome()

	_, runErr := ecBackend.RunExplicitSSHSession(ctx, engine.ExplicitSSHSessionRequest{
		ExplicitCLI:                 true,
		Target:                      plan.rc.Target,
		TargetSpec:                  plan.rc.TargetSpec,
		CLIOptions:                  plan.rc.CLIOptions,
		AllowDNSResolve:             true,
		AllowAdHocRules:             true,
		Policy:                      polOpt,
		Subsystem:                   cfg.Subsystem,
		CommandArgs:                 cfg.CommandArgs,
		RequestTTY:                  engine.RequestTTYNo,
		Stdin:                       nil,
		Stdout:                      io.Discard,
		Stderr:                      io.Discard,
		ExplicitForwardAgent:        cfg.ExplicitForwardAgent,
		ExecutePostAuthLocalCommand: runLocalCmdPostAuth,
		OnStarted:                   completeDetach,
	})
	if runErr != nil {
		return runErr
	}
	if master != nil && !master.ReusedExisting() && master.EffectivePersist().IsEnabled() {
		exited, wErr := waitForTermination(ctx, master, forwards)
		*masterSelfExited = exited
		return wErr
	}
	return nil
}

func firstTUNLeaseDevice(forwards []forwardLease) string {
	for _, fwd := range forwards {
		if fwd != nil && fwd.Spec().Direction() == engine.ForwardTUN && fwd.BoundAddr() != "" {
			return fwd.BoundAddr()
		}
	}
	return "NONE"
}

func buildReadyReceipt(ready ReadyInfo, processPID uint32) HandshakeReceipt {
	pid := ready.MasterPID
	if pid == 0 {
		pid = processPID
	}
	fwds := make([]HandshakeForwardReceipt, 0, len(ready.Forwards))
	for _, f := range ready.Forwards {
		fwds = append(fwds, HandshakeForwardReceipt{
			Direction:  f.Spec.Direction(),
			BindAddr:   f.BoundAddr,
			TargetAddr: f.Spec.TargetAddr(),
		})
	}
	return HandshakeReceipt{
		Version:        HandshakeVersion,
		Ready:          true,
		PID:            pid,
		SocketPath:     ready.SocketPath,
		ReusedExisting: ready.ReusedExisting,
		Forwards:       fwds,
	}
}
