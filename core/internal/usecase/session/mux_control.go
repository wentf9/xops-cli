package session

import (
	"context"
	"io"
	"net"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessapi"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessplan"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessrt"
	"github.com/wentf9/xops-cli/core/ports"
)

// MuxRequest / MuxControlRequest 重导出 ControlMaster 探测、透传与控制面强类型请求。
type (
	MuxRequest        = sessapi.MuxRequest
	MuxControlRequest = sessapi.MuxControlRequest
)

// ProbeMux 经 CapInspect 门控探测指定 ControlMaster 套接字存活状态与主进程 PID。
func (s *Service) ProbeMux(ctx context.Context, req MuxRequest) (ports.MuxControlResponse, error) {
	defer sessplan.CloseStream(req.OperationStream)
	return runMuxControl[security.CapInspect](ctx, s, req, "mux_probe", security.RiskSafe, nil, func(authCtx context.Context, sockPath pathalg.LocalSourcePath) (ports.MuxControlResponse, error) {
		return s.cfg.MuxSocket.Probe(authCtx, sockPath)
	})
}

// QueryMuxConnInfo 经 CapInspect（RiskSafe）门控查询活跃 ControlMaster 的只读连接元信息快照（-O conninfo / xops mux info），
// 对不支持扩展协议的旧版或原生 OpenSSH Master 原样透传 ports.ErrUnsupported（ADR-019 D2）。
func (s *Service) QueryMuxConnInfo(ctx context.Context, req MuxRequest) (ports.MuxConnInfo, error) {
	defer sessplan.CloseStream(req.OperationStream)
	var out ports.MuxConnInfo
	extra := map[string]string{"action": ports.MuxActionConnInfo.String()}
	err := runMuxAuthorized[security.CapInspect](ctx, s, req, "mux_conninfo", security.RiskSafe, extra, func(authCtx context.Context, _ plan.HopSpec, _ string, sockPath pathalg.LocalSourcePath, _ option.ControlMasterMode) error {
		info, qErr := ports.QueryMuxConnInfo(authCtx, s.cfg.MuxSocket, sockPath)
		if qErr != nil {
			return qErr
		}
		out = info
		return nil
	})
	if err != nil {
		return sessplan.ZeroVal[ports.MuxConnInfo](), err
	}
	return out, nil
}

// QueryMuxChannels 经 CapInspect（RiskSafe）门控查询活跃 ControlMaster 的活跃会话与转发快照（-O channels / xops mux channels），
// 对不支持扩展协议的旧版或原生 OpenSSH Master 原样透传 ports.ErrUnsupported（ADR-019 D2）。
func (s *Service) QueryMuxChannels(ctx context.Context, req MuxRequest) (ports.ActiveChannelSnapshot, error) {
	defer sessplan.CloseStream(req.OperationStream)
	var out ports.ActiveChannelSnapshot
	extra := map[string]string{"action": ports.MuxActionChannels.String()}
	err := runMuxAuthorized[security.CapInspect](ctx, s, req, "mux_channels", security.RiskSafe, extra, func(authCtx context.Context, _ plan.HopSpec, _ string, sockPath pathalg.LocalSourcePath, _ option.ControlMasterMode) error {
		snap, qErr := ports.QueryMuxChannels(authCtx, s.cfg.MuxSocket, sockPath)
		if qErr != nil {
			return qErr
		}
		out = snap
		return nil
	})
	if err != nil {
		return sessplan.ZeroVal[ports.ActiveChannelSnapshot](), err
	}
	return out, nil
}

// ControlMux 向活跃 ControlMaster 发送 -O 控制命令（check/conninfo/channels/forward/cancel/exit/stop）：
//   - check/conninfo/channels 走 CapInspect（RiskSafe），conninfo/channels 经 MuxInspectPort 透传 ErrUnsupported；
//   - 单条或批量 forward/cancel 将全部规格按确定性顺序纳入单份 CapTunnel 聚合审批信封，
//     批量模式对每条提交及 ExitOnForwardFailure 触发的 LIFO 回滚独立经 auth.WithSubAudit 记录逐条审计（ADR-019 D2）。
func (s *Service) ControlMux(ctx context.Context, req MuxControlRequest) (ports.MuxControlResponse, error) {
	defer sessplan.CloseStream(req.Target.OperationStream)
	if err := s.validateServiceAndCtx(ctx); err != nil {
		return sessplan.ZeroVal[ports.MuxControlResponse](), err
	}
	switch req.Action {
	case ports.MuxActionProxy:
		return sessplan.ZeroVal[ports.MuxControlResponse](), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonNotSupported, domi18n.Str("feature", "MuxActionProxy"))
	case ports.MuxActionConnInfo:
		return s.controlMuxConnInfo(ctx, req)
	case ports.MuxActionChannels:
		return s.controlMuxChannels(ctx, req)
	case ports.MuxActionForward, ports.MuxActionCancel:
		return s.controlMuxForwards(ctx, req)
	default:
		return s.controlMuxSimple(ctx, req)
	}
}

func (s *Service) controlMuxConnInfo(ctx context.Context, req MuxControlRequest) (ports.MuxControlResponse, error) {
	if _, err := sessplan.NormalizeMuxForwards(req.Action, req.Forward, req.Forwards); err != nil {
		return sessplan.ZeroVal[ports.MuxControlResponse](), err
	}
	extra := map[string]string{"action": req.Action.String()}
	return runMuxControl[security.CapInspect](ctx, s, req.Target, "mux_conninfo", security.RiskSafe, extra, func(authCtx context.Context, sockPath pathalg.LocalSourcePath) (ports.MuxControlResponse, error) {
		info, err := ports.QueryMuxConnInfo(authCtx, s.cfg.MuxSocket, sockPath)
		if err != nil {
			return sessplan.ZeroVal[ports.MuxControlResponse](), err
		}
		return ports.NewMuxControlResponse(true, info.MasterPID(), sessplan.FormatMuxConnInfoDetail(info))
	})
}

func (s *Service) controlMuxChannels(ctx context.Context, req MuxControlRequest) (ports.MuxControlResponse, error) {
	if _, err := sessplan.NormalizeMuxForwards(req.Action, req.Forward, req.Forwards); err != nil {
		return sessplan.ZeroVal[ports.MuxControlResponse](), err
	}
	extra := map[string]string{"action": req.Action.String()}
	return runMuxControl[security.CapInspect](ctx, s, req.Target, "mux_channels", security.RiskSafe, extra, func(authCtx context.Context, sockPath pathalg.LocalSourcePath) (ports.MuxControlResponse, error) {
		snap, err := ports.QueryMuxChannels(authCtx, s.cfg.MuxSocket, sockPath)
		if err != nil {
			return sessplan.ZeroVal[ports.MuxControlResponse](), err
		}
		return ports.NewMuxControlResponse(true, 0, sessplan.FormatMuxChannelsDetail(snap))
	})
}

func (s *Service) controlMuxSimple(ctx context.Context, req MuxControlRequest) (ports.MuxControlResponse, error) {
	if _, err := sessplan.NormalizeMuxForwards(req.Action, req.Forward, req.Forwards); err != nil {
		return sessplan.ZeroVal[ports.MuxControlResponse](), err
	}
	extra := map[string]string{"action": req.Action.String()}
	call := func(authCtx context.Context, sockPath pathalg.LocalSourcePath) (ports.MuxControlResponse, error) {
		muxReq, err := ports.NewMuxControlRequest(req.Action, sockPath, algebraic.None[ports.ForwardSpec]())
		if err != nil {
			return sessplan.ZeroVal[ports.MuxControlResponse](), domi18n.WrapSentinel(ErrInvalidRequest, err)
		}
		return s.cfg.MuxSocket.Control(authCtx, muxReq)
	}
	if req.Action == ports.MuxActionCheck {
		return runMuxControl[security.CapInspect](ctx, s, req.Target, "mux_check", security.RiskSafe, extra, call)
	}
	return runMuxControl[security.CapTunnel](ctx, s, req.Target, "mux_"+req.Action.String(), security.RiskModerate, extra, call)
}

func (s *Service) controlMuxForwards(ctx context.Context, req MuxControlRequest) (ports.MuxControlResponse, error) {
	specs, err := sessplan.NormalizeMuxForwards(req.Action, req.Forward, req.Forwards)
	if err != nil {
		return sessplan.ZeroVal[ports.MuxControlResponse](), err
	}
	extra, defaultRisk := sessplan.BuildBatchMuxForwardGateParams(req.Action, specs, req.ExitOnForwardFailure)
	if len(specs) == 1 {
		spec := specs[0]
		return runMuxControl[security.CapTunnel](ctx, s, req.Target, "mux_"+req.Action.String(), defaultRisk, extra, func(authCtx context.Context, sockPath pathalg.LocalSourcePath) (ports.MuxControlResponse, error) {
			muxReq, rErr := ports.NewMuxControlRequest(req.Action, sockPath, algebraic.Some(spec))
			if rErr != nil {
				return sessplan.ZeroVal[ports.MuxControlResponse](), domi18n.WrapSentinel(ErrInvalidRequest, rErr)
			}
			return s.cfg.MuxSocket.Control(authCtx, muxReq)
		})
	}
	return s.runBatchMuxForwards(ctx, req, specs, extra, defaultRisk)
}

// WithMuxProxy 以同步作用域闭包打开 ControlMaster `-O proxy`（MuxActionProxy）双向透传连接，
// 退出回调时无条件关闭底层 net.Conn，确保零命令式泄漏。
//
//xops:syncclosure
//xops:borrowed
func (s *Service) WithMuxProxy(ctx context.Context, req MuxRequest, fn func(ctx context.Context, conn net.Conn) error) error {
	defer sessplan.CloseStream(req.OperationStream)
	if err := s.validateServiceAndCtx(ctx); err != nil {
		return err
	}
	if fn == nil {
		return ports.ErrNilCallback
	}
	return s.openMuxProxyScope(ctx, req, func(authCtx context.Context, conn net.Conn) error { return fn(authCtx, conn) })
}

// RunMuxProxy 打开 `-O proxy` 连接并在 conc.RunScoped 监督下完成可关闭 stdin 与 stdout 的双向中继；
// 在 Nursery 作用域内监听 wCtx 同步中止，确保 stdin 真实读错、远端先达 EOF、背压写阻塞或 ctx 取消
// 均即时关闭 conn 与 stdin 并忠实传播非关闭故障与取消错误（0 死锁、0 goleak，适配真实 *os.File 的 fs.ErrClosed）。
func (s *Service) RunMuxProxy(ctx context.Context, req MuxRequest, stdin io.ReadCloser, stdout io.Writer) error {
	defer sessplan.CloseStream(req.OperationStream)
	return s.openMuxProxyScope(ctx, req, func(pCtx context.Context, conn net.Conn) error {
		return sessrt.RunMuxProxyLoop(pCtx, conn, stdin, stdout)
	})
}

//xops:syncclosure
func (s *Service) openMuxProxyScope(ctx context.Context, req MuxRequest, run func(ctx context.Context, conn net.Conn) error) error {
	return runMuxAuthorized[security.CapTunnel](ctx, s, req, "mux_proxy", security.RiskModerate, nil, func(authCtx context.Context, _ plan.HopSpec, _ string, sockPath pathalg.LocalSourcePath, _ option.ControlMasterMode) error {
		conn, err := s.cfg.MuxSocket.OpenProxy(authCtx, sockPath)
		if err != nil || conn == nil {
			return sessplan.FirstNonNilErr(err, ErrMuxMasterUnavailable)
		}
		defer func() { _ = conn.Close() }()
		return run(authCtx, conn)
	})
}
