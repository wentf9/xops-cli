package session

import (
	"cmp"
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

type (
	MuxRequest        = sessapi.MuxRequest
	MuxControlRequest = sessapi.MuxControlRequest
)

func (s *Service) ProbeMux(ctx context.Context, req MuxRequest) (ports.MuxControlResponse, error) {
	defer sessplan.CloseStream(req.OperationStream)
	return runMuxControl[security.CapInspect](ctx, s, req, "mux_probe", security.RiskSafe, nil, func(authCtx context.Context, sockPath pathalg.LocalSourcePath) (ports.MuxControlResponse, error) {
		return s.cfg.MuxSocket.Probe(authCtx, sockPath)
	})
}

func (s *Service) QueryMuxConnInfo(ctx context.Context, req MuxRequest) (ports.MuxConnInfo, error) {
	defer sessplan.CloseStream(req.OperationStream)
	var out ports.MuxConnInfo
	extra := map[string]string{"action": ports.MuxActionConnInfo.String()}
	err := runMuxAuthorized[security.CapInspect](ctx, s, req, "mux_conninfo", security.RiskSafe, extra, func(
		authCtx context.Context,
		_ plan.HopSpec,
		_ string,
		sockPath pathalg.LocalSourcePath,
		_ option.ControlMasterMode,
	) error {
		info, qErr := ports.QueryMuxConnInfo(authCtx, s.cfg.MuxSocket, sockPath)
		if qErr != nil {
			return qErr
		}
		out = info
		return nil
	})
	if err != nil {
		return algebraic.Zero[ports.MuxConnInfo](), err
	}
	return out, nil
}

func (s *Service) QueryMuxChannels(ctx context.Context, req MuxRequest) (ports.ActiveChannelSnapshot, error) {
	defer sessplan.CloseStream(req.OperationStream)
	var out ports.ActiveChannelSnapshot
	extra := map[string]string{"action": ports.MuxActionChannels.String()}
	err := runMuxAuthorized[security.CapInspect](ctx, s, req, "mux_channels", security.RiskSafe, extra, func(
		authCtx context.Context,
		_ plan.HopSpec,
		_ string,
		sockPath pathalg.LocalSourcePath,
		_ option.ControlMasterMode,
	) error {
		snap, qErr := ports.QueryMuxChannels(authCtx, s.cfg.MuxSocket, sockPath)
		if qErr != nil {
			return qErr
		}
		out = snap
		return nil
	})
	if err != nil {
		return algebraic.Zero[ports.ActiveChannelSnapshot](), err
	}
	return out, nil
}

func (s *Service) ControlMux(ctx context.Context, req MuxControlRequest) (ports.MuxControlResponse, error) {
	defer sessplan.CloseStream(req.Target.OperationStream)
	if err := s.validateServiceAndCtx(ctx); err != nil {
		return algebraic.Zero[ports.MuxControlResponse](), err
	}
	switch req.Action {
	case ports.MuxActionProxy:
		return algebraic.Zero[ports.MuxControlResponse](), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonNotSupported, domi18n.Str("feature", "MuxActionProxy"))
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
		return algebraic.Zero[ports.MuxControlResponse](), err
	}
	extra := map[string]string{"action": req.Action.String()}
	return runMuxControl[security.CapInspect](ctx, s, req.Target, "mux_conninfo", security.RiskSafe, extra, func(
		authCtx context.Context,
		sockPath pathalg.LocalSourcePath,
	) (ports.MuxControlResponse, error) {
		info, err := ports.QueryMuxConnInfo(authCtx, s.cfg.MuxSocket, sockPath)
		if err != nil {
			return algebraic.Zero[ports.MuxControlResponse](), err
		}
		return ports.NewMuxControlResponse(true, info.MasterPID(), sessplan.FormatMuxConnInfoDetail(info))
	})
}

func (s *Service) controlMuxChannels(ctx context.Context, req MuxControlRequest) (ports.MuxControlResponse, error) {
	if _, err := sessplan.NormalizeMuxForwards(req.Action, req.Forward, req.Forwards); err != nil {
		return algebraic.Zero[ports.MuxControlResponse](), err
	}
	extra := map[string]string{"action": req.Action.String()}
	return runMuxControl[security.CapInspect](ctx, s, req.Target, "mux_channels", security.RiskSafe, extra, func(
		authCtx context.Context,
		sockPath pathalg.LocalSourcePath,
	) (ports.MuxControlResponse, error) {
		snap, err := ports.QueryMuxChannels(authCtx, s.cfg.MuxSocket, sockPath)
		if err != nil {
			return algebraic.Zero[ports.MuxControlResponse](), err
		}
		return ports.NewMuxControlResponse(true, 0, sessplan.FormatMuxChannelsDetail(snap))
	})
}

func (s *Service) controlMuxSimple(ctx context.Context, req MuxControlRequest) (ports.MuxControlResponse, error) {
	if _, err := sessplan.NormalizeMuxForwards(req.Action, req.Forward, req.Forwards); err != nil {
		return algebraic.Zero[ports.MuxControlResponse](), err
	}
	extra := map[string]string{"action": req.Action.String()}
	call := func(authCtx context.Context, sockPath pathalg.LocalSourcePath) (ports.MuxControlResponse, error) {
		muxReq, err := ports.NewMuxControlRequest(req.Action, sockPath, algebraic.None[ports.ForwardSpec]())
		if err != nil {
			return algebraic.Zero[ports.MuxControlResponse](), domi18n.WrapSentinel(ErrInvalidRequest, err)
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
		return algebraic.Zero[ports.MuxControlResponse](), err
	}
	extra, defaultRisk := sessplan.BuildBatchMuxForwardGateParams(req.Action, specs, req.ExitOnForwardFailure)
	if len(specs) == 1 {
		spec := specs[0]
		return runMuxControl[security.CapTunnel](ctx, s, req.Target, "mux_"+req.Action.String(), defaultRisk, extra, func(
			authCtx context.Context,
			sockPath pathalg.LocalSourcePath,
		) (ports.MuxControlResponse, error) {
			muxReq, rErr := ports.NewMuxControlRequest(req.Action, sockPath, algebraic.Some(spec))
			if rErr != nil {
				return algebraic.Zero[ports.MuxControlResponse](), domi18n.WrapSentinel(ErrInvalidRequest, rErr)
			}
			return s.cfg.MuxSocket.Control(authCtx, muxReq)
		})
	}
	return s.runBatchMuxForwards(ctx, req, specs, extra, defaultRisk)
}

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

func (s *Service) RunMuxProxy(ctx context.Context, req MuxRequest, stdin io.ReadCloser, stdout io.Writer) error {
	defer sessplan.CloseStream(req.OperationStream)
	return s.openMuxProxyScope(ctx, req, func(pCtx context.Context, conn net.Conn) error {
		return sessrt.RunMuxProxyLoop(pCtx, conn, stdin, stdout)
	})
}

//xops:syncclosure
func (s *Service) openMuxProxyScope(ctx context.Context, req MuxRequest, run func(ctx context.Context, conn net.Conn) error) error {
	return runMuxAuthorized[security.CapTunnel](ctx, s, req, "mux_proxy", security.RiskModerate, nil, func(
		authCtx context.Context,
		_ plan.HopSpec,
		_ string,
		sockPath pathalg.LocalSourcePath,
		_ option.ControlMasterMode,
	) error {
		conn, err := s.cfg.MuxSocket.OpenProxy(authCtx, sockPath)
		if err != nil || conn == nil {
			return cmp.Or(err, ErrMuxMasterUnavailable)
		}
		defer func() { _ = conn.Close() }()
		return run(authCtx, conn)
	})
}
