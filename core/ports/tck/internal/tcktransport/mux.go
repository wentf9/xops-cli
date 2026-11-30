package tcktransport

// 本文件承载 MuxSocketPort 出站端口的 TCK 契约测试套件（INV-A3 / INV-C4）。

import (
	"context"
	"errors"
	"net"
	"testing"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck/internal/tckutil"
)

// MuxSocketFixture 描述 MuxSocketPort 契约测试夹具。
type MuxSocketFixture struct {
	// NewMux 返回待测多路复用套接字端口与用于 WithListener 的合法本机套接字路径（可含 OpenSSH ':'）。
	NewMux func(t *testing.T) (ports.MuxSocketPort, pathalg.LocalSourcePath)
	// ExistingSocket 指向活跃 ControlMaster 套接字路径（可选；提供时验证 Probe/Control/DialMux/OpenProxy）。
	ExistingSocket algebraic.Option[pathalg.LocalSourcePath]
	// NewUpstream 提供用于验证 Serve 服务端生命周期的活跃上游传输连接（可选）。
	NewUpstream func(t *testing.T) ports.TransportConn
	// NewForwarder 提供可选的 ForwarderPort 以配合 Serve 服务端验证（可选）。
	NewForwarder func(t *testing.T) ports.ForwarderPort
}

// RunMuxSocketSuite 验证 MuxSocketPort 的参数校验、统一 socketPath 作用域监听、Serve、OpenProxy 与精确身份 DialMux 契约（INV-A3 / INV-C4）。
func RunMuxSocketSuite(t *testing.T, fx MuxSocketFixture) {
	t.Helper()
	tckutil.RequireTrue(t, fx.NewMux != nil, "MuxSocketFixture.NewMux 不能为 nil")
	t.Run("ValidationAndScopedListener", func(t *testing.T) {
		defer tckutil.VerifyNoLeaks(t)
		ctx := context.Background()
		mux, listenPath := fx.NewMux(t)
		singlePlan, _ := tckutil.MustHopAndPlan(t)
		hop0, _ := singlePlan.HopAt(0)
		dig0, _ := singlePlan.HopDigestAt(0)
		verifyMuxGuards(t, ctx, mux, listenPath, dig0, hop0.Endpoint())
		var observedAddr string
		err := mux.WithListener(ctx, listenPath, func(ln net.Listener) error {
			tckutil.RequireTrue(t, ln != nil && ln.Addr() != nil, "WithListener 借出的 net.Listener 必须非 nil")
			observedAddr = ln.Addr().String()
			return nil
		})
		tckutil.RequireNoErr(t, err, "WithListener")
		tckutil.RequireTrue(t, observedAddr != "", "监听地址不能为空")
		if sockPath, ok := fx.ExistingSocket.Get(); ok {
			verifyExistingMuxControl(t, ctx, mux, sockPath, dig0, hop0.Endpoint())
		}
		if fx.NewUpstream != nil {
			var fwd ports.ForwarderPort
			if fx.NewForwarder != nil {
				fwd = fx.NewForwarder(t)
			}
			verifyMuxServeLifecycle(t, ctx, mux, listenPath, fx.NewUpstream(t), fwd)
		}
	})
}

// verifyMuxGuards 验证 MuxSocketPort 全部方法对 nil ctx、零值路径/请求/摘要/端点与 nil 回调的拒绝契约。
func verifyMuxGuards(t *testing.T, ctx context.Context, mux ports.MuxSocketPort, listenPath pathalg.LocalSourcePath, dig plan.HopDigest, ep netaddr.Endpoint) {
	t.Helper()
	var nilCtx context.Context
	var zeroSrc pathalg.LocalSourcePath
	var zeroReq ports.MuxControlRequest
	var zeroDig plan.HopDigest
	var zeroEP netaddr.Endpoint
	_, err := mux.Probe(nilCtx, zeroSrc)
	tckutil.RequireErrIs(t, err, ports.ErrNilContext, "Probe(nil ctx)")
	_, err = mux.Probe(ctx, zeroSrc)
	tckutil.RequireErr(t, err, "Probe(zero path)")
	_, err = mux.Control(nilCtx, zeroReq)
	tckutil.RequireErrIs(t, err, ports.ErrNilContext, "Control(nil ctx)")
	_, err = mux.Control(ctx, zeroReq)
	tckutil.RequireErr(t, err, "Control(zero req)")
	_, err = mux.DialMux(nilCtx, listenPath, dig, ep)
	tckutil.RequireErrIs(t, err, ports.ErrNilContext, "DialMux(nil ctx)")
	_, err = mux.DialMux(ctx, zeroSrc, dig, ep)
	tckutil.RequireErr(t, err, "DialMux(zero path)")
	_, err = mux.DialMux(ctx, listenPath, zeroDig, ep)
	tckutil.RequireErr(t, err, "DialMux(zero hopDigest)")
	_, err = mux.DialMux(ctx, listenPath, dig, zeroEP)
	tckutil.RequireErr(t, err, "DialMux(zero endpoint)")
	_, err = mux.OpenProxy(nilCtx, listenPath)
	tckutil.RequireErrIs(t, err, ports.ErrNilContext, "OpenProxy(nil ctx)")
	_, err = mux.OpenProxy(ctx, zeroSrc)
	tckutil.RequireErr(t, err, "OpenProxy(zero path)")
	tckutil.RequireErrIs(t, mux.Serve(nilCtx, nil, nil, nil), ports.ErrNilContext, "Serve(nil ctx)")
	tckutil.RequireErr(t, mux.Serve(ctx, nil, nil, nil), "Serve(nil ln/upstream)")
	tckutil.RequireErrIs(t, mux.WithListener(nilCtx, listenPath, func(net.Listener) error { return nil }), ports.ErrNilContext, "WithListener(nil ctx)")
	tckutil.RequireErrIs(t, mux.WithListener(ctx, listenPath, nil), ports.ErrNilCallback, "WithListener(nil fn)")
	tckutil.RequireErr(t, mux.WithListener(ctx, zeroSrc, func(net.Listener) error { return nil }), "WithListener(zero path)")
}

// verifyExistingMuxControl 验证活跃 ControlMaster 套接字的 Probe/Control/DialMux/OpenProxy 精确身份契约。
func verifyExistingMuxControl(t *testing.T, ctx context.Context, mux ports.MuxSocketPort, sockPath pathalg.LocalSourcePath, dig plan.HopDigest, ep netaddr.Endpoint) {
	t.Helper()
	resp, err := mux.Probe(ctx, sockPath)
	tckutil.RequireNoErr(t, err, "Probe(existing)")
	tckutil.RequireTrue(t, resp.IsValid(), "Probe 响应必须有效")
	req, err := ports.NewMuxControlRequest(ports.MuxActionCheck, sockPath, algebraic.None[ports.ForwardSpec]())
	tckutil.RequireNoErr(t, err, "NewMuxControlRequest(check)")
	cResp, err := mux.Control(ctx, req)
	tckutil.RequireNoErr(t, err, "Control(check)")
	tckutil.RequireTrue(t, cResp.IsValid(), "Control(check) 响应必须有效")
	if conn, dErr := mux.DialMux(ctx, sockPath, dig, ep); !errors.Is(dErr, ports.ErrUnsupported) {
		tckutil.RequireNoErr(t, dErr, "DialMux(existing)")
		tckutil.RequireTrue(t, conn != nil && conn.IsAlive() && conn.HopDigest().Equal(dig) && conn.Endpoint().Equal(ep), "DialMux 返回连接须绑定精确 (hopDigest, endpoint)")
		tckutil.RequireNoErr(t, conn.Close(), "DialMux.Close")
	}
	if pConn, pErr := mux.OpenProxy(ctx, sockPath); !errors.Is(pErr, ports.ErrUnsupported) {
		tckutil.RequireNoErr(t, pErr, "OpenProxy(existing)")
		tckutil.RequireTrue(t, pConn != nil, "OpenProxy 须返回非 nil net.Conn")
		tckutil.RequireNoErr(t, pConn.Close(), "OpenProxy.Close")
	}
	verifyMuxOptionalExtensions(t, ctx, mux, sockPath, dig, ep)
}

// verifyMuxServeLifecycle 验证 Serve 服务端在作用域监听内并发探活与经 exit 控制请求优雅退出的生命周期契约。
func verifyMuxServeLifecycle(t *testing.T, ctx context.Context, mux ports.MuxSocketPort, listenPath pathalg.LocalSourcePath, up ports.TransportConn, fwd ports.ForwarderPort) {
	t.Helper()
	serveCtx, cancelServe := context.WithCancel(ctx)
	defer cancelServe()
	ready := make(chan struct{})
	exitReq, err := ports.NewMuxControlRequest(ports.MuxActionExit, listenPath, algebraic.None[ports.ForwardSpec]())
	tckutil.RequireNoErr(t, err, "NewMuxControlRequest(exit)")
	err = conc.RunWait(serveCtx, func(rCtx context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(c context.Context) error {
			return mux.WithListener(c, listenPath, func(ln net.Listener) error {
				close(ready)
				sErr := mux.Serve(c, ln, up, fwd)
				if errors.Is(sErr, ports.ErrUnsupported) {
					cancelServe()
					return nil
				}
				return sErr
			})
		}); gErr != nil {
			return gErr
		}
		return n.Go(func(c context.Context) error {
			return probeAndExitMuxServer(c, ready, cancelServe, mux, listenPath, exitReq)
		})
	})
	tckutil.RequireNoErr(t, err, "MuxSocketPort.Serve 并发探活与优雅退出")
}

// probeAndExitMuxServer 等待服务端就绪后探活并发送 exit 控制请求，失败时取消服务端上下文。
func probeAndExitMuxServer(c context.Context, ready <-chan struct{}, cancel context.CancelFunc, mux ports.MuxSocketPort, listenPath pathalg.LocalSourcePath, exitReq ports.MuxControlRequest) error {
	select {
	case <-ready:
	case <-c.Done():
		return nil
	}
	pResp, pErr := mux.Probe(c, listenPath)
	if pErr != nil || !pResp.IsValid() || !pResp.Alive() {
		cancel()
		if pErr != nil {
			return pErr
		}
		return ports.ErrMuxUnavailable
	}
	_, eErr := mux.Control(c, exitReq)
	if eErr != nil {
		cancel()
	}
	return eErr
}

// verifyMuxOptionalExtensions 验证 conn-info/channels 控制请求构造与可选 MuxInspectPort 查询契约。
func verifyMuxOptionalExtensions(t *testing.T, ctx context.Context, mux ports.MuxSocketPort, sockPath pathalg.LocalSourcePath, _ plan.HopDigest, _ netaddr.Endpoint) {
	t.Helper()
	fwd, err := ports.NewForwardSpec(ports.ForwardLocal, "127.0.0.1:8080", "10.0.0.1:80")
	tckutil.RequireNoErr(t, err, "NewForwardSpec")
	for _, act := range []ports.MuxControlAction{ports.MuxActionConnInfo, ports.MuxActionChannels} {
		req, rErr := ports.NewMuxControlRequest(act, sockPath, algebraic.None[ports.ForwardSpec]())
		tckutil.RequireNoErr(t, rErr, "NewMuxControlRequest("+act.String()+")")
		tckutil.RequireTrue(t, req.IsValid() && req.Action() == act, "MuxControlRequest 动作须匹配")
		_, badErr := ports.NewMuxControlRequest(act, sockPath, algebraic.Some(fwd))
		tckutil.RequireErr(t, badErr, act.String()+" 携带 ForwardSpec 必须拒绝")
	}
	var nilCtx context.Context
	var zeroPath pathalg.LocalSourcePath
	_, err = ports.QueryMuxConnInfo(nilCtx, mux, sockPath)
	tckutil.RequireErrIs(t, err, ports.ErrNilContext, "QueryMuxConnInfo(nil ctx)")
	_, err = ports.QueryMuxConnInfo(ctx, nil, sockPath)
	tckutil.RequireErrIs(t, err, ports.ErrInvalidArgument, "QueryMuxConnInfo(nil mux)")
	_, err = ports.QueryMuxChannels(nilCtx, mux, sockPath)
	tckutil.RequireErrIs(t, err, ports.ErrNilContext, "QueryMuxChannels(nil ctx)")
	_, err = ports.QueryMuxChannels(ctx, nil, sockPath)
	tckutil.RequireErrIs(t, err, ports.ErrInvalidArgument, "QueryMuxChannels(nil mux)")
	if _, ok := mux.(ports.MuxInspectPort); ok {
		_, err = ports.QueryMuxConnInfo(ctx, mux, zeroPath)
		tckutil.RequireErr(t, err, "QueryMuxConnInfo(zero path)")
		_, err = ports.QueryMuxChannels(ctx, mux, zeroPath)
		tckutil.RequireErr(t, err, "QueryMuxChannels(zero path)")
		if info, iErr := ports.QueryMuxConnInfo(ctx, mux, sockPath); !errors.Is(iErr, ports.ErrUnsupported) {
			tckutil.RequireNoErr(t, iErr, "QueryMuxConnInfo(existing)")
			tckutil.RequireTrue(t, info.IsValid(), "MuxConnInfo 必须有效")
		}
		if ch, cErr := ports.QueryMuxChannels(ctx, mux, sockPath); !errors.Is(cErr, ports.ErrUnsupported) {
			tckutil.RequireNoErr(t, cErr, "QueryMuxChannels(existing)")
			tckutil.RequireTrue(t, ch.IsValid(), "ActiveChannelSnapshot 必须有效")
		}
	}
}
