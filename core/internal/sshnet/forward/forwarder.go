package forward

import (
	"context"
	"fmt"
	"io"
	"net"

	"github.com/wentf9/xops-cli/core/conc"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	diagScopeForward = "forward"
	diagScopeTUN     = "forward.tun"
)

type aliveChecker interface{ IsAlive() bool }

// StartForward 按 opts 校验规格与安全绑定边界，启动受管长生命周期隧道转发并返回 ports.ForwardHandle。
// 参数 ctx 仅约束本次同步建链/绑定阶段，返回后 Handle 独立运行，并随上游 transport 断连或 Close() 收敛退出；
// 零值或无效 opts 立即 fail-closed 返回 ports.ErrInvalidArgument。
func (f *Forwarder) StartForward(ctx context.Context, transport ports.TunnelTransport, spec ports.ForwardSpec, opts ports.ForwardBindOptions) (ports.ForwardHandle, error) {
	if ctx == nil {
		return nil, ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if f == nil || !f.valid {
		return nil, ports.ErrClosed
	}
	if transport == nil || !spec.IsValid() {
		return nil, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "forward_spec"))
	}
	if !opts.IsValid() {
		return nil, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "forward_bind_options"))
	}
	if ac, ok := transport.(aliveChecker); ok && !ac.IsAlive() {
		return nil, ports.ErrClosed
	}
	eff, err := f.resolveEffectiveOptions(opts)
	if err != nil {
		return nil, err
	}
	switch spec.Direction() {
	case ports.ForwardLocal:
		return f.startLocalForward(ctx, transport, spec, eff)
	case ports.ForwardRemote:
		return f.startRemoteForward(ctx, transport, spec, eff)
	case ports.ForwardDynamic:
		return f.startDynamicForward(ctx, transport, spec, eff)
	case ports.ForwardTUN:
		return f.startTUNForward(ctx, transport, spec)
	default:
		return nil, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyForwardDirUnsupported, domi18n.Str("direction", spec.Direction().String()))
	}
}

func (f *Forwarder) startLocalForward(ctx context.Context, transport ports.TunnelTransport, spec ports.ForwardSpec, eff effectiveForwardOptions) (*Handle, error) {
	remoteDial, err := buildRemoteTargetDialer(transport, spec)
	if err != nil {
		return nil, err
	}
	handleConn := func(cCtx context.Context, c net.Conn) error {
		return relayAcceptedToDial(cCtx, c, remoteDial)
	}
	if spec.BindKind() == ports.ForwardEndpointUnix {
		return f.startLocalUnixListener(ctx, transport, spec, eff, diagScopeForward, handleConn)
	}
	ln, err := f.listenLocalTCP(ctx, spec.BindAddr(), eff.gatewayPorts, domi18n.KeyForwardListenTCPFailed)
	if err != nil {
		return nil, err
	}
	return f.startListenerHandle(ctx, transport, spec, ln, nil, diagScopeForward, handleConn)
}

func (f *Forwarder) listenLocalTCP(ctx context.Context, bindAddr string, mode option.GatewayPortsMode, errID domi18n.MessageID) (net.Listener, error) {
	listenAddr, requireLoopback, err := validateLocalTCPBindWithMode(bindAddr, mode)
	if err != nil {
		return nil, err
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", listenAddr)
	if err != nil {
		return nil, domi18n.WrapS(ports.ErrDialFailed, err, errID, domi18n.BoundStr("addr", listenAddr))
	}
	if requireLoopback {
		if err := verifyBoundLoopback(ln); err != nil {
			_ = ln.Close()
			return nil, err
		}
	}
	return ln, nil
}

// startLocalUnixListener 经 core/osfs.WithSocketSlot 绑定受控本地 AF_UNIX 监听槽位并驱动连接处理，
// 供本地 -L Unix StreamLocal 与 -D /unix.sock 本地 SOCKS5 共同复用（含掩码、过期清理与对端凭证校验）。
func (f *Forwarder) startLocalUnixListener(
	ctx context.Context,
	transport ports.TunnelTransport,
	spec ports.ForwardSpec,
	eff effectiveForwardOptions,
	scope string,
	handleConn connHandlerFunc,
) (*Handle, error) {
	sockPath, err := osfs.ValidateControlSocketPath(spec.BindAddr())
	if err != nil {
		return nil, domi18n.WrapS(ports.ErrInvalidArgument, err, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "local_unix_path"))
	}
	n, err := conc.NewNursery(context.WithoutCancel(ctx))
	if err != nil {
		return nil, err
	}
	traceOpt := extractTraceOpt(ctx)
	h := &Handle{spec: spec, nursery: n, doneCh: make(chan struct{}), valid: true}
	readyCh := make(chan string, 1)
	startErrCh := make(chan error, 1)
	slotOpts := osfs.SocketSlotOptions{
		ReplaceStale: eff.streamLocalBindUnlink,
		FilePerm:     eff.streamLocalFilePerm,
		PeerPolicy:   eff.streamLocalPeerPolicy,
		ConfineRoot:  eff.confineUnixRoot,
	}
	if err := n.Go(func(runCtx context.Context) error {
		defer close(h.doneCh)
		defer h.closed.Store(true)
		boundAddr := ""
		wErr := runWithUpstreamWatch(runCtx, transport, h, func(wCtx context.Context) error {
			return osfs.WithSocketSlot(wCtx, sockPath, slotOpts, func(slot *osfs.SocketSlot) error {
				boundAddr = slot.Path().NativePath()
				readyCh <- boundAddr
				return f.serveBorrowedListener(wCtx, slot.Listener(), nil, &h.activeConns, scope, handleConn)
			})
		})
		if boundAddr == "" {
			startErrCh <- mapUnixSlotErr(wErr)
			return nil
		}
		h.recordErr(wErr)
		f.emitStopDiag(traceOpt, scope, fmt.Sprintf("forward stopped direction=%s bound=%s", spec.Direction(), boundAddr))
		return nil
	}); err != nil {
		close(h.doneCh)
		_ = n.Close()
		return nil, err
	}
	out, err := awaitAsyncUnixBind(ctx, h, readyCh, startErrCh)
	if err != nil {
		return nil, err
	}
	f.emitDiag(ctx, ports.DiagnosticLevelMin, scope, fmt.Sprintf("forward started direction=%s bound=%s", spec.Direction(), out.BoundAddr()))
	return out, nil
}

func awaitAsyncUnixBind(ctx context.Context, h *Handle, readyCh <-chan string, startErrCh <-chan error) (*Handle, error) {
	select {
	case addr := <-readyCh:
		if err := ctx.Err(); err != nil {
			_ = h.Close()
			return nil, err
		}
		h.boundAddr = addr
		return h, nil
	case err := <-startErrCh:
		_ = h.Close()
		return nil, err
	case <-ctx.Done():
		_ = h.Close()
		return nil, ctx.Err()
	}
}

func (f *Forwarder) startRemoteForward(ctx context.Context, transport ports.TunnelTransport, spec ports.ForwardSpec, eff effectiveForwardOptions) (*Handle, error) {
	if spec.IsReverseDynamic() {
		return f.startReverseDynamicForward(ctx, transport, spec, eff)
	}
	localDial, err := f.buildLocalTargetDialer(spec, eff.addressFamily)
	if err != nil {
		return nil, err
	}
	ln, err := openRemoteListener(ctx, transport, spec)
	if err != nil {
		return nil, err
	}
	return f.startListenerHandle(ctx, transport, spec, ln, nil, diagScopeForward, func(cCtx context.Context, c net.Conn) error {
		return relayAcceptedToDial(cCtx, c, localDial)
	})
}

func openRemoteListener(ctx context.Context, transport ports.TunnelTransport, spec ports.ForwardSpec) (net.Listener, error) {
	if spec.BindKind() == ports.ForwardEndpointUnix {
		rp, err := pathalg.ParseRemotePath(spec.BindAddr())
		if err != nil {
			return nil, domi18n.WrapS(ports.ErrInvalidArgument, err, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "remote_unix_path"))
		}
		return transport.ListenStreamLocal(ctx, rp)
	}
	listenAddr, err := validateRemoteTCPBind(spec.BindAddr())
	if err != nil {
		return nil, err
	}
	return transport.ListenTCP(ctx, listenAddr)
}

func (f *Forwarder) startDynamicForward(ctx context.Context, transport ports.TunnelTransport, spec ports.ForwardSpec, eff effectiveForwardOptions) (*Handle, error) {
	handleConn := func(cCtx context.Context, c net.Conn) error {
		return f.serveSOCKS5Conn(cCtx, c, transport)
	}
	if spec.BindKind() == ports.ForwardEndpointUnix {
		return f.startLocalUnixListener(ctx, transport, spec, eff, diagScopeForward, handleConn)
	}
	ln, err := f.listenLocalTCP(ctx, spec.BindAddr(), eff.gatewayPorts, domi18n.KeyForwardListenSOCKS5Failed)
	if err != nil {
		return nil, err
	}
	return f.startListenerHandle(ctx, transport, spec, ln, nil, diagScopeForward, handleConn)
}

func (f *Forwarder) startTUNForward(ctx context.Context, transport ports.TunnelTransport, spec ports.ForwardSpec) (*Handle, error) {
	tunSpec, ok := spec.TUN().Get()
	if !ok || !tunSpec.IsValid() {
		return nil, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "TUNSpec"))
	}
	// ADR-019 §2.3 A1：L2 以太网模式明确失败关闭返回 ports.ErrUnsupported，仅允许 L3 point-to-point。
	if tunSpec.Mode() != ports.TUNModePointToPoint {
		return nil, domi18n.EF(ports.ErrUnsupported, domi18n.KeyForwardTUNL2Unsupported)
	}
	if f.tunDevice == nil {
		return nil, domi18n.EF(ports.ErrUnsupported, domi18n.KeyCommonMissingDep, domi18n.Str("component", "TUNDevicePort"))
	}
	localDev, ifaceName, err := f.tunDevice.OpenLocalTUN(ctx, tunSpec)
	if err != nil {
		return nil, err
	}
	if localDev == nil || ifaceName == "" {
		if localDev != nil {
			_ = localDev.Close()
		}
		return nil, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "tun_device"))
	}
	remoteTUN, err := transport.OpenTUN(ctx, tunSpec)
	if err != nil {
		_ = localDev.Close()
		return nil, err
	}
	return f.startTUNBridgeHandle(ctx, transport, spec, ifaceName, localDev, remoteTUN)
}

func (f *Forwarder) startTUNBridgeHandle(ctx context.Context, transport ports.TunnelTransport, spec ports.ForwardSpec, ifaceName string, localDev, remoteTUN io.ReadWriteCloser) (*Handle, error) {
	n, err := conc.NewNursery(context.WithoutCancel(ctx))
	if err != nil {
		_ = localDev.Close()
		_ = remoteTUN.Close()
		return nil, err
	}
	closeBoth := func() {
		_ = localDev.Close()
		_ = remoteTUN.Close()
	}
	traceOpt := extractTraceOpt(ctx)
	h := &Handle{spec: spec, boundAddr: ifaceName, nursery: n, doneCh: make(chan struct{}), onStop: closeBoth, valid: true}
	h.activeConns.Store(1)
	onTXDrop := func(dCtx context.Context, reason string, pktLen int) {
		f.emitDiag(dCtx, 2, diagScopeTUN, fmt.Sprintf("dropped malformed local TUN TX packet iface=%s reason=%s bytes=%d", ifaceName, reason, pktLen))
	}
	onRXDesync := func(dCtx context.Context, desyncErr error) {
		f.emitDiag(dCtx, 2, diagScopeTUN, fmt.Sprintf("tearing down TUN tunnel after RX frame desync iface=%s err=%v", ifaceName, desyncErr))
	}
	if err := n.Go(func(runCtx context.Context) error {
		defer close(h.doneCh)
		defer h.activeConns.Store(0)
		defer h.closed.Store(true)
		defer func() {
			h.triggerStop()
			f.emitStopDiag(traceOpt, diagScopeTUN, fmt.Sprintf("TUN forward stopped iface=%s", ifaceName))
		}()
		err := runWithUpstreamWatch(runCtx, transport, h, func(wCtx context.Context) error {
			return bridgeTUNFrames(wCtx, localDev, remoteTUN, onTXDrop, onRXDesync)
		})
		h.recordErr(err)
		return nil
	}); err != nil {
		h.activeConns.Store(0)
		closeBoth()
		close(h.doneCh)
		_ = n.Close()
		return nil, err
	}
	out, err := finishStartupHandle(ctx, h)
	if err != nil {
		return nil, err
	}
	f.emitDiag(ctx, ports.DiagnosticLevelMin, diagScopeTUN, fmt.Sprintf("TUN forward started iface=%s", ifaceName))
	return out, nil
}
