package mux

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/internal/sshnet/dial/chanconn"
	"github.com/wentf9/xops-cli/core/internal/sshnet/mux/muxstream"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
)

type waitDoneProvider interface {
	WaitDone() <-chan struct{}
}

// muxServerState 维护单个 ControlMaster 监听生命周期内的动态转发注册表、活跃会话计数、空闲时钟与停机控制信号：
//   - CTerminate (-O exit): 立即关闭转发并取消全部活跃会话与监听；
//   - CStopListening (-O stop): 仅停止接受新连接，允许已在途的复用会话与流平滑排空完成后自然退出。
type muxServerState struct {
	owner              *MuxSocket
	socketAddr         string
	upstream           ports.TransportConn
	forwarder          ports.ForwarderPort
	nodeID             string
	targetBinding      algebraic.Option[plan.TargetPolicyBinding]
	endpoint           netaddr.Endpoint
	planDigest         algebraic.Option[plan.PlanDigest]
	masterMeta         MasterMeta
	forwardAgentPolicy ForwardAgentPolicy
	disallowNativeMux  bool
	forwardBindOpts    ports.ForwardBindOptions
	startedAt          time.Time
	cancelServe        context.CancelFunc
	stopListenOnce     sync.Once
	stopListenCh       chan struct{}
	stoppedByControl   atomic.Bool
	upstreamDropped    atomic.Bool

	actMu          sync.Mutex
	lastActivityAt time.Time
	activeSessions atomic.Int64
	native         nativeServerState

	fwdMu    sync.Mutex
	forwards map[string]forwardEntry
}

func (st *muxServerState) touchActivity() {
	now := st.owner.now()
	st.actMu.Lock()
	if now.After(st.lastActivityAt) {
		st.lastActivityAt = now
	}
	st.actMu.Unlock()
}

func (st *muxServerState) lastActivity() time.Time {
	st.actMu.Lock()
	t := st.lastActivityAt
	st.actMu.Unlock()
	return t
}

func (st *muxServerState) triggerStopListening() {
	st.stopListenOnce.Do(func() { close(st.stopListenCh) })
}

func (st *muxServerState) notifyActivity(ctx context.Context, kind SocketActivityKind) {
	if st.stoppedByControl.Load() {
		return
	}
	if st.owner.onActivity != nil && kind != SocketActivityClientLeave {
		st.owner.onActivity()
	}
	if st.owner.onSocketActivity != nil && st.socketAddr != "" && ctx.Err() == nil {
		st.owner.onSocketActivity(ctx, st.socketAddr, kind)
	}
}

// Serve 在借用的 net.Listener（须经参数级 //xops:borrowed 确保零逃逸）上运行 OpenSSH PROTOCOL.mux v4
// ControlMaster 服务端，响应探活、动态转发、取消转发、优雅退出、停止监听、代理透传与 XOps v4 流式复用请求。
func (m *MuxSocket) Serve(
	ctx context.Context,
	//xops:borrowed
	ln net.Listener,
	upstream ports.TransportConn,
	forwarder ports.ForwarderPort,
) error {
	if err := m.checkReady(ctx); err != nil {
		return err
	}
	if ln == nil || upstream == nil {
		return domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldNil, domi18n.Str("field", "listener/upstream"))
	}
	if !upstream.IsAlive() {
		return ports.ErrClosed
	}
	return m.serveResolved(ctx, ln, upstream, forwarder, m.defaultServeState())
}

func (m *MuxSocket) serveResolved(
	ctx context.Context,
	//xops:borrowed
	ln net.Listener,
	upstream ports.TransportConn,
	forwarder ports.ForwarderPort,
	cfg resolvedServeState,
) error {
	socketAddr := ""
	if ln.Addr() != nil {
		socketAddr = m.resolveBoundPath(ln.Addr().String())
	}
	defer m.notifySocketClosed(socketAddr)
	serveCtx, cancelServe := context.WithCancel(ctx)
	defer cancelServe()

	now := m.now()
	st := &muxServerState{
		owner:              m,
		socketAddr:         socketAddr,
		upstream:           upstream,
		forwarder:          forwarder,
		nodeID:             cfg.nodeID,
		targetBinding:      cfg.targetBinding,
		endpoint:           cfg.endpoint,
		planDigest:         cfg.planDigest,
		masterMeta:         cfg.masterMeta,
		forwardAgentPolicy: cfg.forwardAgentPolicy,
		disallowNativeMux:  cfg.disallowNativeMux,
		forwardBindOpts:    cfg.forwardBindOpts,
		startedAt:          now,
		lastActivityAt:     now,
		cancelServe:        cancelServe,
		stopListenCh:       make(chan struct{}),
		forwards:           make(map[string]forwardEntry),
	}
	defer st.closeAllForwards()

	// 外层 RunScoped 持续运行上游断连监听器，直至内层 RunWait 将全部活跃客户端处理器（含 CStopListening 排空期间的代理流）
	// 彻底排空退出后才关闭 watcherStop，确保排空窗口内上游断连仍能立即取消全部在途处理器。
	runErr := conc.RunScoped(serveCtx, func(sCtx context.Context, watchN *conc.Nursery) error {
		watcherStop := make(chan struct{})
		defer close(watcherStop)
		if err := spawnUpstreamWatcher(sCtx, watchN, upstream, watcherStop, &st.upstreamDropped, cancelServe); err != nil {
			return err
		}
		return st.serveClients(sCtx, ln)
	})
	if st.stoppedByControl.Load() && ctx.Err() == nil {
		return nil
	}
	if st.upstreamDropped.Load() && ctx.Err() == nil {
		return ports.ErrClosed
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return runErr
}

func (st *muxServerState) serveClients(
	ctx context.Context,
	//xops:borrowed
	ln net.Listener,
) error {
	return conc.RunWait(ctx, func(wCtx context.Context, n *conc.Nursery) error {
		acceptCtx, cancelAccept := context.WithCancel(wCtx)
		defer cancelAccept()
		stopWatch := make(chan struct{})
		defer close(stopWatch)
		if err := spawnStopListenWatcher(n, st.stopListenCh, stopWatch, cancelAccept); err != nil {
			return err
		}
		return chanconn.RunWithAbortWatchdog(acceptCtx, func() { _ = ln.Close() }, func() error {
			return st.acceptLoop(acceptCtx, n, ln)
		})
	})
}

func spawnUpstreamWatcher(ctx context.Context, n *conc.Nursery, upstream ports.TransportConn, watcherStop <-chan struct{}, dropped *atomic.Bool, cancelServe context.CancelFunc) error {
	wp, ok := upstream.(waitDoneProvider)
	if !ok {
		return nil
	}
	done := wp.WaitDone()
	if done == nil {
		return nil
	}
	return n.Go(func(wCtx context.Context) error {
		select {
		case <-done:
			if dropped != nil {
				dropped.Store(true)
			}
			cancelServe()
		case <-watcherStop:
		case <-wCtx.Done():
		case <-ctx.Done():
		}
		return nil
	})
}

func spawnStopListenWatcher(n *conc.Nursery, stopListenCh, watcherStop <-chan struct{}, cancelAccept context.CancelFunc) error {
	return n.Go(func(c context.Context) error {
		select {
		case <-stopListenCh:
			cancelAccept()
		case <-watcherStop:
		case <-c.Done():
		}
		return nil
	})
}

func (st *muxServerState) acceptLoop(
	ctx context.Context,
	n *conc.Nursery,
	//xops:borrowed
	ln net.Listener,
) error {
	for {
		conn, err := ln.Accept()
		if err != nil {
			// 单条越权对端连接已由底层 SocketSlot 关闭，仅隔离丢弃并继续监听，杜绝 1 包本地 DoS 杀掉 ControlMaster。
			if errors.Is(err, osfs.ErrUnauthorizedPeer) && ctx.Err() == nil {
				continue
			}
			if ctx.Err() != nil || muxstream.IsBenignIOErr(err) {
				return nil
			}
			return err
		}
		if err := st.spawnClientHandler(n, conn); err != nil {
			return nil
		}
	}
}

// spawnClientHandler 在 Nursery 内监督单条客户端连接，并用 chanconn 看门狗保证
// ControlMaster 停机或 ctx 取消时即使存在空闲/停滞客户端也能 O(1) 关闭解阻。
func (st *muxServerState) spawnClientHandler(n *conc.Nursery, conn net.Conn) error {
	if err := n.Go(func(cCtx context.Context) error {
		defer func() { _ = conn.Close() }()
		return chanconn.RunWithAbortWatchdog(cCtx, func() { _ = conn.Close() }, func() error {
			st.handleClientConn(cCtx, conn)
			return nil
		})
	}); err != nil {
		_ = conn.Close()
		return err
	}
	return nil
}

func (st *muxServerState) handleClientConn(ctx context.Context, conn net.Conn) {
	_ = conn.SetDeadline(st.owner.handshakeDeadline(ctx))
	if err := muxstream.WriteHelloEx(conn, true, muxstream.AllXOpsCaps, encodeMasterHelloExts(st.forwardAgentPolicy)); err != nil {
		return
	}
	if _, err := muxstream.ReadHello(conn); err != nil {
		return
	}
	st.notifyActivity(ctx, SocketActivityClientEnter)
	defer st.notifyActivity(ctx, SocketActivityClientLeave)
	for {
		if ctx.Err() != nil {
			return
		}
		_ = conn.SetDeadline(st.owner.handshakeDeadline(ctx))
		msgType, body, err := muxstream.ReadPacket(conn)
		if err != nil {
			return
		}
		// 读毕请求头后立即清零陈旧握手截止时间，防止慢速上游拨号/通道打开导致本地状态回复误超时。
		_ = conn.SetDeadline(time.Time{})
		if msgType != muxstream.XOpsCQueryConnInfo && msgType != muxstream.XOpsCQueryChannels {
			st.touchActivity()
			st.notifyActivity(ctx, SocketActivityTouch)
		}
		if stop, _ := st.dispatchPacket(ctx, conn, msgType, body); stop {
			return
		}
	}
}

func (st *muxServerState) writeBoundedPacket(ctx context.Context, conn net.Conn, msgType uint32, body []byte) error {
	_ = conn.SetWriteDeadline(st.owner.handshakeDeadline(ctx))
	err := muxstream.WritePacket(conn, msgType, body)
	_ = conn.SetWriteDeadline(time.Time{})
	return err
}

func (st *muxServerState) writeBoundedStatusReply(ctx context.Context, conn net.Conn, msgType, reqID uint32, reason string) error {
	_ = conn.SetWriteDeadline(st.owner.handshakeDeadline(ctx))
	err := muxstream.WriteStatusReply(conn, msgType, reqID, reason)
	_ = conn.SetWriteDeadline(time.Time{})
	return err
}

// dispatchPacket 分发单条 PROTOCOL.mux v4 或 XOps v4 请求；返回 stop=true 表示当前连接已切换至数据面或结束。
func (st *muxServerState) dispatchPacket(ctx context.Context, conn net.Conn, msgType uint32, body []byte) (bool, error) {
	switch msgType {
	case muxstream.CAliveCheck:
		st.handleAliveCheck(ctx, conn, body)
		return false, nil
	case muxstream.CTerminate:
		st.handleTerminateControl(ctx, conn, body)
		return true, nil
	case muxstream.CStopListening:
		st.handleStopListeningControl(ctx, conn, body)
		return true, nil
	case muxstream.COpenFwd:
		st.handleOpenFwd(ctx, conn, body, false)
		return false, nil
	case muxstream.XOpsCOpenTUNFwd:
		st.handleOpenFwd(ctx, conn, body, true)
		return false, nil
	case muxstream.CCloseFwd:
		st.handleCloseFwd(ctx, conn, body, false)
		return false, nil
	case muxstream.XOpsCCloseTUNFwd:
		st.handleCloseFwd(ctx, conn, body, true)
		return false, nil
	case muxstream.CProxy:
		st.handleProxyMode(ctx, conn, body)
		return true, nil
	case muxstream.XOpsCQueryConnInfo:
		st.handleQueryConnInfo(ctx, conn, body)
		return false, nil
	case muxstream.XOpsCQueryChannels:
		st.handleQueryChannels(ctx, conn, body)
		return false, nil
	default:
		return st.dispatchStreamPacket(ctx, conn, msgType, body)
	}
}
