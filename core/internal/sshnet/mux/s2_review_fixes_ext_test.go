package mux_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/sshnet/forward"
	"github.com/wentf9/xops-cli/core/internal/sshnet/mux"
	"github.com/wentf9/xops-cli/core/internal/sshnet/mux/muxstream"
	"github.com/wentf9/xops-cli/core/internal/sshnet/tunframe"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck"
)

func mustAgentSpec(t *testing.T, raw string) inventory.AgentSpec {
	t.Helper()
	spec, err := inventory.ParseAgentSpec(raw)
	if err != nil {
		t.Fatalf("ParseAgentSpec(%q): %v", raw, err)
	}
	return spec
}

// TestMux_ForwardAgentPolicyAndControlMasterMatrix 验证 Q2 5×4 ControlMaster Agent 转发兼容矩阵：
// 覆盖禁用、无绑定默认 -A（含 default/SSH_AUTH_SOCK/$SSH_AUTH_SOCK 归一化与自定义路径拒绝）、
// 绑定路径精确匹配、旧版 v1 Master 拒载以及 "none" 关键字失败关闭。
func TestMux_ForwardAgentPolicyAndControlMasterMatrix(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	t.Run("PolicyUnitMatrix", func(t *testing.T) { assertForwardAgentPolicyMatrix(t) })
	t.Run("UnboundMasterNormalizesDefaultAndRejectsCustom", func(t *testing.T) {
		verifyUnboundMasterEndToEnd(t, ctx)
	})
	t.Run("LegacyV1MasterRejectsAllForwardAgent", func(t *testing.T) {
		verifyLegacyV1ForwardAgentMatrix(t, ctx)
	})
}

func assertForwardAgentPolicyMatrix(t *testing.T) {
	t.Helper()
	noneOpt := algebraic.None[inventory.AgentSpec]()
	agDef := algebraic.Some(mustAgentSpec(t, "default"))
	agSock := algebraic.Some(mustAgentSpec(t, "SSH_AUTH_SOCK"))
	agDollar := algebraic.Some(mustAgentSpec(t, "$ssh_auth_sock"))
	agA := algebraic.Some(mustAgentSpec(t, "/tmp/agent-a.sock"))
	agB := algebraic.Some(mustAgentSpec(t, "/tmp/agent-b.sock"))
	agNoneKw := algebraic.Some(mustAgentSpec(t, "NONE"))

	disabledPols := []mux.ForwardAgentPolicy{
		{Enabled: false},
		{Enabled: true, DisallowForwardAgent: true},
		{Enabled: true, BoundAgent: agNoneKw},
	}
	for _, pol := range disabledPols {
		assertCheckPassenger(t, pol, noneOpt, nil, "")
		assertCheckPassenger(t, pol, agDef, ports.ErrPermissionDenied, "")
		assertCheckPassenger(t, pol, agDollar, ports.ErrPermissionDenied, "")
		assertCheckPassenger(t, pol, agA, ports.ErrPermissionDenied, "")
		assertCheckPassenger(t, pol, agNoneKw, ports.ErrInvalidArgument, "")
	}

	unboundPols := []mux.ForwardAgentPolicy{
		{Enabled: true},
		{Enabled: true, BoundAgent: agDef},
		{Enabled: true, BoundAgent: agDollar},
	}
	for _, pol := range unboundPols {
		if pol.EffectiveBoundAgent().IsSome() {
			t.Fatalf("默认关键字绑定应归一化为无绑定: %+v", pol)
		}
		assertCheckPassenger(t, pol, noneOpt, nil, "")
		assertCheckPassenger(t, pol, agDef, nil, "default")
		assertCheckPassenger(t, pol, agSock, nil, "default")
		assertCheckPassenger(t, pol, agDollar, nil, "default")
		assertCheckPassenger(t, pol, agA, ports.ErrPermissionDenied, "")
		assertCheckPassenger(t, pol, agNoneKw, ports.ErrInvalidArgument, "")
	}

	boundPol := mux.ForwardAgentPolicy{Enabled: true, BoundAgent: agA}
	assertCheckPassenger(t, boundPol, noneOpt, nil, "")
	assertCheckPassenger(t, boundPol, agDef, ports.ErrPermissionDenied, "")
	assertCheckPassenger(t, boundPol, agDollar, ports.ErrPermissionDenied, "")
	assertCheckPassenger(t, boundPol, agA, nil, "/tmp/agent-a.sock")
	assertCheckPassenger(t, boundPol, agB, ports.ErrPermissionDenied, "")
	assertCheckPassenger(t, boundPol, agNoneKw, ports.ErrInvalidArgument, "")
}

func assertCheckPassenger(t *testing.T, pol mux.ForwardAgentPolicy, req algebraic.Option[inventory.AgentSpec], wantErr error, wantStr string) {
	t.Helper()
	got, err := pol.CheckPassenger(req)
	if wantErr != nil {
		if !errors.Is(err, wantErr) {
			t.Fatalf("CheckPassenger(%+v, %+v) err = %v, 期望 %v", pol, req, err, wantErr)
		}
		return
	}
	if err != nil {
		t.Fatalf("CheckPassenger(%+v, %+v) 意外错误: %v", pol, req, err)
	}
	if wantStr == "" {
		if got.IsSome() {
			t.Fatalf("期望返回 None，实际=%v", got)
		}
		return
	}
	spec, ok := got.Get()
	if !ok || spec.String() != wantStr {
		t.Fatalf("归一化 AgentSpec = (%v, %v), 期望 %q", spec, ok, wantStr)
	}
}

type agentCapturingUpstream struct {
	ports.TransportConn
	mu        sync.Mutex
	seenAgent []algebraic.Option[inventory.AgentSpec]
}

func (u *agentCapturingUpstream) OpenSession(ctx context.Context) (ports.RemoteSession, error) {
	inner, err := u.TransportConn.OpenSession(ctx)
	if err != nil {
		return nil, err
	}
	return &agentCapturingSession{RemoteSession: inner, parent: u}, nil
}

type agentCapturingSession struct {
	ports.RemoteSession
	parent *agentCapturingUpstream
}

func (s *agentCapturingSession) record(ag algebraic.Option[inventory.AgentSpec]) {
	s.parent.mu.Lock()
	s.parent.seenAgent = append(s.parent.seenAgent, ag)
	s.parent.mu.Unlock()
}

func (s *agentCapturingSession) Start(ctx context.Context, cmd execution.CommandPlan, streams ports.ExecStreams) error {
	s.record(streams.ForwardAgent)
	return s.RemoteSession.Start(ctx, cmd, streams)
}

func (s *agentCapturingSession) StartShell(ctx context.Context, streams ports.ExecStreams) error {
	s.record(streams.ForwardAgent)
	return s.RemoteSession.StartShell(ctx, streams)
}

func (s *agentCapturingSession) StartSubsystem(ctx context.Context, subsys string, streams ports.ExecStreams) error {
	s.record(streams.ForwardAgent)
	if sub, ok := s.RemoteSession.(ports.SubsystemRemoteSession); ok {
		return sub.StartSubsystem(ctx, subsys, streams)
	}
	return s.RemoteSession.StartShell(ctx, streams)
}

func verifyUnboundMasterEndToEnd(t *testing.T, ctx context.Context) {
	t.Helper()
	dir := shortMuxTempDir(t)
	sockPath := mustLocalSource(t, filepath.Join(dir, "unbound-ag.sock"))
	// 配置 BoundAgent="$SSH_AUTH_SOCK" 应归一化为无绑定默认 -A。
	m := mux.NewMuxSocket(mux.Config{
		ForwardAgentPolicy: mux.ForwardAgentPolicy{
			Enabled:    true,
			BoundAgent: algebraic.Some(mustAgentSpec(t, "$SSH_AUTH_SOCK")),
		},
	})
	simDialer := sim.NewSimDialer(nil, nil)
	singlePlan, _ := tck.MustHopAndPlan(t)
	hop0, _ := singlePlan.HopAt(0)
	dig0, _ := singlePlan.HopDigestAt(0)
	rawUp, err := simDialer.DialHop(ctx, hop0, dig0, nil)
	if err != nil {
		t.Fatalf("DialHop: %v", err)
	}
	defer func() { _ = rawUp.Close() }()
	up := &agentCapturingUpstream{TransportConn: rawUp}

	agDollar := algebraic.Some(mustAgentSpec(t, "$SSH_AUTH_SOCK"))
	agCustom := algebraic.Some(mustAgentSpec(t, "/tmp/custom.sock"))
	agNone := algebraic.Some(mustAgentSpec(t, "none"))

	ready := make(chan struct{})
	err = conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		_ = n.Go(func(c context.Context) error {
			return m.WithListener(c, sockPath, func(ln net.Listener) error {
				close(ready)
				return m.Serve(c, ln, up, nil)
			})
		})
		return n.Go(func(c context.Context) error {
			if wErr := waitSignalOrCancel(c, ready); wErr != nil {
				return wErr
			}
			defer func() {
				exitReq, _ := ports.NewMuxControlRequest(ports.MuxActionExit, sockPath, algebraic.None[ports.ForwardSpec]())
				_, _ = m.Control(c, exitReq)
			}()
			return runUnboundMasterAgentClient(c, m, sockPath, dig0, hop0.Endpoint(), agDollar, agCustom, agNone)
		})
	})
	if err != nil {
		t.Fatalf("无绑定 Master 端到端矩阵失败: %v", err)
	}
	up.mu.Lock()
	seen := append([]algebraic.Option[inventory.AgentSpec](nil), up.seenAgent...)
	up.mu.Unlock()
	if len(seen) != 1 {
		t.Fatalf("上游应仅收到 1 次获批会话，实际=%d", len(seen))
	}
	if spec, ok := seen[0].Get(); !ok || spec.String() != "default" {
		t.Fatalf("上游应收到归一化 \"default\"，实际=(%v, %v)", spec, ok)
	}
}

func runUnboundMasterAgentClient(
	ctx context.Context,
	m *mux.MuxSocket,
	sockPath pathalg.LocalSourcePath,
	dig plan.HopDigest,
	ep netaddr.Endpoint,
	agDollar, agCustom, agNone algebraic.Option[inventory.AgentSpec],
) error {
	mc, dErr := m.DialMux(ctx, sockPath, dig, ep)
	if dErr != nil {
		return dErr
	}
	defer func() { _ = mc.Close() }()
	if err := assertConnAgentCompat(mc, agDollar, nil); err != nil {
		return err
	}
	if err := assertConnAgentCompat(mc, agCustom, ports.ErrPermissionDenied); err != nil {
		return err
	}
	if err := assertConnAgentCompat(mc, agNone, ports.ErrInvalidArgument); err != nil {
		return err
	}
	if err := startSubsystemAndCheckAgent(ctx, mc, agCustom, ports.ErrPermissionDenied); err != nil {
		return err
	}
	return startSubsystemAndCheckAgent(ctx, mc, agDollar, nil)
}

func verifyLegacyV1ForwardAgentMatrix(t *testing.T, ctx context.Context) {
	t.Helper()
	dir := shortMuxTempDir(t)
	sockPath := mustLocalSource(t, filepath.Join(dir, "v1-ag.sock"))
	m := mux.NewMuxSocket(mux.Config{})
	ready := make(chan struct{})
	srvCtx, cancelSrv := context.WithCancel(ctx)
	defer cancelSrv()
	err := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		_ = n.Go(func(context.Context) error {
			return m.WithListener(srvCtx, sockPath, func(ln net.Listener) error {
				close(ready)
				return serveLegacyV1Stub(srvCtx, ln)
			})
		})
		return n.Go(func(c context.Context) error {
			if wErr := waitSignalOrCancel(c, ready); wErr != nil {
				return wErr
			}
			defer cancelSrv()
			singlePlan, _ := tck.MustHopAndPlan(t)
			hop0, _ := singlePlan.HopAt(0)
			dig0, _ := singlePlan.HopDigestAt(0)
			mc, dErr := m.DialMux(c, sockPath, dig0, hop0.Endpoint())
			if dErr != nil {
				return dErr
			}
			defer func() { _ = mc.Close() }()
			if err := assertConnAgentCompat(mc, algebraic.None[inventory.AgentSpec](), nil); err != nil {
				return err
			}
			if err := assertConnAgentCompat(mc, algebraic.Some(mustAgentSpec(t, "default")), ports.ErrUnsupported); err != nil {
				return err
			}
			return assertConnAgentCompat(mc, algebraic.Some(mustAgentSpec(t, "/tmp/a.sock")), ports.ErrUnsupported)
		})
	})
	if err != nil {
		t.Fatalf("v1 Master ForwardAgent 矩阵验证失败: %v", err)
	}
}

// TestMuxServer_OpenTUNEthernetRejectedOnWire 验证服务端 handleOpenTUN 对直接线缆下发的 TUNModeEthernet 显式拒绝为 ErrUnsupported。
func TestMuxServer_OpenTUNEthernetRejectedOnWire(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	dir := shortMuxTempDir(t)
	sockPath := mustLocalSource(t, filepath.Join(dir, "tun-l2.sock"))
	m := mux.NewMuxSocket(mux.Config{})
	simDialer := sim.NewSimDialer(nil, nil)
	singlePlan, _ := tck.MustHopAndPlan(t)
	hop0, _ := singlePlan.HopAt(0)
	dig0, _ := singlePlan.HopDigestAt(0)
	up, err := simDialer.DialHop(ctx, hop0, dig0, nil)
	if err != nil {
		t.Fatalf("DialHop: %v", err)
	}
	defer func() { _ = up.Close() }()

	ready := make(chan struct{})
	err = conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		_ = n.Go(func(c context.Context) error {
			return m.WithListener(c, sockPath, func(ln net.Listener) error {
				close(ready)
				return m.Serve(c, ln, up, nil)
			})
		})
		return n.Go(func(c context.Context) error {
			if wErr := waitSignalOrCancel(c, ready); wErr != nil {
				return wErr
			}
			defer func() {
				exitReq, _ := ports.NewMuxControlRequest(ports.MuxActionExit, sockPath, algebraic.None[ports.ForwardSpec]())
				_, _ = m.Control(c, exitReq)
			}()
			return sendRawEthernetOpenTUNExpectUnsupported(c, sockPath)
		})
	})
	if err != nil {
		t.Fatalf("L2 Ethernet 线缆拒绝验证失败: %v", err)
	}
}

func sendRawEthernetOpenTUNExpectUnsupported(ctx context.Context, sockPath pathalg.LocalSourcePath) error {
	cp, err := osfs.ControlSocketPathFromSource(sockPath)
	if err != nil {
		return err
	}
	conn, _, err := osfs.DialUnixVerified(ctx, cp)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	if _, err := muxstream.ExchangeClientHello(conn); err != nil {
		return err
	}
	body := muxstream.AppendU32(muxstream.AppendU32(muxstream.AppendU32(muxstream.AppendU32(nil, 1), uint32(ports.TUNModeEthernet)), 0), 0)
	if err := muxstream.WritePacket(conn, muxstream.XOpsCOpenTUN, body); err != nil {
		return err
	}
	rType, rBody, err := muxstream.ReadPacket(conn)
	if err != nil {
		return err
	}
	if decErr := muxstream.DecodeServerError(rType, rBody); !errors.Is(decErr, ports.ErrUnsupported) {
		return errors.Join(errors.New("服务端 handleOpenTUN(Ethernet) 须返回 ErrUnsupported"), decErr)
	}
	return nil
}

type slowUpstream struct {
	ports.TransportConn
	delay time.Duration
}

func (u *slowUpstream) waitDelay(ctx context.Context) error {
	timer := time.NewTimer(u.delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (u *slowUpstream) DialTCP(ctx context.Context, target netaddr.HostPort) (net.Conn, error) {
	if err := u.waitDelay(ctx); err != nil {
		return nil, err
	}
	return u.TransportConn.DialTCP(ctx, target)
}

func (u *slowUpstream) OpenSession(ctx context.Context) (ports.RemoteSession, error) {
	if err := u.waitDelay(ctx); err != nil {
		return nil, err
	}
	return u.TransportConn.OpenSession(ctx)
}

func (u *slowUpstream) OpenTUN(ctx context.Context, spec ports.TUNSpec) (io.ReadWriteCloser, error) {
	if err := u.waitDelay(ctx); err != nil {
		return nil, err
	}
	return (&tunBoundaryUpstream{TransportConn: u.TransportConn}).OpenTUN(ctx, spec)
}

// TestMuxServer_SlowUpstreamClearsHandshakeDeadline 验证 Carbon P2-2：
// 当上游 DialTCP/OpenSession/OpenTUN 耗时超过本地 HandshakeTimeout（但小于 ctx 预算）时，
// 服务端在读毕请求头后已清零旧握手截止时间并以新鲜写截止时间回复 SOK，绝不误报 i/o timeout。
func TestMuxServer_SlowUpstreamClearsHandshakeDeadline(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	dir := shortMuxTempDir(t)
	sockPath := mustLocalSource(t, filepath.Join(dir, "slow-up.sock"))
	m := mux.NewMuxSocket(mux.Config{HandshakeTimeout: 80 * time.Millisecond})

	simDialer := sim.NewSimDialer(nil, nil)
	singlePlan, _ := tck.MustHopAndPlan(t)
	hop0, _ := singlePlan.HopAt(0)
	dig0, _ := singlePlan.HopDigestAt(0)
	rawUp, err := simDialer.DialHop(ctx, hop0, dig0, nil)
	if err != nil {
		t.Fatalf("DialHop: %v", err)
	}
	defer func() { _ = rawUp.Close() }()
	up := &slowUpstream{TransportConn: rawUp, delay: 160 * time.Millisecond}

	ready := make(chan struct{})
	err = conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		_ = n.Go(func(c context.Context) error {
			return m.WithListener(c, sockPath, func(ln net.Listener) error {
				close(ready)
				return m.Serve(c, ln, up, nil)
			})
		})
		return n.Go(func(c context.Context) error {
			if wErr := waitSignalOrCancel(c, ready); wErr != nil {
				return wErr
			}
			defer func() {
				exitReq, _ := ports.NewMuxControlRequest(ports.MuxActionExit, sockPath, algebraic.None[ports.ForwardSpec]())
				_, _ = m.Control(c, exitReq)
			}()
			return runSlowUpstreamClientChecks(c, m, sockPath, dig0, hop0.Endpoint())
		})
	})
	if err != nil {
		t.Fatalf("慢速上游清零握手截止时间回归失败: %v", err)
	}
}

func runSlowUpstreamClientChecks(ctx context.Context, m *mux.MuxSocket, sockPath pathalg.LocalSourcePath, dig plan.HopDigest, ep netaddr.Endpoint) error {
	mc, err := m.DialMux(ctx, sockPath, dig, ep)
	if err != nil {
		return err
	}
	defer func() { _ = mc.Close() }()

	hp, _ := netaddr.ParseHostPort("10.0.0.5:80")
	tc, err := mc.DialTCP(ctx, hp)
	if err != nil {
		return errors.Join(errors.New("慢速 DialTCP 不应触发握手超时"), err)
	}
	_ = tc.Close()

	sess, err := mc.OpenSession(ctx)
	if err != nil {
		return errors.Join(errors.New("慢速 OpenSession 不应触发握手超时"), err)
	}
	_ = sess.Close()

	ts, _ := ports.NewTUNSpec(ports.TUNModePointToPoint, 0, 0)
	tun, err := mc.OpenTUN(ctx, ts)
	if err != nil {
		return errors.Join(errors.New("慢速 OpenTUN 不应触发握手超时"), err)
	}
	defer func() { _ = tun.Close() }()
	pkt := makeRealTestIPWirePacket(tunframe.OpenSSHAFInet, 24, 0xAB)
	if _, err := tun.Write(pkt); err != nil {
		return err
	}
	buf := make([]byte, tunframe.MaxWirePayloadBytes)
	nr, err := tun.Read(buf)
	if err != nil || !bytes.Equal(buf[:nr], pkt) {
		return errors.Join(errors.New("慢速 OpenTUN 数据面回显失败"), err)
	}
	return nil
}

type trackingChannelsUpstream struct {
	ports.TransportConn
	mu    sync.Mutex
	extra []ports.ActiveForwardSnapshot
	fwds  []ports.ActiveForwardSnapshot
}

type blockingTestTUN struct {
	closed chan struct{}
	once   sync.Once
}

func (b *blockingTestTUN) Read(_ []byte) (int, error) {
	<-b.closed
	return 0, io.EOF
}

func (b *blockingTestTUN) Write(p []byte) (int, error) {
	select {
	case <-b.closed:
		return 0, io.ErrClosedPipe
	default:
		return len(p), nil
	}
}

func (b *blockingTestTUN) Close() error {
	b.once.Do(func() { close(b.closed) })
	return nil
}

type blockingSimTUNDevice struct{}

func (blockingSimTUNDevice) OpenLocalTUN(_ context.Context, spec ports.TUNSpec) (io.ReadWriteCloser, string, error) {
	if !spec.IsValid() || spec.Mode() != ports.TUNModePointToPoint {
		return nil, "", ports.ErrUnsupported
	}
	return &blockingTestTUN{closed: make(chan struct{})}, "sim-tun0", nil
}

func (u *trackingChannelsUpstream) ListenTCP(ctx context.Context, bindAddr string) (net.Listener, error) {
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", bindAddr)
	if err != nil {
		return nil, err
	}
	bound := bindAddr
	if ln.Addr() != nil && ln.Addr().String() != "" {
		bound = ln.Addr().String()
	}
	// 模拟 dial/transport_channels.go:149：上游 ListenTCP 仅记录合成空目标的 ForwardRemote。
	spec, _ := ports.NewTypedForwardSpec(ports.ForwardRemote, ports.ForwardEndpointTCP, bindAddr, ports.ForwardEndpointInvalid, "")
	snap, _ := ports.NewActiveForwardSnapshotFromSpec(spec, bound, 0)
	u.mu.Lock()
	u.fwds = append(u.fwds, snap)
	u.mu.Unlock()
	return ln, nil
}

func (u *trackingChannelsUpstream) OpenTUN(_ context.Context, ts ports.TUNSpec) (io.ReadWriteCloser, error) {
	// 模拟 dial/transport_channels.go:220-235：上游 OpenTUN 的 BoundAddr 为逻辑名而非本机网卡名。
	fwdSpec, _ := ports.NewForwardTUNSpec(ts)
	snap, _ := ports.NewActiveForwardSnapshotFromSpec(fwdSpec, fwdSpec.BindAddr(), 1)
	u.mu.Lock()
	u.fwds = append(u.fwds, snap)
	u.mu.Unlock()
	return &blockingTestTUN{closed: make(chan struct{})}, nil
}

func (u *trackingChannelsUpstream) ActiveChannels(_ context.Context) (ports.ActiveChannelSnapshot, error) {
	u.mu.Lock()
	all := make([]ports.ActiveForwardSnapshot, 0, len(u.fwds)+len(u.extra))
	all = append(all, u.fwds...)
	all = append(all, u.extra...)
	u.mu.Unlock()
	return ports.NewActiveChannelSnapshot(ports.ActiveChannelSnapshotSpec{Forwards: all})
}

// TestMuxServer_QueryChannelsDeduplicatesRemoteAndTUN 验证 Carbon P2-4：
// -O channels 聚合 Master 自管 -R / -w 转发与上游 TransportConn 追踪表时不得重复输出，
// 且仍完整保留乘客直开的非 Master 管理远端转发。
func TestMuxServer_QueryChannelsDeduplicatesRemoteAndTUN(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	dir := shortMuxTempDir(t)
	sockPath := mustLocalSource(t, filepath.Join(dir, "dedup-ch.sock"))
	m := mux.NewMuxSocket(mux.Config{})

	simDialer := sim.NewSimDialer(nil, nil)
	singlePlan, _ := tck.MustHopAndPlan(t)
	hop0, _ := singlePlan.HopAt(0)
	dig0, _ := singlePlan.HopDigestAt(0)
	rawUp, err := simDialer.DialHop(ctx, hop0, dig0, nil)
	if err != nil {
		t.Fatalf("DialHop: %v", err)
	}
	defer func() { _ = rawUp.Close() }()

	indSpec, _ := ports.NewTypedForwardSpec(ports.ForwardRemote, ports.ForwardEndpointTCP, "127.0.0.1:29999", ports.ForwardEndpointInvalid, "")
	indSnap, _ := ports.NewActiveForwardSnapshotFromSpec(indSpec, "127.0.0.1:29999", 0)
	up := &trackingChannelsUpstream{TransportConn: rawUp, extra: []ports.ActiveForwardSnapshot{indSnap}}
	fwd := forward.NewForwarder(forward.Config{TUNDevice: blockingSimTUNDevice{}})

	ready := make(chan struct{})
	err = conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		_ = n.Go(func(c context.Context) error {
			return m.WithListener(c, sockPath, func(ln net.Listener) error {
				close(ready)
				return m.Serve(c, ln, up, fwd)
			})
		})
		return n.Go(func(c context.Context) error {
			if wErr := waitSignalOrCancel(c, ready); wErr != nil {
				return wErr
			}
			defer func() {
				exitReq, _ := ports.NewMuxControlRequest(ports.MuxActionExit, sockPath, algebraic.None[ports.ForwardSpec]())
				_, _ = m.Control(c, exitReq)
			}()
			return verifyDedupChannels(c, m, sockPath)
		})
	})
	if err != nil {
		t.Fatalf("QueryChannels -R/-w 消重验证失败: %v", err)
	}
}

func verifyDedupChannels(ctx context.Context, m *mux.MuxSocket, sockPath pathalg.LocalSourcePath) error {
	remSpec, _ := ports.NewForwardSpec(ports.ForwardRemote, "127.0.0.1:0", "10.0.0.2:80")
	openRem, _ := ports.NewMuxControlRequest(ports.MuxActionForward, sockPath, algebraic.Some(remSpec))
	if _, err := m.Control(ctx, openRem); err != nil {
		return err
	}
	tunTS, _ := ports.NewTUNSpec(ports.TUNModePointToPoint, 0, 1)
	tunSpec, _ := ports.NewForwardTUNSpec(tunTS)
	openTUN, _ := ports.NewMuxControlRequest(ports.MuxActionForward, sockPath, algebraic.Some(tunSpec))
	if _, err := m.Control(ctx, openTUN); err != nil {
		return err
	}
	snap, err := m.QueryChannels(ctx, sockPath)
	if err != nil {
		return err
	}
	// 期望精确 3 条：Master 自管 -R（含真实目标 10.0.0.2:80）+ Master 自管 -w（1 条）+ 独立乘客 -R（127.0.0.1:29999）。
	if len(snap.Forwards()) != 3 {
		return errors.New("QueryChannels 存在重复的 -R 或 -w 条目")
	}
	var gotMasterRem, gotIndRem, gotTUN int
	for _, f := range snap.Forwards() {
		switch {
		case f.Direction() == ports.ForwardRemote.String() && f.TargetAddr() == "10.0.0.2:80":
			gotMasterRem++
		case f.Direction() == ports.ForwardRemote.String() && f.BoundAddr() == "127.0.0.1:29999":
			gotIndRem++
		case f.Direction() == ports.ForwardTUN.String():
			gotTUN++
		}
	}
	if gotMasterRem != 1 || gotIndRem != 1 || gotTUN != 1 {
		return errors.New("QueryChannels 转发条目聚合组成不符合预期")
	}
	return nil
}
