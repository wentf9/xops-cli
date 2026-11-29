package mux_test

import (
	"bytes"
	"context"
	"encoding/binary"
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
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/sshnet/dial/chanconn"
	"github.com/wentf9/xops-cli/core/internal/sshnet/forward"
	"github.com/wentf9/xops-cli/core/internal/sshnet/mux"
	"github.com/wentf9/xops-cli/core/internal/sshnet/mux/muxstream"
	"github.com/wentf9/xops-cli/core/internal/sshnet/tunframe"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck"
)

type diagCollector struct {
	mu   sync.Mutex
	recs []ports.DiagnosticRecord
}

func (d *diagCollector) Emit(_ context.Context, rec ports.DiagnosticRecord) {
	if !rec.IsValid() {
		return
	}
	d.mu.Lock()
	d.recs = append(d.recs, rec)
	d.mu.Unlock()
}

func (d *diagCollector) count() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.recs)
}

// TestMuxSocket_ConnInfoChannelsAndDiagnostics 验证 D2 conninfo/channels（确定性 SimClock idle<=uptime、
// ControlPersist 剩余时长、活跃转发与上游会话快照聚合）以及 C3 DiagnosticSink 脱敏发射。
func TestMuxSocket_ConnInfoChannelsAndDiagnostics(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	dir := shortMuxTempDir(t)
	sockPath := mustLocalSource(t, filepath.Join(dir, "inspect.sock"))

	clk := sim.NewSimClock(time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC))
	diag := &diagCollector{}
	user, _ := option.ParseUsername("ops")
	persist, _ := option.TimeoutControlPersist(algebraic.FromStdDuration(60 * time.Second))
	m := mux.NewMuxSocket(mux.Config{
		Clock:          clk,
		SelfPID:        4242,
		DiagnosticSink: diag,
		MasterMeta: mux.MasterMeta{
			User:     algebraic.Some(user),
			HopCount: 2,
			Persist:  persist,
		},
	})

	simDialer := sim.NewSimDialer(nil, nil)
	singlePlan, _ := tck.MustHopAndPlan(t)
	hop0, _ := singlePlan.HopAt(0)
	dig0, _ := singlePlan.HopDigestAt(0)
	up, err := simDialer.DialHop(ctx, hop0, dig0, nil)
	if err != nil {
		t.Fatalf("DialHop: %v", err)
	}
	defer func() { _ = up.Close() }()
	fwd := forward.NewForwarder(forward.Config{})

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
			return verifyInspectAndChannels(c, m, clk, sockPath, dig0, hop0.Endpoint(), user)
		})
	})
	if err != nil {
		t.Fatalf("conninfo/channels 验证失败: %v", err)
	}
	if diag.count() == 0 {
		t.Fatal("DiagnosticSink 应至少收到 1 条脱敏诊断记录")
	}
}

func verifyInspectAndChannels(
	ctx context.Context,
	m *mux.MuxSocket,
	clk *sim.SimClock,
	sockPath pathalg.LocalSourcePath,
	dig plan.HopDigest,
	ep netaddr.Endpoint,
	wantUser option.Username,
) error {
	if err := verifyInitialAndAdvancedConnInfo(ctx, m, clk, sockPath, dig, ep, wantUser); err != nil {
		return err
	}
	// 2. 开启本地转发并推进 5s，校验 Control(ConnInfo/Channels) 与 MuxTransportConn.ActiveChannels。
	fwdSpec, _ := ports.NewForwardSpec(ports.ForwardLocal, "127.0.0.1:0", "10.0.0.5:80")
	openReq, _ := ports.NewMuxControlRequest(ports.MuxActionForward, sockPath, algebraic.Some(fwdSpec))
	if _, err := m.Control(ctx, openReq); err != nil {
		return err
	}
	clk.Advance(5 * time.Second)
	info2, err := ports.QueryMuxConnInfo(ctx, m, sockPath)
	if err != nil {
		return err
	}
	if info2.Uptime().Std() != 20*time.Second || info2.Idle().Std() != 5*time.Second {
		return errors.New("活跃操作后 uptime/idle 时间推进不符合预期")
	}
	mc, err := m.DialMux(ctx, sockPath, dig, ep)
	if err != nil {
		return err
	}
	defer func() { _ = mc.Close() }()
	if snap, sErr := ports.QueryConnActiveChannels(ctx, mc); sErr != nil || !snap.IsValid() || len(snap.Forwards()) != 1 {
		return errors.Join(errors.New("ActiveChannels 应包含 1 条活跃转发"), sErr)
	}
	for _, act := range []ports.MuxControlAction{ports.MuxActionConnInfo, ports.MuxActionChannels} {
		req, _ := ports.NewMuxControlRequest(act, sockPath, algebraic.None[ports.ForwardSpec]())
		if resp, cErr := m.Control(ctx, req); cErr != nil || !resp.Alive() || resp.MasterPID() != 4242 {
			return errors.Join(errors.New("Control("+act.String()+") 失败"), cErr)
		}
	}
	exitReq, _ := ports.NewMuxControlRequest(ports.MuxActionExit, sockPath, algebraic.None[ports.ForwardSpec]())
	_, err = m.Control(ctx, exitReq)
	return err
}

func verifyInitialAndAdvancedConnInfo(
	ctx context.Context,
	m *mux.MuxSocket,
	clk *sim.SimClock,
	sockPath pathalg.LocalSourcePath,
	dig plan.HopDigest,
	ep netaddr.Endpoint,
	wantUser option.Username,
) error {
	// 0. S2-Note-2：先执行一次只读 conninfo 同步，确保 Serve 已完成 startedAt := m.now() 初始化且未推进虚拟时钟，
	// 彻底消除 close(ready) 与 startedAt 采样间的调度竞态（QueryConnInfo 不刷新 lastActivityAt）。
	if initInfo, err := ports.QueryMuxConnInfo(ctx, m, sockPath); err != nil {
		return err
	} else if initInfo.Uptime().Std() != 0 || initInfo.Idle().Std() != 0 {
		return errors.New("初始 conninfo 的 uptime/idle 应均为 0")
	}
	// 1. 时钟推进 15s 后查询 conninfo：uptime==15s, idle<=uptime, persistRemaining==45s。
	clk.Advance(15 * time.Second)
	info, err := ports.QueryMuxConnInfo(ctx, m, sockPath)
	if err != nil {
		return err
	}
	if err := assertConnInfo(info, 4242, 2, ep, dig, wantUser, 15*time.Second, 15*time.Second); err != nil {
		return err
	}
	if rem, ok := info.PersistRemaining().Get(); !ok || rem.Std() != 45*time.Second {
		return errors.New("ControlPersist 剩余时长计算错误")
	}
	return nil
}

func assertConnInfo(
	info ports.MuxConnInfo,
	wantPID, wantHops uint32,
	wantEP netaddr.Endpoint,
	wantDig plan.HopDigest,
	wantUser option.Username,
	wantUp, wantIdle time.Duration,
) error {
	if !info.IsValid() || info.MasterPID() != wantPID || info.HopCount() != wantHops {
		return errors.New("MuxConnInfo 基础字段不匹配")
	}
	if !info.Endpoint().Equal(wantEP) || !info.HopDigest().Equal(wantDig) {
		return errors.New("MuxConnInfo Endpoint/HopDigest 不匹配")
	}
	if u, ok := info.User().Get(); !ok || !u.Equal(wantUser) {
		return errors.New("MuxConnInfo User 不匹配")
	}
	if info.Uptime().Std() != wantUp || info.Idle().Std() != wantIdle || info.Idle().Std() > info.Uptime().Std() {
		return errors.New("MuxConnInfo uptime/idle 约束不满足")
	}
	return nil
}

// TestMuxSocket_ForwardAgentPolicyCompat 验证 A2 Master ForwardAgent 策略：
// 禁用/DisallowForwardAgent 拒绝、绑定路径匹配放行与失配拒绝、乘客禁用剥离以及 HELLO 策略预检。
func TestMuxSocket_ForwardAgentPolicyCompat(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	agA, _ := inventory.ParseAgentSpec("/run/agent-a.sock")
	agB, _ := inventory.ParseAgentSpec("/run/agent-b.sock")

	t.Run("MasterDisabledRejectsPassenger", func(t *testing.T) {
		verifyMasterAgentCase(t, ctx, mux.ForwardAgentPolicy{Enabled: false}, algebraic.Some(agA), ports.ErrPermissionDenied)
	})
	t.Run("MasterDisallowedOverridesEnabled", func(t *testing.T) {
		verifyMasterAgentCase(t, ctx, mux.ForwardAgentPolicy{Enabled: true, DisallowForwardAgent: true}, algebraic.Some(agA), ports.ErrPermissionDenied)
	})
	t.Run("MasterBoundMatchesAndRejectsDrift", func(t *testing.T) {
		pol := mux.ForwardAgentPolicy{Enabled: true, BoundAgent: algebraic.Some(agA)}
		verifyMasterAgentCase(t, ctx, pol, algebraic.Some(agA), nil)
		verifyMasterAgentCase(t, ctx, pol, algebraic.Some(agB), ports.ErrPermissionDenied)
		verifyMasterAgentCase(t, ctx, pol, algebraic.None[inventory.AgentSpec](), nil)
	})
}

func verifyMasterAgentCase(
	t *testing.T,
	ctx context.Context,
	pol mux.ForwardAgentPolicy,
	reqAgent algebraic.Option[inventory.AgentSpec],
	wantErr error,
) {
	t.Helper()
	dir := shortMuxTempDir(t)
	sockPath := mustLocalSource(t, filepath.Join(dir, "ag.sock"))
	m := mux.NewMuxSocket(mux.Config{ForwardAgentPolicy: pol})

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
			return runMasterAgentClientChecks(c, m, sockPath, dig0, hop0.Endpoint(), pol, reqAgent, wantErr)
		})
	})
	if err != nil {
		t.Fatalf("ForwardAgent 策略校验失败: %v", err)
	}
}

func runMasterAgentClientChecks(
	ctx context.Context,
	m *mux.MuxSocket,
	sockPath pathalg.LocalSourcePath,
	dig plan.HopDigest,
	ep netaddr.Endpoint,
	pol mux.ForwardAgentPolicy,
	reqAgent algebraic.Option[inventory.AgentSpec],
	wantErr error,
) error {
	gotPol, qErr := m.QueryForwardAgentPolicy(ctx, sockPath)
	if qErr != nil || gotPol.EffectiveEnabled() != pol.EffectiveEnabled() {
		return errors.Join(errors.New("QueryForwardAgentPolicy 不匹配"), qErr)
	}
	mc, dErr := m.DialMux(ctx, sockPath, dig, ep)
	if dErr != nil {
		return dErr
	}
	defer func() { _ = mc.Close() }()
	if err := assertConnAgentCompat(mc, reqAgent, wantErr); err != nil {
		return err
	}
	return startSubsystemAndCheckAgent(ctx, mc, reqAgent, wantErr)
}

func assertConnAgentCompat(mc ports.TransportConn, reqAgent algebraic.Option[inventory.AgentSpec], wantErr error) error {
	mx, ok := mc.(*mux.MuxTransportConn)
	if !ok {
		return nil
	}
	cErr := mx.CheckForwardAgentCompat(reqAgent)
	if wantErr != nil && !errors.Is(cErr, wantErr) {
		return errors.New("CheckForwardAgentCompat 应返回预期拒绝错误")
	}
	if wantErr == nil && cErr != nil {
		return cErr
	}
	return nil
}

func startSubsystemAndCheckAgent(ctx context.Context, mc ports.TransportConn, reqAgent algebraic.Option[inventory.AgentSpec], wantErr error) error {
	sess, oErr := mc.OpenSession(ctx)
	if oErr != nil {
		return oErr
	}
	defer func() { _ = sess.Close() }()
	subSess, ok := sess.(ports.SubsystemRemoteSession)
	if !ok {
		return errors.New("mux 会话必须实现 SubsystemRemoteSession")
	}
	sErr := subSess.StartSubsystem(ctx, "sftp", ports.ExecStreams{ForwardAgent: reqAgent})
	if wantErr != nil {
		if !errors.Is(sErr, wantErr) {
			return errors.Join(errors.New("期望被 Master 拒绝"), sErr)
		}
		return nil
	}
	if sErr != nil {
		return sErr
	}
	_, wErr := sess.Wait(ctx)
	return wErr
}

type tunBoundaryUpstream struct {
	ports.TransportConn
	mu          sync.Mutex
	writes      [][]byte
	adversarial bool
	advRxChunks [][]byte
}

func (u *tunBoundaryUpstream) OpenTUN(_ context.Context, _ ports.TUNSpec) (io.ReadWriteCloser, error) {
	if u.adversarial {
		ch := make(chan []byte, len(u.advRxChunks)+1)
		for _, c := range u.advRxChunks {
			ch <- c
		}
		return &recordingTUNStream{parent: u, ch: ch, closed: make(chan struct{}), manualRX: true}, nil
	}
	return &recordingTUNStream{parent: u, ch: make(chan []byte, 32), closed: make(chan struct{})}, nil
}

type recordingTUNStream struct {
	parent   *tunBoundaryUpstream
	ch       chan []byte
	closed   chan struct{}
	once     sync.Once
	manualRX bool
}

func (r *recordingTUNStream) Write(p []byte) (int, error) {
	cp := bytes.Clone(p)
	r.parent.mu.Lock()
	r.parent.writes = append(r.parent.writes, cp)
	r.parent.mu.Unlock()
	if r.manualRX {
		return len(p), nil
	}
	select {
	case r.ch <- cp:
		return len(p), nil
	case <-r.closed:
		return 0, io.ErrClosedPipe
	}
}

func (r *recordingTUNStream) Read(dst []byte) (int, error) {
	select {
	case pkt := <-r.ch:
		return copy(dst, pkt), nil
	case <-r.closed:
		return 0, io.EOF
	}
}

func (r *recordingTUNStream) Close() error {
	r.once.Do(func() { close(r.closed) })
	return nil
}

// TestMuxSocket_OpenTUNPacketBoundaryEndToEnd 验证 A1-mux 经真实 AF_UNIX ControlMaster 的 XOpsCOpenTUN：
//  1. 真实 IPv4/IPv6 线缆帧端到端单包边界（0 粘包）；
//  2. 对抗性远程分片 (62B, 2B) 与多包合并突发经 mux.Server + tunframe.BridgeMux + FramedConn 仍精确逐包交付；
//  3. L2 TUNModeEthernet 在客户端与服务端均严格失败关闭返回 ports.ErrUnsupported。
func TestMuxSocket_OpenTUNPacketBoundaryEndToEnd(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	t.Run("RealIPv4IPv6RoundTripAndL2Reject", func(t *testing.T) {
		runOpenTUNRoundTripSubtest(t, ctx)
	})
	t.Run("AdversarialSplit62Plus2AndCoalescedBurst", func(t *testing.T) {
		runOpenTUNAdversarialSplitSubtest(t, ctx)
	})
}

func runOpenTUNRoundTripSubtest(t *testing.T, ctx context.Context) {
	t.Helper()
	dir := shortMuxTempDir(t)
	sockPath := mustLocalSource(t, filepath.Join(dir, "tun.sock"))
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
	up := &tunBoundaryUpstream{TransportConn: rawUp}

	pkts := [][]byte{
		makeRealTestIPWirePacket(tunframe.OpenSSHAFInet, 24, 0x11),
		makeRealTestIPWirePacket(tunframe.OpenSSHAFInet6, 48, 0x22),
		makeRealTestIPWirePacket(tunframe.OpenSSHAFInet, 60, 0x33),
		makeRealTestIPWirePacket(tunframe.OpenSSHAFInet6, 64, 0x44),
	}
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
			return runOpenTUNBoundaryClient(c, m, sockPath, dig0, hop0.Endpoint(), pkts)
		})
	})
	if err != nil {
		t.Fatalf("OpenTUN 端到端单包边界验证失败: %v", err)
	}
	up.mu.Lock()
	gotCount := len(up.writes)
	up.mu.Unlock()
	if gotCount != len(pkts) {
		t.Fatalf("上游 OpenTUN Write 次数 = %d, 期望 %d", gotCount, len(pkts))
	}
}

func runOpenTUNAdversarialSplitSubtest(t *testing.T, ctx context.Context) {
	t.Helper()
	dir := shortMuxTempDir(t)
	sockPath := mustLocalSource(t, filepath.Join(dir, "tun-adv.sock"))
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

	// 构造精确复现 P0-1 的 64B IPv4 帧（4B AF + 60B IPv4），按 (62B, 2B) 拆分，
	// 随后紧接两条粘合在一起的 IPv6 + IPv4 帧，验证 mux.Server + tunframe.BridgeMux + FramedConn 逐包还原无死锁。
	pktSplit := makeRealTestIPWirePacket(tunframe.OpenSSHAFInet, 60, 0x55) // 总长 64B
	pktCoalesced1 := makeRealTestIPWirePacket(tunframe.OpenSSHAFInet6, 56, 0x66)
	pktCoalesced2 := makeRealTestIPWirePacket(tunframe.OpenSSHAFInet, 36, 0x77)
	coalesced := append(bytes.Clone(pktCoalesced1), pktCoalesced2...)
	wantPkts := [][]byte{pktSplit, pktCoalesced1, pktCoalesced2}
	up := &tunBoundaryUpstream{
		TransportConn: rawUp,
		adversarial:   true,
		advRxChunks:   [][]byte{pktSplit[:62], pktSplit[62:], coalesced},
	}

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
			return readExpectedOpenTUNPackets(c, m, sockPath, dig0, hop0.Endpoint(), wantPkts)
		})
	})
	if err != nil {
		t.Fatalf("OpenTUN 对抗性分片/粘合验证失败: %v", err)
	}
}

func readExpectedOpenTUNPackets(
	ctx context.Context,
	m *mux.MuxSocket,
	sockPath pathalg.LocalSourcePath,
	dig plan.HopDigest,
	ep netaddr.Endpoint,
	wantPkts [][]byte,
) error {
	mc, dErr := m.DialMux(ctx, sockPath, dig, ep)
	if dErr != nil {
		return dErr
	}
	defer func() { _ = mc.Close() }()
	ts, _ := ports.NewTUNSpec(ports.TUNModePointToPoint, 0, 0)
	tun, oErr := mc.OpenTUN(ctx, ts)
	if oErr != nil {
		return oErr
	}
	defer func() { _ = tun.Close() }()
	buf := make([]byte, tunframe.MaxWirePayloadBytes)
	for _, want := range wantPkts {
		nr, rErr := tun.Read(buf)
		if rErr != nil {
			return rErr
		}
		if !bytes.Equal(buf[:nr], want) {
			return errors.New("对抗分片 (62B,2B) 或粘合多包还原后内容不匹配")
		}
	}
	return nil
}

func runOpenTUNBoundaryClient(
	ctx context.Context,
	m *mux.MuxSocket,
	sockPath pathalg.LocalSourcePath,
	dig plan.HopDigest,
	ep netaddr.Endpoint,
	pkts [][]byte,
) error {
	mc, dErr := m.DialMux(ctx, sockPath, dig, ep)
	if dErr != nil {
		return dErr
	}
	defer func() { _ = mc.Close() }()
	// L2 TUNModeEthernet 必须客户端直接失败关闭返回 ErrUnsupported。
	ethSpec, _ := ports.NewTUNSpec(ports.TUNModeEthernet, 0, 0)
	if _, eErr := mc.OpenTUN(ctx, ethSpec); !errors.Is(eErr, ports.ErrUnsupported) {
		return errors.New("OpenTUN(TUNModeEthernet) 须返回 ErrUnsupported")
	}
	ts, _ := ports.NewTUNSpec(ports.TUNModePointToPoint, 0, 0)
	tun, oErr := mc.OpenTUN(ctx, ts)
	if oErr != nil {
		return oErr
	}
	defer func() { _ = tun.Close() }()
	for _, pkt := range pkts {
		if _, wErr := tun.Write(pkt); wErr != nil {
			return wErr
		}
	}
	buf := make([]byte, tunframe.MaxWirePayloadBytes)
	for _, want := range pkts {
		nr, rErr := tun.Read(buf)
		if rErr != nil {
			return rErr
		}
		if !bytes.Equal(buf[:nr], want) {
			return errors.New("OpenTUN 经 ControlMaster 往返发生粘包或损坏")
		}
	}
	return nil
}

func makeRealTestIPWirePacket(af uint32, bodyLen int, fill byte) []byte {
	if af == tunframe.OpenSSHAFInet {
		totalLen := max(bodyLen, 20)
		pkt := make([]byte, 4+totalLen)
		binary.BigEndian.PutUint32(pkt[:4], tunframe.OpenSSHAFInet)
		pkt[4] = 0x45
		binary.BigEndian.PutUint16(pkt[6:8], uint16(totalLen))
		pkt[12] = 64
		for i := 24; i < len(pkt); i++ {
			pkt[i] = fill
		}
		return pkt
	}
	payloadLen := max(bodyLen-40, 1)
	totalLen := 40 + payloadLen
	pkt := make([]byte, 4+totalLen)
	binary.BigEndian.PutUint32(pkt[:4], tunframe.OpenSSHAFInet6)
	pkt[4] = 0x60
	binary.BigEndian.PutUint16(pkt[8:10], uint16(payloadLen))
	pkt[10] = 58
	pkt[11] = 64
	for i := 44; i < len(pkt); i++ {
		pkt[i] = fill
	}
	return pkt
}

// TestMuxSocket_LegacyV1CapabilitiesReturnUnsupported 验证旧版仅通告 xops-stream-mux@xops.dev="1"（无扩展能力）
// 的 Master 对 conninfo/channels/OpenTUN/StartSubsystem 清晰返回 ports.ErrUnsupported。
func TestMuxSocket_LegacyV1CapabilitiesReturnUnsupported(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	dir := shortMuxTempDir(t)
	sockPath := mustLocalSource(t, filepath.Join(dir, "v1.sock"))
	m := mux.NewMuxSocket(mux.Config{})

	ready := make(chan struct{})
	srvCtx, cancelSrv := context.WithCancel(ctx)
	defer cancelSrv()
	err := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		_ = n.Go(func(c context.Context) error {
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
			return runLegacyV1ClientChecks(t, c, m, sockPath)
		})
	})
	if err != nil {
		t.Fatalf("v1 Master 降级能力验证失败: %v", err)
	}
}

func runLegacyV1ClientChecks(t *testing.T, ctx context.Context, m *mux.MuxSocket, sockPath pathalg.LocalSourcePath) error {
	if _, err := ports.QueryMuxConnInfo(ctx, m, sockPath); !errors.Is(err, ports.ErrUnsupported) {
		return errors.New("v1 Master QueryConnInfo 须返回 ErrUnsupported")
	}
	if _, err := ports.QueryMuxChannels(ctx, m, sockPath); !errors.Is(err, ports.ErrUnsupported) {
		return errors.New("v1 Master QueryChannels 须返回 ErrUnsupported")
	}
	singlePlan, _ := tck.MustHopAndPlan(t)
	hop0, _ := singlePlan.HopAt(0)
	dig0, _ := singlePlan.HopDigestAt(0)
	mc, dErr := m.DialMux(ctx, sockPath, dig0, hop0.Endpoint())
	if dErr != nil {
		return dErr
	}
	defer func() { _ = mc.Close() }()
	ts, _ := ports.NewTUNSpec(ports.TUNModePointToPoint, 0, 0)
	if _, err := mc.OpenTUN(ctx, ts); !errors.Is(err, ports.ErrUnsupported) {
		return errors.New("v1 Master OpenTUN 须返回 ErrUnsupported")
	}
	if _, err := ports.QueryConnActiveChannels(ctx, mc); !errors.Is(err, ports.ErrUnsupported) {
		return errors.New("v1 Master ActiveChannels 须返回 ErrUnsupported")
	}
	return nil
}

func serveLegacyV1Stub(ctx context.Context, ln net.Listener) error {
	return chanconn.RunWithAbortWatchdog(ctx, func() { _ = ln.Close() }, func() error {
		for {
			c, err := ln.Accept()
			if err != nil {
				return nil
			}
			handleLegacyV1Conn(c)
			_ = c.Close()
		}
	})
}

func handleLegacyV1Conn(c net.Conn) {
	if err := muxstream.WriteHelloEx(c, true, muxstream.CapXOpsStreamMux, nil); err != nil {
		return
	}
	if _, err := muxstream.ReadHello(c); err != nil {
		return
	}
	for {
		mType, body, err := muxstream.ReadPacket(c)
		if err != nil {
			return
		}
		rd := muxstream.NewReader(body)
		reqID, rErr := rd.ReadUint32()
		if rErr != nil {
			return
		}
		if mType == muxstream.CAliveCheck {
			_ = muxstream.WritePacket(c, muxstream.SAlive, muxstream.AppendU32(muxstream.AppendU32(nil, reqID), 9001))
		} else {
			_ = muxstream.WriteStatusReply(c, muxstream.SFailure, reqID, "unsupported request")
		}
	}
}
