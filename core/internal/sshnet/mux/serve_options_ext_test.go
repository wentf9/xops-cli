package mux_test

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/sshnet/mux"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck"
)

type recordingBindForwarder struct {
	inner    ports.ForwarderPort
	lastOpts ports.ForwardBindOptions
}

func (f *recordingBindForwarder) StartForward(ctx context.Context, transport ports.TunnelTransport, spec ports.ForwardSpec, opts ports.ForwardBindOptions) (ports.ForwardHandle, error) {
	f.lastOpts = opts
	return f.inner.StartForward(ctx, transport, spec, opts)
}

type concurrentMasterFixture struct {
	userA, userB option.Username
	agA          inventory.AgentSpec
	restrictedFB ports.ForwardBindOptions
	optsA, optsB ports.MuxServeOptions
}

func newConcurrentMasterFixture(t *testing.T, singlePlan plan.SealedConnectionPlan, hop0 plan.HopSpec) concurrentMasterFixture {
	t.Helper()
	userA, _ := option.ParseUsername("alice")
	userB, _ := option.ParseUsername("bob")
	agA, _ := inventory.ParseAgentSpec("/run/alice-agent.sock")
	persistA, _ := option.TimeoutControlPersist(algebraic.FromStdDuration(120 * time.Second))
	restrictedFB, err := ports.NewForwardBindOptions(ports.ForwardBindOptionsSpec{
		GatewayPorts:          option.GatewayPortsNo,
		StreamLocalBindUnlink: algebraic.Some(false),
	})
	if err != nil {
		t.Fatalf("NewForwardBindOptions: %v", err)
	}
	optsA, errA := ports.NewMuxServeOptions(ports.MuxServeOptionsSpec{
		NodeID:              "node-a",
		Endpoint:            hop0.Endpoint(),
		PlanDigest:          algebraic.Some(singlePlan.PlanDigest()),
		User:                algebraic.Some(userA),
		HopCount:            3,
		Persist:             persistA,
		ForwardAgentEnabled: true,
		ForwardAgentBound:   algebraic.Some(agA),
		ForwardBindOptions:  algebraic.Some(restrictedFB),
	})
	optsB, errB := ports.NewMuxServeOptions(ports.MuxServeOptionsSpec{
		NodeID:              "node-b",
		Endpoint:            hop0.Endpoint(),
		User:                algebraic.Some(userB),
		HopCount:            1,
		ForwardAgentEnabled: false,
		DisallowNativeMux:   true,
	})
	if err := errors.Join(errA, errB); err != nil {
		t.Fatalf("NewMuxServeOptions: %v", err)
	}
	return concurrentMasterFixture{userA: userA, userB: userB, agA: agA, restrictedFB: restrictedFB, optsA: optsA, optsB: optsB}
}

// TestMuxSocket_ServeWithOptions_ConcurrentMasterIsolation 验证 ADR-019 v2.2 S3-Q1：
//   - 单一 *mux.MuxSocket 上并发运行两个 ControlMaster，各自持有独立 ForwardAgentPolicy、
//     MasterMeta（User/HopCount/Persist/PersistRemaining）、Endpoint 与 ForwardBindOptions；
//   - 引擎级 ForwardAgentPolicy.DisallowForwardAgent=true 构成不可削弱上限，即使单实例 opts 置 ForwardAgentEnabled=true 亦强制禁用。
func TestMuxSocket_ServeWithOptions_ConcurrentMasterIsolation(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	dir := shortMuxTempDir(t)
	sockA := mustLocalSource(t, filepath.Join(dir, "master-a.sock"))
	sockB := mustLocalSource(t, filepath.Join(dir, "master-b.sock"))
	clk := sim.NewSimClock(time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC))

	m := mux.NewMuxSocket(mux.Config{Clock: clk, SelfPID: 7001})
	simDialer := sim.NewSimDialer(clk, nil)
	singlePlan, _ := tck.MustHopAndPlan(t)
	hop0, _ := singlePlan.HopAt(0)
	dig0, _ := singlePlan.HopDigestAt(0)
	upA, errA := simDialer.DialHop(ctx, hop0, dig0, nil)
	upB, errB := simDialer.DialHop(ctx, hop0, dig0, nil)
	if err := errors.Join(errA, errB); err != nil {
		t.Fatalf("DialHop: %v", err)
	}
	defer func() { _ = upA.Close(); _ = upB.Close() }()

	fix := newConcurrentMasterFixture(t, singlePlan, hop0)
	fwdA := &recordingBindForwarder{inner: sim.NewSimForwarder()}
	fwdB := &recordingBindForwarder{inner: sim.NewSimForwarder()}
	readyA, readyB := make(chan struct{}), make(chan struct{})

	err := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		_ = n.Go(func(c context.Context) error {
			return m.WithListener(c, sockA, func(ln net.Listener) error {
				close(readyA)
				return ports.ServeMuxWithOptions(c, m, ln, upA, fwdA, fix.optsA)
			})
		})
		_ = n.Go(func(c context.Context) error {
			return m.WithListener(c, sockB, func(ln net.Listener) error {
				close(readyB)
				return ports.ServeMuxWithOptions(c, m, ln, upB, fwdB, fix.optsB)
			})
		})
		return n.Go(func(c context.Context) error {
			return verifyConcurrentMastersClient(c, m, clk, sockA, sockB, readyA, readyB, fwdA, fwdB, fix)
		})
	})
	if err != nil {
		t.Fatalf("双并发 ControlMaster 隔离验证失败: %v", err)
	}
	assertEngineDisallowForwardAgentCeiling(t, ctx, dir, singlePlan, hop0, dig0, fix.optsA)
}

func verifyConcurrentMastersClient(
	ctx context.Context,
	m *mux.MuxSocket,
	clk *sim.SimClock,
	sockA, sockB pathalg.LocalSourcePath,
	readyA, readyB <-chan struct{},
	fwdA, fwdB *recordingBindForwarder,
	fix concurrentMasterFixture,
) error {
	if err := errors.Join(waitSignalOrCancel(ctx, readyA), waitSignalOrCancel(ctx, readyB)); err != nil {
		return err
	}
	defer func() {
		_, _ = m.Control(ctx, mustControlReq(ports.MuxActionExit, sockA))
		_, _ = m.Control(ctx, mustControlReq(ports.MuxActionExit, sockB))
	}()
	if err := verifyConcurrentMasterConnInfos(ctx, m, clk, sockA, sockB, fix); err != nil {
		return err
	}
	if err := verifyConcurrentMasterAgentPolicies(ctx, m, sockA, sockB, fix.agA); err != nil {
		return err
	}
	return verifyConcurrentMasterForwardBinds(ctx, m, sockA, sockB, fwdA, fwdB, fix.restrictedFB)
}

func verifyConcurrentMasterConnInfos(
	ctx context.Context,
	m *mux.MuxSocket,
	clk *sim.SimClock,
	sockA, sockB pathalg.LocalSourcePath,
	fix concurrentMasterFixture,
) error {
	// 先各自执行一次 conninfo 同步，确保双实例 startedAt 均已在 clk.Advance 前落盘。
	if _, err := ports.QueryMuxConnInfo(ctx, m, sockA); err != nil {
		return err
	}
	if _, err := ports.QueryMuxConnInfo(ctx, m, sockB); err != nil {
		return err
	}
	clk.Advance(20 * time.Second)
	infoA, errA := ports.QueryMuxConnInfo(ctx, m, sockA)
	infoB, errB := ports.QueryMuxConnInfo(ctx, m, sockB)
	if err := errors.Join(errA, errB); err != nil {
		return err
	}
	if uA, ok := infoA.User().Get(); !ok || !uA.Equal(fix.userA) || infoA.HopCount() != 3 {
		return errors.New("Master A conninfo User/HopCount 不匹配")
	}
	if rem, ok := infoA.PersistRemaining().Get(); !ok || rem.Std() != 100*time.Second {
		return errors.New("Master A PersistRemaining 计算不匹配")
	}
	if uB, ok := infoB.User().Get(); !ok || !uB.Equal(fix.userB) || infoB.HopCount() != 1 || infoB.PersistRemaining().IsSome() {
		return errors.New("Master B conninfo 元信息不匹配")
	}
	return nil
}

func verifyConcurrentMasterAgentPolicies(
	ctx context.Context,
	m *mux.MuxSocket,
	sockA, sockB pathalg.LocalSourcePath,
	wantBound inventory.AgentSpec,
) error {
	polA, err := m.QueryForwardAgentPolicy(ctx, sockA)
	if err != nil || !polA.EffectiveEnabled() {
		return errors.Join(errors.New("Master A 应通告 ForwardAgentEnabled=true"), err)
	}
	if b, ok := polA.EffectiveBoundAgent().Get(); !ok || !b.Equal(wantBound) {
		return errors.New("Master A BoundAgent 不匹配")
	}
	polB, err := m.QueryForwardAgentPolicy(ctx, sockB)
	if err != nil || polB.EffectiveEnabled() {
		return errors.Join(errors.New("Master B 应通告 ForwardAgentEnabled=false"), err)
	}
	return nil
}

func verifyConcurrentMasterForwardBinds(
	ctx context.Context,
	m *mux.MuxSocket,
	sockA, sockB pathalg.LocalSourcePath,
	fwdA, fwdB *recordingBindForwarder,
	restrictedFB ports.ForwardBindOptions,
) error {
	fwdSpec, _ := ports.NewForwardSpec(ports.ForwardLocal, "127.0.0.1:0", "10.0.0.5:80")
	openA, _ := ports.NewMuxControlRequest(ports.MuxActionForward, sockA, algebraic.Some(fwdSpec))
	openB, _ := ports.NewMuxControlRequest(ports.MuxActionForward, sockB, algebraic.Some(fwdSpec))
	if _, err := m.Control(ctx, openA); err != nil {
		return err
	}
	if _, err := m.Control(ctx, openB); err != nil {
		return err
	}
	if !fwdA.lastOpts.Equal(restrictedFB) {
		return errors.New("Master A COpenFwd 未透传单实例 ForwardBindOptions")
	}
	if !fwdB.lastOpts.Equal(ports.DefaultForwardBindOptions()) {
		return errors.New("Master B COpenFwd 应使用默认 ForwardBindOptions")
	}
	return nil
}

func assertEngineDisallowForwardAgentCeiling(
	t *testing.T,
	ctx context.Context,
	dir string,
	singlePlan plan.SealedConnectionPlan,
	hop0 plan.HopSpec,
	dig0 plan.HopDigest,
	optsEnableFA ports.MuxServeOptions,
) {
	t.Helper()
	_ = singlePlan
	sock := mustLocalSource(t, filepath.Join(dir, "ceiling.sock"))
	m := mux.NewMuxSocket(mux.Config{
		ForwardAgentPolicy: mux.ForwardAgentPolicy{DisallowForwardAgent: true},
	})
	up, err := sim.NewSimDialer(nil, nil).DialHop(ctx, hop0, dig0, nil)
	if err != nil {
		t.Fatalf("DialHop(ceiling): %v", err)
	}
	defer func() { _ = up.Close() }()
	ready := make(chan struct{})
	err = conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		_ = n.Go(func(c context.Context) error {
			return m.WithListener(c, sock, func(ln net.Listener) error {
				close(ready)
				return m.ServeWithOptions(c, ln, up, nil, optsEnableFA)
			})
		})
		return n.Go(func(c context.Context) error {
			if err := waitSignalOrCancel(c, ready); err != nil {
				return err
			}
			defer func() { _, _ = m.Control(c, mustControlReq(ports.MuxActionExit, sock)) }()
			pol, qErr := m.QueryForwardAgentPolicy(c, sock)
			if qErr != nil || pol.EffectiveEnabled() {
				return errors.Join(errors.New("引擎 DisallowForwardAgent 上限必须压制单实例 ForwardAgentEnabled=true"), qErr)
			}
			return nil
		})
	})
	if err != nil {
		t.Fatalf("引擎 DisallowForwardAgent 上限验证失败: %v", err)
	}
}

func mustControlReq(act ports.MuxControlAction, sock pathalg.LocalSourcePath) ports.MuxControlRequest {
	req, err := ports.NewMuxControlRequest(act, sock, algebraic.None[ports.ForwardSpec]())
	if err != nil {
		panic(err)
	}
	return req
}

type capturingDiagSink struct {
	mu      sync.Mutex
	records []ports.DiagnosticRecord
}

func (s *capturingDiagSink) Emit(_ context.Context, rec ports.DiagnosticRecord) {
	s.mu.Lock()
	s.records = append(s.records, rec)
	s.mu.Unlock()
}

func (s *capturingDiagSink) snapshot() []ports.DiagnosticRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]ports.DiagnosticRecord(nil), s.records...)
}

// TestMuxSocket_ServeLegacy_PassengerAgentDiagUsesEffectiveEndpoint 验证 Neon Tiny NIT：
// 旧版 Serve 路径（未显式传 ServeWithOptions.Endpoint）下，resolvePassengerAgent 拒绝或扣留
// 乘客 ForwardAgent 时发出的诊断记录仍携带上游 effectiveEndpoint() 而非空串。
func TestMuxSocket_ServeLegacy_PassengerAgentDiagUsesEffectiveEndpoint(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	dir := shortMuxTempDir(t)
	singlePlan, _ := tck.MustHopAndPlan(t)
	hop0, _ := singlePlan.HopAt(0)
	dig0, _ := singlePlan.HopDigestAt(0)
	wantEP := hop0.Endpoint().String()
	agCustom, _ := inventory.ParseAgentSpec("/run/custom-agent.sock")

	// 场景 1：Master 启用默认代理，乘客不请求代理 -> 触发 "withheld ForwardAgent" 诊断；
	//         乘客请求自定义代理 -> 触发 "rejected passenger ForwardAgent" 诊断。
	sink := &capturingDiagSink{}
	sock := mustLocalSource(t, filepath.Join(dir, "legacy-diag.sock"))
	m := mux.NewMuxSocket(mux.Config{
		ForwardAgentPolicy: mux.ForwardAgentPolicy{Enabled: true},
		DiagnosticSink:     sink,
	})
	up, err := sim.NewSimDialer(nil, nil).DialHop(ctx, hop0, dig0, nil)
	if err != nil {
		t.Fatalf("DialHop: %v", err)
	}
	defer func() { _ = up.Close() }()

	ready := make(chan struct{})
	err = conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		_ = n.Go(func(c context.Context) error {
			return m.WithListener(c, sock, func(ln net.Listener) error {
				close(ready)
				return m.Serve(c, ln, up, nil)
			})
		})
		return n.Go(func(c context.Context) error {
			if wErr := waitSignalOrCancel(c, ready); wErr != nil {
				return wErr
			}
			defer func() { _, _ = m.Control(c, mustControlReq(ports.MuxActionExit, sock)) }()
			return runLegacyPassengerDiagProbes(t, c, m, sock, dig0, hop0, agCustom)
		})
	})
	if err != nil {
		t.Fatalf("旧版 Serve 乘客代理诊断验证失败: %v", err)
	}
	assertPassengerDiagEndpoints(t, sink.snapshot(), wantEP)
}

func runLegacyPassengerDiagProbes(
	t *testing.T,
	ctx context.Context,
	m *mux.MuxSocket,
	sock pathalg.LocalSourcePath,
	dig0 plan.HopDigest,
	hop0 plan.HopSpec,
	agCustom inventory.AgentSpec,
) error {
	t.Helper()
	mc, err := m.DialMux(ctx, sock, dig0, hop0.Endpoint())
	if err != nil {
		return err
	}
	defer func() { _ = mc.Close() }()
	cmd := tck.MustCommandPlan(t, "echo ok")

	s1, err := mc.OpenSession(ctx)
	if err != nil {
		return err
	}
	if err := s1.Start(ctx, cmd, ports.ExecStreams{}); err != nil {
		_ = s1.Close()
		return err
	}
	_, _ = s1.Wait(ctx)
	_ = s1.Close()

	s2, err := mc.OpenSession(ctx)
	if err != nil {
		return err
	}
	_ = s2.Start(ctx, cmd, ports.ExecStreams{ForwardAgent: algebraic.Some(agCustom)})
	_ = s2.Close()
	return nil
}

func assertPassengerDiagEndpoints(t *testing.T, recs []ports.DiagnosticRecord, wantEP string) {
	t.Helper()
	var sawWithheld, sawRejected bool
	for _, r := range recs {
		if strings.Contains(r.Message(), "withheld ForwardAgent") {
			if r.HostLabel() != wantEP {
				t.Fatalf("withheld 诊断 HostLabel=%q，期望 %q", r.HostLabel(), wantEP)
			}
			sawWithheld = true
		}
		if strings.Contains(r.Message(), "rejected passenger ForwardAgent") {
			if r.HostLabel() != wantEP {
				t.Fatalf("rejected 诊断 HostLabel=%q，期望 %q", r.HostLabel(), wantEP)
			}
			sawRejected = true
		}
	}
	if !sawWithheld || !sawRejected {
		t.Fatalf("缺失预期乘客 ForwardAgent 诊断记录: withheld=%v rejected=%v", sawWithheld, sawRejected)
	}
}
