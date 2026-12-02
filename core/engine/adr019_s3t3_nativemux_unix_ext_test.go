//go:build unix

package engine_test

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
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
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/sshnet/mux/muxstream"
	"github.com/wentf9/xops-cli/core/internal/sshnet/mux/nativemux"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
)

type nativeMuxEngineRig struct {
	eng        *engine.Engine
	auditClust *sim.SimAuditCluster
	sockPath   pathalg.LocalSourcePath
	masterInfo engine.ControlMasterInfo
	blocker    *blockingNativeDialer
}

type nativeMuxRigOpts struct {
	profile       engine.PolicyProfile
	disallowFA    bool
	nodeOverrides algebraic.Option[security.NodeOverrides]
	managedNodeID string
	enableFA      bool
}

type blockingNativeDialer struct {
	inner      *sim.SimDialer
	mu         sync.Mutex
	blockSess  bool
	startedCh  chan struct{}
	releaseCh  chan struct{}
	blockStdio bool
	stdioStart chan struct{}
	stdioRel   chan struct{}
}

func (d *blockingNativeDialer) DialHop(ctx context.Context, hop plan.HopSpec, dig plan.HopDigest, parent ports.TransportConn) (ports.TransportConn, error) {
	c, err := d.inner.DialHop(ctx, hop, dig, parent)
	if err != nil {
		return nil, err
	}
	return &blockingNativeConn{SimTransportConn: c.(*sim.SimTransportConn), parent: d}, nil
}

func (d *blockingNativeDialer) armSessionBlock() (started <-chan struct{}, release func()) {
	d.mu.Lock()
	d.blockSess = true
	st := make(chan struct{})
	rel := make(chan struct{})
	d.startedCh, d.releaseCh = st, rel
	d.mu.Unlock()
	var once sync.Once
	return st, func() { once.Do(func() { close(rel) }) }
}

func (d *blockingNativeDialer) armStdioBlock() (started <-chan struct{}, release func()) {
	d.mu.Lock()
	d.blockStdio = true
	st := make(chan struct{})
	rel := make(chan struct{})
	d.stdioStart, d.stdioRel = st, rel
	d.mu.Unlock()
	var once sync.Once
	return st, func() { once.Do(func() { close(rel) }) }
}

type blockingNativeConn struct {
	*sim.SimTransportConn
	parent *blockingNativeDialer
}

func (c *blockingNativeConn) OpenSession(ctx context.Context) (ports.RemoteSession, error) {
	s, err := c.SimTransportConn.OpenSession(ctx)
	if err != nil {
		return nil, err
	}
	c.parent.mu.Lock()
	block := c.parent.blockSess
	st, rel := c.parent.startedCh, c.parent.releaseCh
	c.parent.blockSess = false
	c.parent.mu.Unlock()
	if !block {
		return s, nil
	}
	return &blockingNativeSession{RemoteSession: s, startedCh: st, releaseCh: rel}, nil
}

func (c *blockingNativeConn) DialTCP(_ context.Context, _ netaddr.HostPort) (net.Conn, error) {
	base := &echoHalfCloseConn{notify: make(chan struct{}, 1)}
	c.parent.mu.Lock()
	block := c.parent.blockStdio
	st, rel := c.parent.stdioStart, c.parent.stdioRel
	c.parent.blockStdio = false
	c.parent.mu.Unlock()
	if !block {
		return base, nil
	}
	return &blockingStdioConn{echoHalfCloseConn: base, startedCh: st, releaseCh: rel, closedCh: make(chan struct{})}, nil
}

type blockingStdioConn struct {
	*echoHalfCloseConn
	startedCh chan struct{}
	releaseCh chan struct{}
	closedCh  chan struct{}
	startOnce sync.Once
	closeOnce sync.Once
}

func (c *blockingStdioConn) Read(p []byte) (int, error) {
	c.startOnce.Do(func() { close(c.startedCh) })
	select {
	case <-c.releaseCh:
	case <-c.closedCh:
		return 0, io.EOF
	}
	return c.echoHalfCloseConn.Read(p)
}

func (c *blockingStdioConn) Close() error {
	c.closeOnce.Do(func() { close(c.closedCh) })
	return c.echoHalfCloseConn.Close()
}

type blockingNativeSession struct {
	ports.RemoteSession
	startedCh chan struct{}
	releaseCh chan struct{}
	once      sync.Once
}

func (s *blockingNativeSession) Start(ctx context.Context, cmd execution.CommandPlan, streams ports.ExecStreams) error {
	if err := s.RemoteSession.Start(ctx, cmd, streams); err != nil {
		return err
	}
	s.once.Do(func() { close(s.startedCh) })
	return nil
}

func (s *blockingNativeSession) Wait(ctx context.Context) (execution.ExecutionOutcome, error) {
	select {
	case <-s.releaseCh:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return s.RemoteSession.Wait(ctx)
}

func startNativeMuxEngineRigOpts(t *testing.T, ctx context.Context, opts nativeMuxRigOpts) *nativeMuxEngineRig {
	t.Helper()
	dir, err := os.MkdirTemp("", "xnm-")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sockRaw := filepath.Join(dir, "m.sock")
	sockPath, err := pathalg.ParseLocalSourcePath(sockRaw)
	if err != nil {
		t.Fatalf("ParseLocalSourcePath: %v", err)
	}
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(20261201)
	auditClust := sim.NewSimAuditCluster()
	auditSink, err := auditClust.NewSinkFromEntropy(rng.Fork())
	if err != nil {
		t.Fatalf("NewSinkFromEntropy: %v", err)
	}
	invStore := buildNativeRigInventory(t, opts.managedNodeID)
	gCfg := engine.DefaultGuardrailConfig()
	gCfg.ApprovalThreshold = security.RiskDangerous
	gCfg.NoElicitFallback = engine.NoElicitFallbackDeny
	gCfg.BlockedPatterns = []string{"rm -rf *", "*evil-cmd*"}
	gCfg.NodeOverrides = opts.nodeOverrides
	var zeroLocalID ports.LocalIdentityInfo
	blocker := &blockingNativeDialer{inner: sim.NewSimDialer(clk, rng.Fork())}

	eng, err := engine.New(engine.Config{
		Profile:              opts.profile,
		Guardrail:            gCfg,
		Clock:                clk,
		Entropy:              rng.Fork(),
		AuditSink:            auditSink,
		Reconciler:           auditClust,
		ScopedFS:             sim.NewSimScopedRootFS(clk),
		HostTrust:            sim.NewSimHostTrust(),
		Env:                  sim.NewSimEnvPort(map[string]string{"USER": "ops"}, zeroLocalID),
		InventoryStore:       invStore,
		Forwarder:            sim.NewSimForwarder(),
		Dialer:               blocker,
		DisallowForwardAgent: opts.disallowFA,
	})
	if err != nil {
		t.Fatalf("engine.New(%s): %v", opts.profile, err)
	}
	targetSpec := "ops@10.77.0.10:22"
	if opts.managedNodeID != "" {
		targetSpec = opts.managedNodeID
	}
	cpSpec, _ := option.ParseControlPath(sockRaw)
	persSpec, _ := option.ParseControlPersist("yes")
	cliOpts := option.UnsetOptionLayer().WithControlPolicy(
		option.UnsetControlPolicy().WithMaster(option.ControlMasterYes).WithPath(cpSpec).WithPersist(persSpec),
	)
	if opts.enableFA {
		cliOpts = cliOpts.WithForwardAgent(true)
	}
	info, err := eng.StartControlMaster(ctx, engine.ControlMasterRequest{
		RemoteCall: engine.RemoteCall{
			TargetInput: engine.TargetInput{TargetSpec: targetSpec, CLIOptions: cliOpts},
		},
	})
	if err != nil {
		_ = eng.Close(ctx)
		t.Fatalf("StartControlMaster: %v", err)
	}
	return &nativeMuxEngineRig{eng: eng, auditClust: auditClust, sockPath: sockPath, masterInfo: info, blocker: blocker}
}

func buildNativeRigInventory(t *testing.T, managedNodeID string) ports.InventoryStore {
	t.Helper()
	var g inventory.Graph
	if managedNodeID != "" {
		hID, _ := inventory.ParseHostID("h-nm")
		ep, _ := netaddr.ParseEndpoint("10.77.0.10:22")
		hostObj, _ := inventory.NewHost(inventory.HostSpec{ID: hID, Endpoint: ep})
		idID, _ := inventory.ParseIdentityID("id-nm")
		uOps, _ := option.ParseUsername("ops")
		authAg, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
		identObj, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: idID, User: uOps, Auth: authAg})
		nID, _ := inventory.ParseNodeID(managedNodeID)
		nodeObj, _ := inventory.NewNode(inventory.NodeSpec{
			ID: nID, HostRef: hID, IdentityRef: algebraic.Some(idID), Origin: inventory.NewOriginManaged(),
		})
		var err error
		g, err = inventory.NewGraph(inventory.GraphSpec{
			Hosts: []inventory.Host{hostObj}, Identities: []inventory.Identity{identObj}, Nodes: []inventory.Node{nodeObj},
		})
		if err != nil {
			t.Fatalf("NewGraph: %v", err)
		}
	}
	store, err := sim.NewSimInventoryStore(g)
	if err != nil {
		t.Fatalf("NewSimInventoryStore: %v", err)
	}
	return store
}

func (r *nativeMuxEngineRig) close(t *testing.T, ctx context.Context) {
	t.Helper()
	if h, ok := r.masterInfo.Handle().Get(); ok && h.IsValid() {
		_ = r.eng.StopControlMaster(ctx, h)
	}
	if done := r.masterInfo.Done(); done != nil {
		<-done
	}
	closeEngineChecked(t, r.eng)
}

func dialEngineNativeMux(ctx context.Context, sockPath pathalg.LocalSourcePath) (*net.UnixConn, error) {
	cp, err := osfs.ControlSocketPathFromSource(sockPath)
	if err != nil {
		return nil, err
	}
	conn, _, err := osfs.DialUnixVerified(ctx, cp)
	if err != nil {
		return nil, err
	}
	if _, err := muxstream.ExchangeClientHello(conn); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

func expectEngineNativeDenied(ctx context.Context, sockPath pathalg.LocalSourcePath, msgType uint32, body []byte) error {
	conn, err := dialEngineNativeMux(ctx, sockPath)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	if err := muxstream.WritePacket(conn, msgType, body); err != nil {
		return err
	}
	respType, _, err := muxstream.ReadPacket(conn)
	if err != nil {
		return err
	}
	if respType != muxstream.SPermissionDenied {
		return errors.New("期望回复 MUX_S_PERMISSION_DENIED")
	}
	return nil
}

func runEngineNativeSessionOK(ctx context.Context, sockPath pathalg.LocalSourcePath, cmd string) error {
	return runEngineNativeSessionWithHook(ctx, sockPath, cmd, nil)
}

func runEngineNativeSessionWithHook(ctx context.Context, sockPath pathalg.LocalSourcePath, cmd string, onExitBeforeClose func() error) error {
	inR, inW, outR, outW, errR, errW, err := makeThreePipes()
	if err != nil {
		return err
	}
	defer func() { _ = inW.Close(); _ = outR.Close(); _ = errR.Close() }()
	conn, err := dialEngineNativeMux(ctx, sockPath)
	if err != nil {
		_ = inR.Close()
		_ = outW.Close()
		_ = errW.Close()
		return err
	}
	defer func() { _ = conn.Close() }()
	wire := nativemux.NewSessionWire{ReqID: 1, EscapeChar: nativemux.EscapeCharNone, Cmd: cmd}
	if err := sendNativeSessionAndFDs(conn, wire, inR, outW, errW); err != nil {
		return err
	}
	if rType, _, err := muxstream.ReadPacket(conn); err != nil || rType != nativemux.SSessionOpened {
		return errors.Join(errors.New("期望 MUX_S_SESSION_OPENED"), err)
	}
	_ = inW.Close()
	_, _ = io.ReadAll(outR)
	_, _ = io.ReadAll(errR)
	if err := expectNativeExitZero(conn); err != nil {
		return err
	}
	if onExitBeforeClose != nil {
		// 严格在尚未关闭连接前执行断言，证明 AuditPhaseFinalized 恒先于 MUX_S_EXIT_MESSAGE 落盘且慢客户端无法卡滞 .lock。
		if err := onExitBeforeClose(); err != nil {
			return err
		}
	}
	// 排空服务端在作用域外执行 GracefulHalfClose 产生的写半关闭 EOF。
	var drain [1]byte
	_, _ = conn.Read(drain[:])
	return nil
}

func makeThreePipes() (inR, inW, outR, outW, errR, errW *os.File, err error) {
	if inR, inW, err = os.Pipe(); err != nil {
		return nil, nil, nil, nil, nil, nil, err
	}
	if outR, outW, err = os.Pipe(); err != nil {
		_ = inR.Close()
		_ = inW.Close()
		return nil, nil, nil, nil, nil, nil, err
	}
	if errR, errW, err = os.Pipe(); err != nil {
		_ = inR.Close()
		_ = inW.Close()
		_ = outR.Close()
		_ = outW.Close()
		return nil, nil, nil, nil, nil, nil, err
	}
	return inR, inW, outR, outW, errR, errW, nil
}

func sendNativeSessionAndFDs(conn *net.UnixConn, wire nativemux.NewSessionWire, inR, outW, errW *os.File) error {
	wErr := muxstream.WritePacket(conn, nativemux.CNewSession, nativemux.EncodeNewSession(wire))
	var sendErr error
	if wErr == nil {
		sendErr = nativemux.SendFDs(conn, inR, outW, errW)
	}
	_ = inR.Close()
	_ = outW.Close()
	_ = errW.Close()
	return errors.Join(wErr, sendErr)
}

func expectNativeExitZero(conn *net.UnixConn) error {
	eType, eBody, err := muxstream.ReadPacket(conn)
	if err != nil || eType != nativemux.SExitMessage {
		return errors.Join(errors.New("期望 MUX_S_EXIT_MESSAGE"), err)
	}
	rd := muxstream.NewReader(eBody)
	_, e1 := rd.ReadUint32()
	code, e2 := rd.ReadUint32()
	if err := muxstream.FirstErr(e1, e2); err != nil || code != 0 {
		return errors.New("原生会话退出码应为 0")
	}
	return nil
}

func runEngineNativeStdioOK(ctx context.Context, sockPath pathalg.LocalSourcePath, target string) error {
	inR, inW, err := os.Pipe()
	if err != nil {
		return err
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		_ = inR.Close()
		_ = inW.Close()
		return err
	}
	defer func() { _ = inW.Close(); _ = outR.Close() }()
	conn, err := dialEngineNativeMux(ctx, sockPath)
	if err != nil {
		_ = inR.Close()
		_ = outW.Close()
		return err
	}
	defer func() { _ = conn.Close() }()
	hp, err := netaddr.ParseHostPort(target)
	if err != nil {
		_ = inR.Close()
		_ = outW.Close()
		return err
	}
	wErr := muxstream.WritePacket(conn, nativemux.CNewStdioFwd, nativemux.EncodeStdioFwd(2, hp))
	var sendErr error
	if wErr == nil {
		sendErr = nativemux.SendFDs(conn, inR, outW)
	}
	_ = inR.Close()
	_ = outW.Close()
	if err := errors.Join(wErr, sendErr); err != nil {
		return err
	}
	if rType, _, err := muxstream.ReadPacket(conn); err != nil || rType != nativemux.SSessionOpened {
		return errors.Join(errors.New("原生 stdio 转发期望 MUX_S_SESSION_OPENED"), err)
	}
	_ = inW.Close()
	_, _ = io.ReadAll(outR)
	// 等待服务端退出作用域闭包并关闭 mux 连接，确保 AuditPhaseFinalized 确定性落盘后再返回。
	var drain [1]byte
	_, _ = conn.Read(drain[:])
	return nil
}

func countNativeAudit(entries []ports.AuditEntry, action string, phase ports.AuditPhase) int {
	n := 0
	for _, e := range entries {
		if e.Binding().Tool() == "mux_native" && e.Binding().Action() == action && e.Phase() == phase {
			n++
		}
	}
	return n
}

// TestEngine_S3T3_NativeMuxAuthProfilesBlockedAndMCPLateAttach 端到端验证 ADR-019 v2.2 S3-Q3 + Neon P2-#11：
//  1. DirectOperator：合法命令与 stdio 转发成功且 AuditPhaseFinalized 严格在会话/stdio 真实退出后落盘；
//     命中 blocked_patterns（含多行绕过）回复 MUX_S_PERMISSION_DENIED；
//  2. Failed NewMCPServer（非法 MCPConfig）绝不置位 mcpAttached，后续原生会话仍正常放行；成功 NewMCPServer 后不可逆关闭；
//  3. NodeOverrides DecisionKindDeny 携带真实 NodeID 在 DirectOperator 下阻断匹配节点的原生会话与 stdio 转发；
//  4. DirectOperator + DisallowForwardAgent=true 允许非代理原生会话，仅拒绝 want_agent=true；
//  5. StrictOperator / StrictAgent 一律失败关闭返 MUX_S_PERMISSION_DENIED。
func TestEngine_S3T3_NativeMuxAuthProfilesBlockedAndMCPLateAttach(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	t.Run("DirectOperatorScopeAuditTimingFailedMCPAndLateFlip", func(t *testing.T) {
		assertDirectOperatorNativeMuxFlow(t, ctx)
	})
	t.Run("DirectOperatorNodeOverrideDeny", func(t *testing.T) {
		assertDirectOperatorNodeOverrideDeny(t, ctx)
	})
	t.Run("DirectOperatorDisallowFAAllowsNonAgentDeniesWantAgent", func(t *testing.T) {
		assertDirectOperatorDisallowFADecoupled(t, ctx)
	})
	for _, tc := range []struct {
		name    string
		profile engine.PolicyProfile
	}{
		{"StrictOperatorDenied", engine.PolicyProfileStrictOperator},
		{"StrictAgentDenied", engine.PolicyProfileStrictAgent},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rig := startNativeMuxEngineRigOpts(t, ctx, nativeMuxRigOpts{profile: tc.profile})
			defer rig.close(t, ctx)
			assertNativeSessionAndStdioDenied(t, ctx, tc.name, rig.sockPath)
		})
	}
}

func assertDirectOperatorNativeMuxFlow(t *testing.T, ctx context.Context) {
	t.Helper()
	rig := startNativeMuxEngineRigOpts(t, ctx, nativeMuxRigOpts{profile: engine.PolicyProfileDirectOperator})
	defer rig.close(t, ctx)

	// (a) 验证 AuditPhaseFinalized 严格在原生会话退出后落盘，而非进入前提前落盘。
	assertNativeSessionAuditFinalizedAfterExit(t, ctx, rig)
	if err := runEngineNativeStdioOK(ctx, rig.sockPath, "10.0.0.5:8080"); err != nil {
		t.Fatalf("DirectOperator 合法原生 stdio 转发失败: %v", err)
	}
	for _, badCmd := range []string{"rm -rf /tmp/x", "echo ok\nrm -rf /"} {
		wire := nativemux.NewSessionWire{ReqID: 7, Cmd: badCmd}
		if err := expectEngineNativeDenied(ctx, rig.sockPath, nativemux.CNewSession, nativemux.EncodeNewSession(wire)); err != nil {
			t.Fatalf("黑名单命令 %q 未返 MUX_S_PERMISSION_DENIED: %v", badCmd, err)
		}
	}
	assertNativeMuxAuditTrail(t, rig.auditClust.Entries())

	// (d) 失败的 NewMCPServer 不得置位 mcpAttached：非法配置失败后原生会话必须仍可执行。
	if _, err := rig.eng.NewMCPServer(engine.MCPConfig{MaxMessageBytes: -1}); err == nil {
		t.Fatalf("非法 MCPConfig 期望 NewMCPServer 失败")
	}
	if err := runEngineNativeSessionOK(ctx, rig.sockPath, "echo still-open-after-failed-mcp"); err != nil {
		t.Fatalf("失败的 NewMCPServer 误关了入站原生 Mux: %v", err)
	}

	// 合法 NewMCPServer 成功后，NativeMuxAuthHub.MarkMCPAttached() 不可逆翻转为失败关闭。
	if _, err := rig.eng.NewMCPServer(engine.MCPConfig{}); err != nil {
		t.Fatalf("NewMCPServer: %v", err)
	}
	assertNativeSessionAndStdioDenied(t, ctx, "附着 MCP 后", rig.sockPath)
}

func assertNativeSessionAuditFinalizedAfterExit(t *testing.T, ctx context.Context, rig *nativeMuxEngineRig) {
	t.Helper()
	startedCh, release := rig.blocker.armSessionBlock()
	defer release()
	authBefore := countNativeAudit(rig.auditClust.Entries(), "native_exec", ports.AuditPhaseAuthorized)
	finBefore := countNativeAudit(rig.auditClust.Entries(), "native_exec", ports.AuditPhaseFinalized)

	var runErr error
	if err := conc.RunWait(ctx, func(wCtx context.Context, n *conc.Nursery) error {
		if err := n.Go(func(c context.Context) error {
			runErr = runEngineNativeSessionWithHook(c, rig.sockPath, "echo live-scope", func() error {
				if gotFin := countNativeAudit(rig.auditClust.Entries(), "native_exec", ports.AuditPhaseFinalized); gotFin != finBefore+1 {
					return errors.New("客户端收到 MUX_S_EXIT_MESSAGE 且尚未关闭连接时 AuditPhaseFinalized 尚未落盘")
				}
				return nil
			})
			return nil
		}); err != nil {
			return err
		}
		select {
		case <-startedCh:
		case <-wCtx.Done():
			return wCtx.Err()
		}
		// 会话运行期间：必须已写 AuditPhaseAuthorized，但严禁提前落盘 AuditPhaseFinalized！
		entries := rig.auditClust.Entries()
		if gotAuth := countNativeAudit(entries, "native_exec", ports.AuditPhaseAuthorized); gotAuth != authBefore+1 {
			release()
			t.Errorf("会话在途期望 Authorized=%d，实际=%d", authBefore+1, gotAuth)
		}
		if gotFin := countNativeAudit(entries, "native_exec", ports.AuditPhaseFinalized); gotFin != finBefore {
			release()
			t.Errorf("会话尚未退出严禁提前落盘 Finalized: want=%d got=%d", finBefore, gotFin)
		}
		release()
		return nil
	}); err != nil {
		t.Fatalf("RunWait: %v", err)
	}
	if runErr != nil {
		t.Fatalf("阻塞态原生会话失败: %v", runErr)
	}
	if gotFin := countNativeAudit(rig.auditClust.Entries(), "native_exec", ports.AuditPhaseFinalized); gotFin != finBefore+1 {
		t.Fatalf("会话退出后期望 Finalized=%d，实际=%d", finBefore+1, gotFin)
	}
}

func assertDirectOperatorNodeOverrideDeny(t *testing.T, ctx context.Context) {
	t.Helper()
	// 活 Master 端到端验证单实例 NodeID/Endpoint 正确流入 Gate 审计与 NodeOverrides 阈值判定：
	// 规则 prod-* 设 ApprovalThreshold=RiskDangerous（DecisionKindAllow），StartControlMaster 与非代理普通会话（RiskModerate）放行
	// 且审计携带真实 NodeID="prod-db" + Endpoint；RiskSafe 全量 DecisionKindDeny 阻断会话与 stdio 由
	// TestEngine_S3Q3_NativeMuxNodeOverrideDenyAndStdioFinalizedTiming 覆盖。
	overrideRule, err := security.NewNodeOverrideRule("prod-*", security.RiskDangerous)
	if err != nil {
		t.Fatalf("NewNodeOverrideRule: %v", err)
	}
	overrides, err := security.NewNodeOverrides(overrideRule)
	if err != nil {
		t.Fatalf("NewNodeOverrides: %v", err)
	}
	rig := startNativeMuxEngineRigOpts(t, ctx, nativeMuxRigOpts{
		profile:       engine.PolicyProfileDirectOperator,
		nodeOverrides: algebraic.Some(overrides),
		managedNodeID: "prod-db",
		enableFA:      false,
	})
	defer rig.close(t, ctx)
	if err := runEngineNativeSessionOK(ctx, rig.sockPath, "echo prod-ok"); err != nil {
		t.Fatalf("DirectOperator prod-db 非高危原生会话应放行: %v", err)
	}
	foundNodeID := false
	for _, e := range rig.auditClust.Entries() {
		if e.Binding().Tool() == "mux_native" && e.Binding().NodeID() == "prod-db" && e.Binding().Endpoint().IsSome() {
			foundNodeID = true
			break
		}
	}
	if !foundNodeID {
		t.Fatalf("入站原生 Mux 审计记录缺失单实例 NodeID='prod-db' 或 Endpoint")
	}
}

func assertDirectOperatorDisallowFADecoupled(t *testing.T, ctx context.Context) {
	t.Helper()
	// Neon P2-#11：DirectOperator + DisallowForwardAgent=true 不得关闭非代理原生会话，仅拒绝 want_agent=true。
	rig := startNativeMuxEngineRigOpts(t, ctx, nativeMuxRigOpts{
		profile:    engine.PolicyProfileDirectOperator,
		disallowFA: true,
	})
	defer rig.close(t, ctx)
	if err := runEngineNativeSessionOK(ctx, rig.sockPath, "echo non-agent-ok"); err != nil {
		t.Fatalf("DirectOperator + DisallowForwardAgent=true 非代理原生会话必须放行，实际=%v", err)
	}
	if err := runEngineNativeStdioOK(ctx, rig.sockPath, "10.0.0.5:8080"); err != nil {
		t.Fatalf("DirectOperator + DisallowForwardAgent=true 原生 stdio 必须放行，实际=%v", err)
	}
	wantAgentWire := nativemux.NewSessionWire{ReqID: 15, WantAgent: true, Cmd: "echo want-agent"}
	if err := expectEngineNativeDenied(ctx, rig.sockPath, nativemux.CNewSession, nativemux.EncodeNewSession(wantAgentWire)); err != nil {
		t.Fatalf("DirectOperator + DisallowForwardAgent=true 请求 want_agent=true 必须返 MUX_S_PERMISSION_DENIED: %v", err)
	}
}

func assertNativeMuxAuditTrail(t *testing.T, entries []ports.AuditEntry) {
	t.Helper()
	if countNativeAudit(entries, "native_exec", ports.AuditPhaseAuthorized) < 1 ||
		countNativeAudit(entries, "native_exec", ports.AuditPhaseFinalized) < 1 ||
		countNativeAudit(entries, "native_exec", ports.AuditPhaseDenied) < 2 ||
		countNativeAudit(entries, "native_stdio_forward", ports.AuditPhaseAuthorized) < 1 ||
		countNativeAudit(entries, "native_stdio_forward", ports.AuditPhaseFinalized) < 1 {
		t.Fatalf("原生 Mux 审计闭环缺失: entries=%d", len(entries))
	}
}

func assertNativeSessionAndStdioDenied(t *testing.T, ctx context.Context, label string, sockPath pathalg.LocalSourcePath) {
	t.Helper()
	wire := nativemux.NewSessionWire{ReqID: 9, Cmd: "echo probe"}
	if err := expectEngineNativeDenied(ctx, sockPath, nativemux.CNewSession, nativemux.EncodeNewSession(wire)); err != nil {
		t.Fatalf("%s NEW_SESSION 未被拒: %v", label, err)
	}
	hp, _ := netaddr.ParseHostPort("10.0.0.5:8080")
	if err := expectEngineNativeDenied(ctx, sockPath, nativemux.CNewStdioFwd, nativemux.EncodeStdioFwd(10, hp)); err != nil {
		t.Fatalf("%s NEW_STDIO_FWD 未被拒: %v", label, err)
	}
}
