package sim

import (
	"context"
	"errors"
	"net"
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
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck"
)

// TestSim_OpenSSHCompatContracts 验证 ADR-019 新增解析器、诊断接收器、二轮折叠、Askpass 隔离、终端挂起、子系统与 Mux 快照仿真契约。
func TestSim_OpenSSHCompatContracts(t *testing.T) {
	defer goleak.VerifyNone(t)
	t.Run("CanonicalResolver", verifySimCanonicalResolver)
	t.Run("DiagnosticSink", verifySimDiagnosticSink)
	t.Run("CanonicalOpenSSHSource", verifySimCanonicalOpenSSHSource)
	t.Run("InteractionAskpassB3", verifySimInteractionAskpassB3)
	t.Run("TerminalSuspendAndNativeTTY", verifySimTerminalCompat)
	t.Run("SessionSubsystemAndMuxInspect", verifySimSessionAndMuxInspect)
	t.Run("MuxServeOptions", verifySimMuxServeOptions)
}

func verifySimCanonicalResolver(t *testing.T) {
	ctx := context.Background()
	var zeroRes SimCanonicalResolver
	if _, err := zeroRes.LookupHost(ctx, "app.internal"); !errors.Is(err, ErrSimNotInitialized) {
		t.Fatalf("零值 SimCanonicalResolver.LookupHost 须失败关闭: %v", err)
	}
	if _, err := zeroRes.LookupCNAME(ctx, "app.internal"); !errors.Is(err, ErrSimNotInitialized) {
		t.Fatalf("零值 SimCanonicalResolver.LookupCNAME 须失败关闭: %v", err)
	}

	clk := NewSimClock(DefaultBaseTime())
	res := NewSimCanonicalResolver(clk)
	res.SetHost("leaf.prod.internal", "10.1.2.3", "10.1.2.4")
	res.SetCNAMEChain("hop1.internal", "hop2.internal", "leaf.prod.internal")
	res.SetCNAMELoop("loop-a.internal", "loop-b.internal")
	res.SetHostError("err.internal", ErrFaultInjected)

	// 默认单跳模式：LookupCNAME 仅返回下一跳且不含末尾根点，无 CNAME 的主机记录返回自身规范名，LookupHost 沿链追查到底层地址。
	if next, err := res.LookupCNAME(ctx, "HOP1.INTERNAL."); err != nil || next != "hop2.internal" {
		t.Fatalf("单跳 LookupCNAME 异常: (%q, %v)", next, err)
	}
	if self, err := res.LookupCNAME(ctx, "LEAF.PROD.INTERNAL."); err != nil || self != "leaf.prod.internal" {
		t.Fatalf("无 CNAME 主机 LookupCNAME 须返回无末尾根点的规范自身: (%q, %v)", self, err)
	}
	addrs, err := res.LookupHost(ctx, "hop1.internal")
	if err != nil || len(addrs) != 2 || addrs[0] != "10.1.2.3" {
		t.Fatalf("沿 CNAME 链 LookupHost 异常: (%v, %v)", addrs, err)
	}
	// 开启追链模式：LookupCNAME 返回最终规范名，环路触发 ErrLimitExceeded。
	res.SetFollowCNAMEChain(true)
	if leaf, err := res.LookupCNAME(ctx, "hop1.internal"); err != nil || leaf != "leaf.prod.internal" {
		t.Fatalf("追链 LookupCNAME 异常: (%q, %v)", leaf, err)
	}
	if _, err := res.LookupCNAME(ctx, "loop-a.internal"); !errors.Is(err, ports.ErrLimitExceeded) {
		t.Fatalf("CNAME 环路须返回 ErrLimitExceeded，实际: %v", err)
	}
	if _, err := res.LookupHost(ctx, "loop-a.internal"); !errors.Is(err, ports.ErrLimitExceeded) {
		t.Fatalf("LookupHost CNAME 环路须返回 ErrLimitExceeded，实际: %v", err)
	}
	if _, err := res.LookupHost(ctx, "err.internal"); !errors.Is(err, ErrFaultInjected) {
		t.Fatalf("自定义主机错误未生效: %v", err)
	}
	verifySimCanonicalResolverDelayAndFaults(t, ctx, clk, res)
}

func verifySimCanonicalResolverDelayAndFaults(t *testing.T, ctx context.Context, clk *SimClock, res *SimCanonicalResolver) {
	t.Helper()
	res.Faults().InjectOnce("dns.lookup_host", ErrFaultInjected)
	if _, err := res.LookupHost(ctx, "leaf.prod.internal"); !errors.Is(err, ErrFaultInjected) {
		t.Fatalf("dns.lookup_host 故障注入未生效: %v", err)
	}
	res.SetLatency(25 * time.Millisecond)
	err := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(c context.Context) error {
			got, lErr := res.LookupHost(c, "leaf.prod.internal")
			if lErr != nil || len(got) != 2 {
				return errors.New("delayed lookup failed")
			}
			return nil
		}); gErr != nil {
			return gErr
		}
		return n.Go(func(c context.Context) error {
			if wErr := clk.WaitPending(c, 1); wErr != nil {
				return wErr
			}
			clk.Advance(25 * time.Millisecond)
			return nil
		})
	})
	if err != nil {
		t.Fatalf("延迟 LookupHost 失败: %v", err)
	}
	if res.HostLookupCount() == 0 || res.CNAMELookupCount() == 0 || res.LookupCount() != res.HostLookupCount()+res.CNAMELookupCount() || len(res.RecordedQueries()) == 0 {
		t.Fatalf("解析器计数/查询记录异常: host=%d cname=%d queries=%d", res.HostLookupCount(), res.CNAMELookupCount(), len(res.RecordedQueries()))
	}
}

func verifySimDiagnosticSink(t *testing.T) {
	ctx := context.Background()
	var zeroSink SimDiagnosticSink
	r1, _ := ports.NewDiagnosticRecord(ports.DiagnosticRecordSpec{Level: 1, Scope: "dial", Message: "l1"})
	r2, _ := ports.NewDiagnosticRecord(ports.DiagnosticRecordSpec{Level: 2, Scope: "auth", Message: "l2"})
	r3, _ := ports.NewDiagnosticRecord(ports.DiagnosticRecordSpec{Level: 3, Scope: "mux", Message: "l3"})
	zeroSink.Emit(ctx, r1)
	if zeroSink.Count() != 0 || zeroSink.Dropped() != 0 {
		t.Fatal("零值 SimDiagnosticSink 必须安全静默")
	}
	sink := NewSimDiagnosticSink()
	sink.SetMaxLevel(2)
	sink.SetMaxRecords(1)
	sink.Emit(ctx, r3) // 超级别静默过滤，不计入丢弃
	sink.Emit(ctx, r1) // 接收
	sink.Emit(ctx, r2) // 超容量丢弃
	if sink.Count() != 1 || sink.Dropped() != 1 || !sink.Records()[0].Equal(r1) {
		t.Fatalf("SimDiagnosticSink 过滤/容量语义异常: count=%d dropped=%d", sink.Count(), sink.Dropped())
	}
	sink.Reset()
	if sink.Count() != 0 || sink.Dropped() != 0 {
		t.Fatal("Reset 须清空缓冲与丢弃计数")
	}
}

func verifySimCanonicalOpenSSHSource(t *testing.T) {
	ctx := context.Background()
	ep := tck.MustEndpoint(t, "10.0.1.10", 22)
	target, _ := option.ParseOriginalHost("web")
	vhBase, _ := ports.NewOpenSSHVirtualHost(ports.OpenSSHVirtualHostSpec{
		Alias: "web", SourceFile: "/sim/ssh_config", Endpoint: algebraic.Some(ep),
		Proxy: option.NewProxyUnset(), Layer: option.UnsetOptionLayer().WithForwardAgent(true),
	})
	vhCanon, _ := ports.NewOpenSSHVirtualHost(ports.OpenSSHVirtualHostSpec{
		Alias: "web", SourceFile: "/sim/ssh_config", Endpoint: algebraic.Some(ep),
		Proxy: option.NewProxyUnset(), Layer: option.UnsetOptionLayer().WithBatchMode(true),
	})
	src := NewSimOpenSSHConfigSource(vhBase)
	src.SetCanonicalHosts(vhCanon)

	l1, err := ports.ResolveTier4WithOptions(ctx, src, target, algebraic.Some(ep), ports.Tier4ResolveOptions{CanonicalPass: false})
	if err != nil || !l1.ForwardAgent().IsSome() || l1.BatchMode().IsSome() || src.LastResolveOptions().CanonicalPass {
		t.Fatalf("第一轮(CanonicalPass=false) 折叠异常: layer=%+v err=%v", l1, err)
	}
	l2, err := ports.ResolveTier4WithOptions(ctx, src, target, algebraic.Some(ep), ports.Tier4ResolveOptions{CanonicalPass: true})
	if err != nil || !l2.ForwardAgent().IsSome() || !l2.BatchMode().IsSome() || !src.LastResolveOptions().CanonicalPass || src.ResolveCount() != 2 {
		t.Fatalf("第二轮(CanonicalPass=true) 折叠异常: layer=%+v count=%d err=%v", l2, src.ResolveCount(), err)
	}
}

func verifySimInteractionAskpassB3(t *testing.T) {
	ctx := context.Background()
	ui := NewSimInteractionPort(false)
	ui.SetAskpassAvailable(true)
	ui.SetReplies("reply", []byte("askpass-secret"))

	if ui.CanInteract() || !ui.CanPromptSecret() || !ports.CanPromptSecret(ui) {
		t.Fatal("无 TTY + askpass 仿真器须保持 CanInteract()==false 且 CanPromptSecret()==true")
	}
	tReq, _ := ports.NewTextPromptRequest(ports.TextPromptRequestSpec{Prompt: "OTP:"})
	if _, err := ui.PromptText(ctx, tReq); !errors.Is(err, ports.ErrInteractionUnavailable) {
		t.Fatalf("PromptText 无 TTY 绝不可走 askpass，实际: %v", err)
	}
	sReq, _ := ports.NewSecretPromptRequest(ports.SecretPromptRequestSpec{Prompt: "SSH pass:", AllowAskpass: true})
	if err := ui.PromptSecret(ctx, sReq, func(box *secret.SecretBox) error {
		return secret.WithBytes([]byte("askpass-secret"), func(want *secret.SecretBox) error {
			if !box.Equal(want) {
				return errors.New("secret mismatch")
			}
			return nil
		})
	}); err != nil || !ui.LastSecretAllowAskpass() {
		t.Fatalf("askpass PromptSecret 失败: err=%v last=%v", err, ui.LastSecretAllowAskpass())
	}
	cReq, _ := ports.NewConfirmRequest(ports.ConfirmRequestSpec{Message: "Trust?", Risk: security.RiskModerate, AllowAskpass: true})
	if v, err := ui.Confirm(ctx, cReq); err != nil || !v.Allowed() || !ui.LastConfirmAllowAskpass() {
		t.Fatalf("askpass Confirm 失败: v=%v err=%v last=%v", v, err, ui.LastConfirmAllowAskpass())
	}
}

func verifySimTerminalCompat(t *testing.T) {
	ctx := context.Background()
	term := NewSimTerminalPort(true, 100, 30)
	if err := term.WithNativeTTYFiles(ctx, func(_, _, _ *ports.NativeTTYFile) error { return nil }); !errors.Is(err, ports.ErrUnsupported) {
		t.Fatalf("纯内存 SimTerminalPort.WithNativeTTYFiles 须返回 ErrUnsupported，实际: %v", err)
	}
	if err := term.WithRawTerminal(ctx, func(h ports.TerminalHandle) error {
		sh, ok := h.(ports.SuspendableTerminalHandle)
		if !ok {
			return errors.New("missing SuspendableTerminalHandle")
		}
		return sh.Suspend()
	}); err != nil || term.SuspendCount() != 1 {
		t.Fatalf("SuspendableTerminalHandle.Suspend 失败: err=%v count=%d", err, term.SuspendCount())
	}
	term.SetSuspendResult(security.VerdictDeny, nil)
	if err := term.WithRawTerminal(ctx, func(h ports.TerminalHandle) error {
		return h.(ports.SuspendableTerminalHandle).Suspend()
	}); !errors.Is(err, ports.ErrPermissionDenied) {
		t.Fatalf("INV-E1 拒绝挂起时 Suspend 须返回 ErrPermissionDenied，实际: %v", err)
	}
	term.SetSuspendResult(security.VerdictAllow, nil)
	term.SetHandleSuspendErr(ErrFaultInjected)
	if err := term.WithRawTerminal(ctx, func(h ports.TerminalHandle) error {
		return h.(ports.SuspendableTerminalHandle).Suspend()
	}); !errors.Is(err, ErrFaultInjected) {
		t.Fatalf("SetHandleSuspendErr 未生效: %v", err)
	}
	// 验证失效哨兵拦截：直接构造已过期 simTerminalHandle（不从闭包逃逸借用句柄）。
	expired := &simTerminalHandle{port: term}
	expired.expired.Store(true)
	if err := expired.Suspend(); !errors.Is(err, ports.ErrHandleExpired) {
		t.Fatalf("过期 simTerminalHandle.Suspend 须返回 ErrHandleExpired，实际: %v", err)
	}
}

func verifySimSessionAndMuxInspect(t *testing.T) {
	ctx := context.Background()
	clk := NewSimClock(DefaultBaseTime())
	dialer := NewSimDialer(clk, NewSeededRand(909))
	single, _ := tck.MustHopAndPlan(t)
	hop0, _ := single.HopAt(0)
	dig0, _ := single.HopDigestAt(0)
	conn, err := dialer.DialHop(ctx, hop0, dig0, nil)
	if err != nil {
		t.Fatalf("DialHop: %v", err)
	}
	defer func() { _ = conn.Close() }()
	simConn := conn.(*SimTransportConn)

	// 验证子系统启动、DirectNativeTTY、ForwardAgent 与 EscapeChar 记录 + 连接活跃会话实时计数。
	sess, err := conn.OpenSession(ctx)
	if err != nil {
		t.Fatalf("OpenSession: %v", err)
	}
	ag, _ := inventory.ParseAgentSpec("$SSH_AUTH_SOCK")
	esc, _ := option.ParseEscapeChar("^e")
	simSess := sess.(*SimRemoteSession)
	if ports.UsesDirectNativeTTY(sess) {
		t.Fatalf("默认 SimRemoteSession.UsesDirectNativeTTY 应为 false")
	}
	simSess.SetDirectNativeTTY(true)
	if !ports.UsesDirectNativeTTY(sess) {
		t.Fatalf("SetDirectNativeTTY(true) 后 UsesDirectNativeTTY 应为 true")
	}
	var zeroSess SimRemoteSession
	if ports.UsesDirectNativeTTY(&zeroSess) {
		t.Fatalf("零值 SimRemoteSession.UsesDirectNativeTTY 必须失败关闭为 false")
	}
	var invalidEsc option.EscapeCharSpec
	if err := simSess.StartSubsystem(ctx, "sftp", ports.ExecStreams{EscapeChar: algebraic.Some(invalidEsc)}); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("无效零值 EscapeChar 须返回 ErrInvalidArgument，实际: %v", err)
	}
	if err := simSess.StartSubsystem(ctx, "sftp", ports.ExecStreams{ForwardAgent: algebraic.Some(ag), EscapeChar: algebraic.Some(esc)}); err != nil {
		t.Fatalf("StartSubsystem(sftp): %v", err)
	}
	gotEsc, hasEsc := simSess.LastEscapeChar().Get()
	if simSess.LastSubsystem() != "sftp" || !simSess.LastForwardAgent().IsSome() || !hasEsc || !gotEsc.Equal(esc) {
		t.Fatalf("SimRemoteSession 观测异常: sub=%q hasAgent=%v esc=%v", simSess.LastSubsystem(), simSess.LastForwardAgent().IsSome(), gotEsc)
	}
	if err := simSess.StartSubsystem(ctx, "sftp", ports.ExecStreams{}); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("重复 StartSubsystem 须拒绝: %v", err)
	}
	fRevDyn, _ := ports.NewForwardSpec(ports.ForwardRemote, "0.0.0.0:1080", "")
	fwdSnap, _ := ports.NewActiveForwardSnapshotFromSpec(fRevDyn, "0.0.0.0:1080", 2)
	simConn.SetActiveForwards(fwdSnap)
	chSnap, err := ports.QueryConnActiveChannels(ctx, conn)
	if err != nil || chSnap.ActiveSessions() != 1 || len(chSnap.Forwards()) != 1 || chSnap.ActiveForwardConns() != 2 {
		t.Fatalf("ActiveChannels 快照异常: (%+v, %v)", chSnap, err)
	}
	_ = sess.Close()
	chAfter, err := ports.QueryConnActiveChannels(ctx, conn)
	if err != nil || chAfter.ActiveSessions() != 0 {
		t.Fatalf("关闭会话后 ActiveSessions 应归零: (%+v, %v)", chAfter, err)
	}
	verifySimMuxInspectSnapshots(t, ctx, dialer, hop0.Endpoint(), dig0, chSnap)
}

func verifySimMuxInspectSnapshots(t *testing.T, ctx context.Context, dialer *SimDialer, ep netaddr.Endpoint, dig plan.HopDigest, chSnap ports.ActiveChannelSnapshot) {
	t.Helper()
	mux := NewSimMuxSocket(dialer)
	missingSock, _ := pathalg.ParseLocalSourcePath("/sim/mux/missing.sock")
	if _, err := mux.QueryConnInfo(ctx, missingSock); !errors.Is(err, ports.ErrMuxUnavailable) {
		t.Fatalf("未注册套接字 QueryConnInfo 须返回 ErrMuxUnavailable，实际: %v", err)
	}
	if _, err := mux.QueryChannels(ctx, missingSock); !errors.Is(err, ports.ErrMuxUnavailable) {
		t.Fatalf("未注册套接字 QueryChannels 须返回 ErrMuxUnavailable，实际: %v", err)
	}
	liveSock, _ := pathalg.ParseLocalSourcePath("/sim/mux/live.sock")
	mux.RegisterMaster(liveSock, 4321)
	wantInfo, _ := ports.NewMuxConnInfo(ports.MuxConnInfoSpec{
		MasterPID: 4321, Endpoint: ep, HopCount: 1, HopDigest: dig,
		Uptime: algebraic.FromStdDuration(time.Minute), Idle: algebraic.FromStdDuration(5 * time.Second),
	})
	mux.SetMasterConnInfo(liveSock, wantInfo)
	mux.SetMasterChannels(liveSock, chSnap)
	if gotInfo, err := ports.QueryMuxConnInfo(ctx, mux, liveSock); err != nil || !gotInfo.Equal(wantInfo) {
		t.Fatalf("QueryMuxConnInfo 异常: (%+v, %v)", gotInfo, err)
	}
	if gotCh, err := ports.QueryMuxChannels(ctx, mux, liveSock); err != nil || !gotCh.Equal(chSnap) {
		t.Fatalf("QueryMuxChannels 异常: (%+v, %v)", gotCh, err)
	}
	// 与真实 sshnet/mux.Control 对齐：proxy/conninfo/channels 不得通过 Control 通道执行，必须返回 ErrInvalidArgument。
	for _, act := range []ports.MuxControlAction{ports.MuxActionProxy, ports.MuxActionConnInfo, ports.MuxActionChannels} {
		req, rErr := ports.NewMuxControlRequest(act, liveSock, algebraic.None[ports.ForwardSpec]())
		if rErr != nil {
			t.Fatalf("NewMuxControlRequest(%s): %v", act, rErr)
		}
		if _, cErr := mux.Control(ctx, req); !errors.Is(cErr, ports.ErrInvalidArgument) {
			t.Fatalf("SimMuxSocket.Control(%s) 须返回 ErrInvalidArgument，实际: %v", act, cErr)
		}
	}
}

func verifySimMuxServeOptions(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	dialer := NewSimDialer(NewSimClock(tck.BaseTime()), NewSeededRand(99))
	singlePlan, _ := tck.MustHopAndPlan(t)
	hop0, _ := singlePlan.HopAt(0)
	dig0, _ := singlePlan.HopDigestAt(0)
	up, err := dialer.DialHop(ctx, hop0, dig0, nil)
	if err != nil {
		t.Fatalf("DialHop: %v", err)
	}
	defer func() { _ = up.Close() }()
	muxPort := NewSimMuxSocket(dialer)
	fwd := NewSimForwarder()
	sockPath, _ := pathalg.ParseLocalSourcePath("/sim/mux/opts-master.sock")
	user, _ := option.ParseUsername("deploy")
	persist, _ := option.TimeoutControlPersist(algebraic.FromStdDuration(45 * time.Second))
	fb, err := ports.NewForwardBindOptions(ports.ForwardBindOptionsSpec{
		GatewayPorts:          option.GatewayPortsNo,
		StreamLocalBindUnlink: algebraic.Some(false),
	})
	if err != nil {
		t.Fatalf("NewForwardBindOptions: %v", err)
	}
	serveOpts, err := ports.NewMuxServeOptions(ports.MuxServeOptionsSpec{
		NodeID:             "sim-node-1",
		Endpoint:           hop0.Endpoint(),
		PlanDigest:         algebraic.Some(singlePlan.PlanDigest()),
		User:               algebraic.Some(user),
		HopCount:           2,
		Persist:            persist,
		DisallowNativeMux:  true,
		ForwardBindOptions: algebraic.Some(fb),
	})
	if err != nil {
		t.Fatalf("NewMuxServeOptions: %v", err)
	}
	attached := make(chan struct{})
	err = conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		_ = n.Go(func(c context.Context) error {
			return muxPort.WithListener(c, sockPath, func(ln net.Listener) error {
				close(attached)
				return ports.ServeMuxWithOptions(c, muxPort, ln, up, fwd, serveOpts)
			})
		})
		return n.Go(func(c context.Context) error {
			<-attached
			return verifySimMuxServeOptionsClient(c, muxPort, fwd, sockPath, serveOpts, user, persist, fb)
		})
	})
	if err != nil {
		t.Fatalf("SimMuxSocket.ServeWithOptions 验证失败: %v", err)
	}
}

func waitSimMasterServeOpts(ctx context.Context, muxPort *SimMuxSocket, sockPath pathalg.LocalSourcePath, want ports.MuxServeOptions) error {
	for {
		if got, ok := muxPort.MasterServeOptions(sockPath); ok {
			if !got.Equal(want) {
				return errors.New("MasterServeOptions 不匹配")
			}
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
}

func verifySimMuxServeOptionsClient(
	ctx context.Context,
	muxPort *SimMuxSocket,
	fwd *SimForwarder,
	sockPath pathalg.LocalSourcePath,
	serveOpts ports.MuxServeOptions,
	user option.Username,
	persist option.ControlPersistSpec,
	fb ports.ForwardBindOptions,
) error {
	if err := waitSimMasterServeOpts(ctx, muxPort, sockPath, serveOpts); err != nil {
		return err
	}
	info, qErr := ports.QueryMuxConnInfo(ctx, muxPort, sockPath)
	if qErr != nil {
		return qErr
	}
	if u, ok := info.User().Get(); !ok || !u.Equal(user) || info.HopCount() != 2 || !info.Persist().Equal(persist) {
		return errors.New("SimMuxSocket QueryConnInfo 未继承 ServeWithOptions 元数据")
	}
	fSpec, _ := ports.NewForwardSpec(ports.ForwardLocal, "127.0.0.1:0", "10.0.0.5:80")
	fReq, _ := ports.NewMuxControlRequest(ports.MuxActionForward, sockPath, algebraic.Some(fSpec))
	if _, cErr := muxPort.Control(ctx, fReq); cErr != nil {
		return cErr
	}
	if !fwd.LastBindOptions().Equal(fb) {
		return errors.New("SimMuxSocket Control(Forward) 未透传 ServeWithOptions.ForwardBindOptions")
	}
	exitReq, _ := ports.NewMuxControlRequest(ports.MuxActionExit, sockPath, algebraic.None[ports.ForwardSpec]())
	_, eErr := muxPort.Control(ctx, exitReq)
	return eErr
}
