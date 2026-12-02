package dial_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"go.uber.org/goleak"
	"golang.org/x/crypto/ssh"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/internal/foundation/trace"
	"github.com/wentf9/xops-cli/core/internal/sshnet/dial"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck"
)

type captureProcessPort struct {
	mu      sync.Mutex
	specs   []ports.ProcessSpec
	dialNet func(ctx context.Context) (net.Conn, error)
}

func (p *captureProcessPort) Run(context.Context, ports.ProcessSpec, io.Reader) (ports.ProcessResult, error) {
	var zero ports.ProcessResult
	return zero, ports.ErrUnsupported
}

func (p *captureProcessPort) DialStdio(ctx context.Context, spec ports.ProcessSpec) (net.Conn, error) {
	p.mu.Lock()
	p.specs = append(p.specs, spec)
	p.mu.Unlock()
	return p.dialNet(ctx)
}

type envMapStub struct {
	vars map[string]string
	home string
	user string
}

func (e *envMapStub) LookupEnv(key string) (string, bool) {
	v, ok := e.vars[key]
	return v, ok
}

func (e *envMapStub) Environ() map[string]string {
	out := make(map[string]string, len(e.vars))
	for k, v := range e.vars {
		out[k] = v
	}
	return out
}

func (e *envMapStub) LookupLocalIdentity() (ports.LocalIdentityInfo, error) {
	return ports.NewLocalIdentityInfo(ports.LocalIdentityInfoSpec{
		LocalHost: "workstation.local",
		LocalUser: e.user,
		HomeDir:   e.home,
	})
}

type forwardAgentStub struct {
	signer   ssh.Signer
	pub      ports.PublicKeyInfo
	onDial   func(ctx context.Context, spec algebraic.Option[inventory.AgentSpec]) (net.Conn, error)
	mu       sync.Mutex
	dialSpec []string
}

func (a *forwardAgentStub) ListAgentKeys(context.Context, algebraic.Option[inventory.AgentSpec]) ([]ports.PublicKeyInfo, error) {
	return []ports.PublicKeyInfo{a.pub}, nil
}

func (a *forwardAgentStub) SignWithAgent(_ context.Context, _ algebraic.Option[inventory.AgentSpec], fp inventory.KeyFingerprint, algo string, data []byte) (ports.Signature, error) {
	p := &testSignerPort{signer: a.signer, pub: a.pub}
	return p.sign(fp, algo, data)
}

func (a *forwardAgentStub) DialAgent(ctx context.Context, spec algebraic.Option[inventory.AgentSpec]) (net.Conn, error) {
	raw := "<default>"
	if sp, ok := spec.Get(); ok {
		raw = sp.String()
	}
	a.mu.Lock()
	a.dialSpec = append(a.dialSpec, raw)
	fn := a.onDial
	a.mu.Unlock()
	if fn != nil {
		return fn(ctx, spec)
	}
	return nil, ports.ErrUnsupported
}

type recordingDiagSink struct {
	mu      sync.Mutex
	records []ports.DiagnosticRecord
	onEmit  func(ctx context.Context, rec ports.DiagnosticRecord)
}

func (s *recordingDiagSink) Emit(ctx context.Context, rec ports.DiagnosticRecord) {
	s.mu.Lock()
	s.records = append(s.records, rec)
	cb := s.onEmit
	s.mu.Unlock()
	if cb != nil {
		cb(ctx, rec)
	}
}

func (s *recordingDiagSink) snapshot() []ports.DiagnosticRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.records)
}

func mustFrozenHop(t *testing.T, hopIndex uint32, origin option.OriginKind, ep, resolvedEP netaddr.Endpoint, auth inventory.AuthMethod, layer option.OptionLayer) (plan.HopSpec, plan.HopDigest) {
	t.Helper()
	user, err := option.ParseUsername("ops")
	if err != nil {
		t.Fatalf("ParseUsername: %v", err)
	}
	unset := option.UnsetOptionLayer()
	eff, err := option.ResolveEffectivePolicy(origin, ep, layer, unset, unset, unset)
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy: %v", err)
	}
	tp, err := plan.TransportPolicyFromEffective(eff)
	if err != nil {
		t.Fatalf("TransportPolicyFromEffective: %v", err)
	}
	ch, err := netaddr.ParseCanonicalHost(ep.Host().String())
	if err != nil {
		t.Fatalf("ParseCanonicalHost: %v", err)
	}
	hop, err := plan.NewHopSpec(plan.HopSpecInput{
		HopIndex:         hopIndex,
		NodeID:           "frozen-node",
		Origin:           origin,
		Endpoint:         ep,
		OriginalHost:     eff.OriginalHost(),
		CanonicalHost:    algebraic.Some(ch),
		ResolvedEndpoint: algebraic.Some(resolvedEP),
		Username:         user,
		Auth:             auth,
		Transport:        tp,
	})
	if err != nil {
		t.Fatalf("NewHopSpec(frozen): %v", err)
	}
	if hopIndex == 0 {
		cp, cErr := plan.SealConnectionPlan(hop)
		if cErr != nil {
			t.Fatalf("SealConnectionPlan: %v", cErr)
		}
		dig, _ := cp.HopDigestAt(0)
		return hop, dig
	}
	bastionEP := tck.MustEndpoint(t, "198.51.100.1", 22)
	hop0, _ := mustSingleHopPlan(t, bastionEP, auth, option.UnsetOptionLayer())
	cp, cErr := plan.SealConnectionPlan(hop0, hop)
	if cErr != nil {
		t.Fatalf("SealConnectionPlan(2hop): %v", cErr)
	}
	dig, _ := cp.HopDigestAt(1)
	return hop, dig
}

func mustParseAgentSpec(t *testing.T, raw string) inventory.AgentSpec {
	t.Helper()
	sp, err := inventory.ParseAgentSpec(raw)
	if err != nil {
		t.Fatalf("ParseAgentSpec(%q): %v", raw, err)
	}
	return sp
}

func isSSHProhibited(err error) bool {
	var openErr *ssh.OpenChannelError
	return errors.As(err, &openErr) && openErr.Reason == ssh.Prohibited
}

func TestDialer_E3_ProxyCommandTwoStage(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	clientSigner, _, _, clientPub := generateTestEd25519Key(t, "")
	srv, srvPub := newLoopbackSSHSpec(t)
	srv.authorizedPubs = []ssh.PublicKey{clientSigner.PublicKey()}

	db, _ := newRealKnownHostsDB(t)
	ep := tck.MustEndpoint(t, "app.internal.example", 2222)
	resolvedEP := tck.MustEndpoint(t, "198.51.100.99", 2222)
	mustRecordHostKey(t, db, "app.internal.example", 2222, srvPub)

	proc := &captureProcessPort{dialNet: srv.dialOnDemandLoopback}
	env := &envMapStub{
		home: "/home/alice",
		user: "alice",
		vars: map[string]string{
			"PROXY_BIN": "/opt/my proxy/nc",
			"PROXY_ARG": "arg with space",
		},
	}
	d := mustNewDialer(t, dial.Config{
		HostTrust: db,
		Agent:     &testSignerPort{signer: clientSigner, pub: clientPub},
		Process:   proc,
		Env:       env,
	})
	// 行首裸 exec 剥离 + 含空格的 $PROXY_BIN / $PROXY_ARG 保持单参数 + %h:%p 展开 hop.Endpoint()（非冻结 IP）。
	cmdSpec, err := option.ParseProxyCommand("exec $PROXY_BIN -u %r -a $PROXY_ARG -W %h:%p")
	if err != nil {
		t.Fatalf("ParseProxyCommand: %v", err)
	}
	hop, dig := mustFrozenHop(t, 0, option.OriginManaged, ep, resolvedEP, mustAgentAuth(t), option.UnsetOptionLayer().WithProxyRoute(cmdSpec))
	tc, err := d.DialHop(ctx, hop, dig, nil)
	if err != nil {
		t.Fatalf("DialHop(ProxyCommand): %v", err)
	}
	if !tc.Endpoint().Equal(ep) {
		t.Fatalf("TransportConn.Endpoint() 须保留规范主机名 %s，实际 %s", ep, tc.Endpoint())
	}
	_ = tc.Close()

	wantArgs := []string{"-u", "ops", "-a", "arg with space", "-W", "app.internal.example:2222"}
	if len(proc.specs) != 1 || proc.specs[0].Command() != "/opt/my proxy/nc" || !slices.Equal(proc.specs[0].Args(), wantArgs) {
		t.Fatalf("ProxyCommand 两阶段展开不符: specs=%+v wantArgs=%q", proc.specs, wantArgs)
	}

	// Shell 元字符（管道 / 分号）与非法占位符（%T / %d）必须失败关闭。
	for _, bad := range []string{"ssh -W %h:%p bastion | cat", "ssh -W %h:%p bastion; id", "ssh -T %T %h", "ssh -d %d %h"} {
		badSpec, sErr := option.ParseProxyCommand(bad)
		if sErr != nil {
			continue
		}
		badHop, badDig := mustSingleHopPlan(t, ep, mustAgentAuth(t), option.UnsetOptionLayer().WithProxyRoute(badSpec))
		if _, dErr := d.DialHop(ctx, badHop, badDig, nil); !errors.Is(dErr, ports.ErrDialFailed) {
			t.Fatalf("非法 ProxyCommand %q 须返回 ErrDialFailed，实际 %v", bad, dErr)
		}
	}
}

func TestDialer_E3_FrozenDialEndpoint_DirectAndMultiHop(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	clientSigner, _, _, clientPub := generateTestEd25519Key(t, "")
	srv, srvPub := newLoopbackSSHSpec(t)
	srv.authorizedPubs = []ssh.PublicKey{clientSigner.PublicKey()}

	db, _ := newRealKnownHostsDB(t)
	ep := tck.MustEndpoint(t, "app.internal.example", 2222)
	resolvedEP := tck.MustEndpoint(t, "198.51.100.99", 2222)
	mustRecordHostKey(t, db, "app.internal.example", 2222, srvPub)

	var dialedAddrs []string
	d := mustNewDialer(t, dial.Config{
		HostTrust: db,
		Agent:     &testSignerPort{signer: clientSigner, pub: clientPub},
		DialContext: func(c context.Context, _ string, addr string) (net.Conn, error) {
			dialedAddrs = append(dialedAddrs, addr)
			return srv.dialOnDemandLoopback(c)
		},
	})
	hop, dig := mustFrozenHop(t, 0, option.OriginManaged, ep, resolvedEP, mustAgentAuth(t), option.UnsetOptionLayer())
	tc, err := d.DialHop(ctx, hop, dig, nil)
	if err != nil {
		t.Fatalf("DialHop(frozen direct): %v", err)
	}
	_ = tc.Close()
	if !slices.Equal(dialedAddrs, []string{"198.51.100.99:2222"}) {
		t.Fatalf("直连拨号须使用冻结终点 198.51.100.99:2222，实际 %v", dialedAddrs)
	}

	bastion, bastionPub := newLoopbackSSHSpec(t)
	bastion.authorizedPubs = []ssh.PublicKey{clientSigner.PublicKey()}
	bastion.forwardTargets["198.51.100.99:2222"] = srv
	bastionEP := tck.MustEndpoint(t, "198.51.100.1", 22)
	mustRecordHostKey(t, db, "198.51.100.1", 22, bastionPub)

	dJump := mustNewDialer(t, dial.Config{HostTrust: db, Agent: &testSignerPort{signer: clientSigner, pub: clientPub}, DialContext: bastion.dialFunc()})
	hop0, dig0 := mustSingleHopPlan(t, bastionEP, mustAgentAuth(t), option.UnsetOptionLayer())
	parentTC, err := dJump.DialHop(ctx, hop0, dig0, nil)
	if err != nil {
		t.Fatalf("DialHop(hop0): %v", err)
	}
	defer func() { _ = parentTC.Close() }()
	hop1, dig1 := mustFrozenHop(t, 1, option.OriginAdHoc, ep, resolvedEP, mustAgentAuth(t), option.UnsetOptionLayer())
	childTC, err := dJump.DialHop(ctx, hop1, dig1, parentTC)
	if err != nil {
		t.Fatalf("DialHop(hop1 frozen): %v", err)
	}
	_ = childTC.Close()
	if !slices.Contains(bastion.seenDirectTCPIP, "198.51.100.99:2222") {
		t.Fatalf("多跳 direct-tcpip 须拨号冻结终点 198.51.100.99:2222，实际 %v", bastion.seenDirectTCPIP)
	}
}

func openAndEchoAgentChannel(t *testing.T, sConn *ssh.ServerConn, n *conc.Nursery, payload string) {
	t.Helper()
	ch, reqs, err := sConn.OpenChannel("auth-agent@openssh.com", nil)
	if err != nil {
		t.Fatalf("打开 auth-agent 通道失败: %v", err)
	}
	_ = n.Go(func(context.Context) error { ssh.DiscardRequests(reqs); return nil })
	if _, err := ch.Write([]byte(payload)); err != nil {
		t.Fatalf("ch.Write: %v", err)
	}
	buf := make([]byte, len(payload))
	if _, err := io.ReadFull(ch, buf); err != nil || string(buf) != payload {
		t.Fatalf("agent 全双工桥接回显不符: got=%q err=%v", string(buf), err)
	}
	_ = ch.Close()
}

func assertAgentCap32(t *testing.T, sConn *ssh.ServerConn, n *conc.Nursery) {
	t.Helper()
	held := make([]ssh.Channel, 0, 32)
	for i := range 32 {
		hc, hReqs, hErr := sConn.OpenChannel("auth-agent@openssh.com", nil)
		if hErr != nil {
			t.Fatalf("第 %d 条并发 auth-agent 通道打开失败: %v", i+1, hErr)
		}
		_ = n.Go(func(context.Context) error { ssh.DiscardRequests(hReqs); return nil })
		held = append(held, hc)
	}
	if _, _, capErr := sConn.OpenChannel("auth-agent@openssh.com", nil); !isSSHProhibited(capErr) {
		t.Fatalf("第 33 条并发 auth-agent 通道必须以 ssh.Prohibited 拒绝，实际 %v", capErr)
	}
	for _, hc := range held {
		_ = hc.Close()
	}
}

func startForwardAgentShell(t *testing.T, ctx context.Context, tc ports.TransportConn, spec inventory.AgentSpec) (ports.RemoteSession, io.WriteCloser) {
	t.Helper()
	sess, err := tc.OpenSession(ctx)
	if err != nil {
		t.Fatalf("OpenSession: %v", err)
	}
	in, err := sess.StdinPipe()
	if err != nil {
		t.Fatalf("StdinPipe: %v", err)
	}
	if err := sess.StartShell(ctx, ports.ExecStreams{ForwardAgent: algebraic.Some(spec)}); err != nil {
		t.Fatalf("StartShell: %v", err)
	}
	return sess, in
}

func TestDialer_A2_ForwardAgent_EpochInheritanceCapAndDrain(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	clientSigner, _, _, clientPub := generateTestEd25519Key(t, "")
	ep := tck.MustEndpoint(t, "a2-agent.example.test", 22)
	db, _ := newRealKnownHostsDB(t)
	srv, srvPub := newLoopbackSSHSpec(t)
	srv.authorizedPubs = []ssh.PublicKey{clientSigner.PublicKey()}
	srv.allowAuthAgentReq = true
	srv.serverConnCh = make(chan *ssh.ServerConn, 1)
	mustRecordHostKey(t, db, "a2-agent.example.test", 22, srvPub)

	pipeNursery, err := conc.NewNursery(ctx)
	if err != nil {
		t.Fatalf("NewNursery: %v", err)
	}
	defer func() { _ = pipeNursery.Close() }()
	agStub := &forwardAgentStub{
		signer: clientSigner,
		pub:    clientPub,
		onDial: func(_ context.Context, _ algebraic.Option[inventory.AgentSpec]) (net.Conn, error) {
			c1, c2 := net.Pipe()
			_ = pipeNursery.Go(func(context.Context) error { defer func() { _ = c2.Close() }(); _, _ = io.Copy(c2, c2); return nil })
			return c1, nil
		},
	}
	idAgent, err := option.ParseIdentityAgent("/run/hop-identity.sock")
	if err != nil {
		t.Fatalf("ParseIdentityAgent: %v", err)
	}
	d := mustNewDialer(t, dial.Config{HostTrust: db, Agent: agStub, DialContext: srv.dialFunc()})
	hop, dig := mustSingleHopPlan(t, ep, mustAgentAuth(t), option.UnsetOptionLayer().WithForwardAgent(true).WithIdentityAgent(idAgent))
	tc, err := d.DialHop(ctx, hop, dig, nil)
	if err != nil {
		t.Fatalf("DialHop: %v", err)
	}
	defer func() { _ = tc.Close() }()
	sConn := <-srv.serverConnCh

	// 1. 无活跃会话 epoch 时常驻排空立即以 ssh.Prohibited 拒绝，且绝不堵塞后续 ListenTCP / forwarded-tcpip。
	if _, _, oErr := sConn.OpenChannel("auth-agent@openssh.com", nil); !isSSHProhibited(oErr) {
		t.Fatalf("无活跃 epoch 须以 ssh.Prohibited 拒绝，实际 %v", oErr)
	}
	ln, err := tc.ListenTCP(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenTCP 在排空 auth-agent 后须正常工作: %v", err)
	}
	_ = ln.Close()

	// 2. ForwardAgent=default 继承跳板 IdentityAgent，全双工桥接 + 32 并发上限 + 退出即撤销 epoch。
	sess1, in1 := startForwardAgentShell(t, ctx, tc, mustParseAgentSpec(t, "default"))
	openAndEchoAgentChannel(t, sConn, pipeNursery, "agent-ping")
	assertAgentCap32(t, sConn, pipeNursery)
	_ = in1.Close()
	_, _ = sess1.Wait(ctx)
	_ = sess1.Close()
	if _, _, oErr := sConn.OpenChannel("auth-agent@openssh.com", nil); !isSSHProhibited(oErr) {
		t.Fatalf("会话退出撤销 epoch 后须以 ssh.Prohibited 拒绝，实际 %v", oErr)
	}

	// 3. 自定义路径覆写跳板 IdentityAgent。
	sess2, in2 := startForwardAgentShell(t, ctx, tc, mustParseAgentSpec(t, "/run/custom-agent.sock"))
	openAndEchoAgentChannel(t, sConn, pipeNursery, "custom-ping")
	_ = in2.Close()
	_, _ = sess2.Wait(ctx)
	_ = sess2.Close()

	agStub.mu.Lock()
	specs := slices.Clone(agStub.dialSpec)
	agStub.mu.Unlock()
	if len(specs) < 2 || specs[0] != "/run/hop-identity.sock" || specs[len(specs)-1] != "/run/custom-agent.sock" {
		t.Fatalf("IdentityAgent 继承与自定义覆写语义不符: specs=%v", specs)
	}
}

func TestDialer_A2_DisallowForwardAgent_AndServerRejectNonFatal(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	clientSigner, _, _, clientPub := generateTestEd25519Key(t, "")
	ep := tck.MustEndpoint(t, "a2-dis.example.test", 22)
	db, _ := newRealKnownHostsDB(t)
	srv, srvPub := newLoopbackSSHSpec(t)
	srv.authorizedPubs = []ssh.PublicKey{clientSigner.PublicKey()}
	srv.allowAuthAgentReq = false
	srv.serverConnCh = make(chan *ssh.ServerConn, 3)
	mustRecordHostKey(t, db, "a2-dis.example.test", 22, srvPub)

	cmd, err := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind: execution.PlanKindCommand, Profile: execution.DefaultServerLaunchProfile(), Command: "echo ok",
	})
	if err != nil {
		t.Fatalf("NewCommandPlan: %v", err)
	}
	defaultSpec := mustParseAgentSpec(t, "default")
	hop, dig := mustSingleHopPlan(t, ep, mustAgentAuth(t), option.UnsetOptionLayer().WithForwardAgent(true))
	hopNoFA, digNoFA := mustSingleHopPlan(t, ep, mustAgentAuth(t), option.UnsetOptionLayer().WithForwardAgent(false))

	// 1. DisallowForwardAgent=true：不发 auth-agent-req 且拒绝入站 auth-agent。
	dDis := mustNewDialer(t, dial.Config{
		HostTrust: db, Agent: &testSignerPort{signer: clientSigner, pub: clientPub},
		DisallowForwardAgent: true, DialContext: srv.dialFunc(),
	})
	tcDis, err := dDis.DialHop(ctx, hop, dig, nil)
	if err != nil {
		t.Fatalf("DialHop(disallow): %v", err)
	}
	sConnDis := <-srv.serverConnCh
	sessDis, _ := tcDis.OpenSession(ctx)
	if err := sessDis.Start(ctx, cmd, ports.ExecStreams{ForwardAgent: algebraic.Some(defaultSpec)}); err != nil {
		t.Fatalf("DisallowForwardAgent 下会话仍应正常执行: %v", err)
	}
	if _, _, oErr := sConnDis.OpenChannel("auth-agent@openssh.com", nil); !isSSHProhibited(oErr) {
		t.Fatalf("DisallowForwardAgent=true 须以 ssh.Prohibited 拒绝，实际 %v", oErr)
	}
	_, _ = sessDis.Wait(ctx)
	_ = sessDis.Close()
	_ = tcDis.Close()
	if srv.seenAuthAgentReqs != 0 {
		t.Fatalf("DisallowForwardAgent=true 不得发送 auth-agent-req@openssh.com，实际 %d", srv.seenAuthAgentReqs)
	}

	// 2. 服务端拒绝 auth-agent-req@openssh.com 时撤销 epoch 且不中止会话。
	dAllow := mustNewDialer(t, dial.Config{
		HostTrust: db, Agent: &testSignerPort{signer: clientSigner, pub: clientPub}, DialContext: srv.dialFunc(),
	})
	tcAllow, err := dAllow.DialHop(ctx, hop, dig, nil)
	if err != nil {
		t.Fatalf("DialHop(allow): %v", err)
	}
	defer func() { _ = tcAllow.Close() }()
	sConnAllow := <-srv.serverConnCh
	sessAllow, _ := tcAllow.OpenSession(ctx)
	var out bytes.Buffer
	if err := sessAllow.Start(ctx, cmd, ports.ExecStreams{ForwardAgent: algebraic.Some(defaultSpec), Stdout: &out}); err != nil {
		t.Fatalf("服务端拒绝 auth-agent-req 不得中止会话: %v", err)
	}
	if _, _, oErr := sConnAllow.OpenChannel("auth-agent@openssh.com", nil); !isSSHProhibited(oErr) {
		t.Fatalf("服务端拒绝 auth-agent-req 后必须撤销 epoch，实际 %v", oErr)
	}
	_, _ = sessAllow.Wait(ctx)
	_ = sessAllow.Close()
	if srv.seenAuthAgentReqs != 1 || !strings.Contains(out.String(), "tck-ok") {
		t.Fatalf("服务端拒绝 auth-agent-req 场景不符: reqs=%d out=%q", srv.seenAuthAgentReqs, out.String())
	}

	// 3. S2-Note-1：即使 Dialer 未置全局 DisallowForwardAgent，ForwardAgent=false 的跳板在传输层同样物理禁发 auth-agent-req。
	tcNoFA, err := dAllow.DialHop(ctx, hopNoFA, digNoFA, nil)
	if err != nil {
		t.Fatalf("DialHop(hopNoFA): %v", err)
	}
	defer func() { _ = tcNoFA.Close() }()
	sConnNoFA := <-srv.serverConnCh
	sessNoFA, _ := tcNoFA.OpenSession(ctx)
	if err := sessNoFA.Start(ctx, cmd, ports.ExecStreams{ForwardAgent: algebraic.Some(defaultSpec)}); err != nil {
		t.Fatalf("ForwardAgent=false 跳板会话仍应正常执行: %v", err)
	}
	if _, _, oErr := sConnNoFA.OpenChannel("auth-agent@openssh.com", nil); !isSSHProhibited(oErr) {
		t.Fatalf("ForwardAgent=false 跳板须以 ssh.Prohibited 拒绝入站 auth-agent，实际 %v", oErr)
	}
	_, _ = sessNoFA.Wait(ctx)
	_ = sessNoFA.Close()
	if srv.seenAuthAgentReqs != 1 {
		t.Fatalf("ForwardAgent=false 跳板绝不可额外发送 auth-agent-req@openssh.com，实际 %d", srv.seenAuthAgentReqs)
	}
}

func TestDialer_A2_CloseDeadlockFree_AndActiveChannels(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	clientSigner, _, _, clientPub := generateTestEd25519Key(t, "")
	ep := tck.MustEndpoint(t, "a2-close.example.test", 22)
	db, _ := newRealKnownHostsDB(t)

	t.Run("Close_DeadlockFree_WhenDialAgentBlocks", func(t *testing.T) {
		srv, srvPub := newLoopbackSSHSpec(t)
		srv.authorizedPubs = []ssh.PublicKey{clientSigner.PublicKey()}
		srv.allowAuthAgentReq = true
		srv.serverConnCh = make(chan *ssh.ServerConn, 1)
		mustRecordHostKey(t, db, "a2-close.example.test", 22, srvPub)

		dialEntered, dialCanceled := make(chan struct{}), make(chan struct{})
		agStub := &forwardAgentStub{
			signer: clientSigner,
			pub:    clientPub,
			onDial: func(dCtx context.Context, _ algebraic.Option[inventory.AgentSpec]) (net.Conn, error) {
				close(dialEntered)
				<-dCtx.Done()
				close(dialCanceled)
				return nil, dCtx.Err()
			},
		}
		d := mustNewDialer(t, dial.Config{HostTrust: db, Agent: agStub, DialContext: srv.dialFunc()})
		hop, dig := mustSingleHopPlan(t, ep, mustAgentAuth(t), option.UnsetOptionLayer().WithForwardAgent(true))
		tc, err := d.DialHop(ctx, hop, dig, nil)
		if err != nil {
			t.Fatalf("DialHop: %v", err)
		}
		sConn := <-srv.serverConnCh
		sess, _ := startForwardAgentShell(t, ctx, tc, mustParseAgentSpec(t, "default"))
		if err := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
			_ = n.Go(func(context.Context) error { _, _, _ = sConn.OpenChannel("auth-agent@openssh.com", nil); return nil })
			<-dialEntered
			if cErr := tc.Close(); cErr != nil {
				t.Errorf("tc.Close() 返回意外错误: %v", cErr)
			}
			<-dialCanceled
			return nil
		}); err != nil {
			t.Fatalf("RunWait: %v", err)
		}
		_ = sess.Close()
	})

	t.Run("ActiveChannels_TracksSessionsAndForwards", func(t *testing.T) {
		srv, srvPub := newLoopbackSSHSpec(t)
		srv.authorizedPubs = []ssh.PublicKey{clientSigner.PublicKey()}
		srv.echoTargets["10.0.0.1:8080"] = true
		mustRecordHostKey(t, db, "a2-close.example.test", 22, srvPub)

		d := mustNewDialer(t, dial.Config{HostTrust: db, Agent: &testSignerPort{signer: clientSigner, pub: clientPub}, DialContext: srv.dialFunc()})
		hop, dig := mustSingleHopPlan(t, ep, mustAgentAuth(t), option.UnsetOptionLayer())
		tc, err := d.DialHop(ctx, hop, dig, nil)
		if err != nil {
			t.Fatalf("DialHop: %v", err)
		}
		defer func() { _ = tc.Close() }()

		sess, _ := tc.OpenSession(ctx)
		targetHP, _ := netaddr.ParseHostPort("10.0.0.1:8080")
		tcpConn, _ := tc.DialTCP(ctx, targetHP)
		ln, _ := tc.ListenTCP(ctx, "127.0.0.1:0")
		tunSpec, _ := ports.NewTUNSpec(ports.TUNModePointToPoint, 0, 0)
		tunCh, _ := tc.OpenTUN(ctx, tunSpec)
		snap, err := ports.QueryConnActiveChannels(ctx, tc)
		if err != nil || snap.ActiveSessions() != 1 || len(snap.Forwards()) != 3 {
			t.Fatalf("活跃通道快照不符: sessions=%d forwards=%d err=%v", snap.ActiveSessions(), len(snap.Forwards()), err)
		}
		_ = sess.Close()
		_ = tcpConn.Close()
		_ = ln.Close()
		_ = tunCh.Close()
		snapAfter, err := ports.QueryConnActiveChannels(ctx, tc)
		if err != nil || snapAfter.ActiveSessions() != 0 || len(snapAfter.Forwards()) != 0 {
			t.Fatalf("关闭后活跃快照须归零: sessions=%d forwards=%d err=%v", snapAfter.ActiveSessions(), len(snapAfter.Forwards()), err)
		}
	})
}

func assertSubsystemExit(t *testing.T, ctx context.Context, conn ports.TransportConn, name string, wantCode int32, wantSignal string) {
	t.Helper()
	sess, err := conn.OpenSession(ctx)
	if err != nil {
		t.Fatalf("OpenSession(%s): %v", name, err)
	}
	defer func() { _ = sess.Close() }()
	sub, ok := sess.(ports.SubsystemRemoteSession)
	if !ok {
		t.Fatal("RemoteSession 必须实现 ports.SubsystemRemoteSession")
	}
	if err := sub.StartSubsystem(ctx, name, ports.ExecStreams{}); err != nil {
		t.Fatalf("StartSubsystem(%s): %v", name, err)
	}
	outcome, err := sess.Wait(ctx)
	if err != nil {
		t.Fatalf("Wait(%s): %v", name, err)
	}
	comp, ok := outcome.(*execution.OutcomeCompleted)
	if !ok {
		t.Fatalf("%s 应返回 OutcomeCompleted，实际 %T", name, outcome)
	}
	if wantSignal != "" {
		es, isSig := comp.Status().(*execution.ExitSignal)
		if !isSig || es.Signal() != wantSignal {
			t.Fatalf("%s 期望信号 %s，实际 %#v", name, wantSignal, comp.Status())
		}
		return
	}
	ec, isCode := comp.Status().(*execution.ExitCode)
	if code, valid := ec.Code(); !isCode || !valid || code != wantCode {
		t.Fatalf("%s 期望退出码 %d，实际 %#v", name, wantCode, comp.Status())
	}
}

func assertDialDiagRecords(t *testing.T, recs []ports.DiagnosticRecord, ep netaddr.Endpoint, tid trace.TraceID, forbiddenSecret string) {
	t.Helper()
	if len(recs) == 0 {
		t.Fatal("DiagnosticSink 须至少收到 1 条诊断记录")
	}
	seenLevels := make(map[uint8]bool)
	for _, r := range recs {
		seenLevels[r.Level()] = true
		if gotTID, has := r.TraceID().Get(); !has || !gotTID.Equal(tid) {
			t.Fatalf("诊断记录缺少或错配 TraceID: %+v", r)
		}
		if r.HostLabel() != ep.String() {
			t.Fatalf("诊断记录 HostLabel 不符: got=%q want=%q", r.HostLabel(), ep.String())
		}
		if strings.Contains(r.Message(), forbiddenSecret) || strings.Contains(r.Message(), "OPENSSH PRIVATE KEY") {
			t.Fatalf("诊断记录泄露敏感机密: %q", r.Message())
		}
	}
	if !seenLevels[1] || !seenLevels[2] || !seenLevels[3] {
		t.Fatalf("诊断记录应覆盖 Level 1/2/3，实际 %v", seenLevels)
	}
}

func TestDialer_C1_SubsystemRemoteSession_And_C3_DiagnosticSink(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	const secretPass = "ultra-secret-passphrase-999"
	encKey, _, encPEM, _ := generateTestEd25519Key(t, secretPass)
	srv, srvPub := newLoopbackSSHSpec(t)
	srv.authorizedPubs = []ssh.PublicKey{encKey.PublicKey()}
	srv.subsystems["netconf"] = true
	srv.subsystems["exit7"] = true
	srv.subsystems["sigterm"] = true

	db, dir := newRealKnownHostsDB(t)
	ep := tck.MustEndpoint(t, "c1c3.example.test", 22)
	mustRecordHostKey(t, db, "c1c3.example.test", 22, srvPub)
	writeScopedFile(t, dir, "id_diag", encPEM)

	var activeConn atomic.Pointer[dial.TransportConn]
	diag := &recordingDiagSink{
		onEmit: func(dCtx context.Context, _ ports.DiagnosticRecord) {
			if tc := activeConn.Load(); tc != nil && tc.IsAlive() {
				_, _ = tc.ActiveChannels(dCtx)
			}
		},
	}
	ui := &scriptInteractionStub{canInteract: true, secretReplies: []string{secretPass}}
	d := mustNewDialer(t, dial.Config{
		HostTrust: db, ReadFS: osfs.NewOperatorReadFS(), Interaction: ui,
		DiagnosticSink: diag, DialContext: srv.dialFunc(),
	})
	tid, err := trace.ParseTraceID("trace-adr019-c3-test")
	if err != nil {
		t.Fatalf("ParseTraceID: %v", err)
	}
	var zeroOpID trace.OpID
	tracedCtx, err := trace.WithTrace(ctx, tid, zeroOpID)
	if err != nil {
		t.Fatalf("WithTrace: %v", err)
	}
	hop, dig := mustSingleHopPlan(t, ep, mustPrivateKeyAuth(t, dir.String()+"/id_diag", "", algebraic.None[inventory.KeyPassphraseBinding]()), option.UnsetOptionLayer())
	conn, err := d.DialHop(tracedCtx, hop, dig, nil)
	if err != nil {
		t.Fatalf("DialHop: %v", err)
	}
	defer func() { _ = conn.Close() }()
	if tc, ok := conn.(*dial.TransportConn); ok {
		activeConn.Store(tc)
	}

	// C1: netconf 全双工回显、非零退出码 7、信号 TERM、非法名与不支持子系统。
	s1, _ := conn.OpenSession(tracedCtx)
	var out1 bytes.Buffer
	if err := s1.(ports.SubsystemRemoteSession).StartSubsystem(tracedCtx, "netconf", ports.ExecStreams{Stdin: strings.NewReader("<hello/>"), Stdout: &out1}); err != nil {
		t.Fatalf("StartSubsystem(netconf): %v", err)
	}
	if _, err := s1.Wait(tracedCtx); err != nil || out1.String() != "<hello/>" {
		t.Fatalf("netconf 回显不符: out=%q err=%v", out1.String(), err)
	}
	_ = s1.Close()

	assertSubsystemExit(t, tracedCtx, conn, "exit7", 7, "")
	assertSubsystemExit(t, tracedCtx, conn, "sigterm", 0, "TERM")

	s4, _ := conn.OpenSession(tracedCtx)
	sub4 := s4.(ports.SubsystemRemoteSession)
	for _, bad := range []string{"", " bad", "bad ", "a\x00b"} {
		if err := sub4.StartSubsystem(tracedCtx, bad, ports.ExecStreams{}); !errors.Is(err, ports.ErrInvalidArgument) {
			t.Fatalf("非法子系统名 %q 须返回 ErrInvalidArgument，实际 %v", bad, err)
		}
	}
	if err := sub4.StartSubsystem(tracedCtx, "no-such-sub", ports.ExecStreams{}); !errors.Is(err, ports.ErrUnsupported) {
		t.Fatalf("未支持子系统须返回 ErrUnsupported，实际 %v", err)
	}
	_ = s4.Close()

	assertDialDiagRecords(t, diag.snapshot(), ep, tid, secretPass)
}
