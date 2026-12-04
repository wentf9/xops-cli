package engine_test

import (
	"bytes"
	"context"
	"strings"
	"sync"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/ports"
)

type escapeInheritDialer struct {
	inner     *sim.SimDialer
	directTTY bool
	mu        sync.Mutex
	lastSess  *sim.SimRemoteSession
}

func (d *escapeInheritDialer) DialHop(ctx context.Context, hop plan.HopSpec, dig plan.HopDigest, parent ports.TransportConn) (ports.TransportConn, error) {
	c, err := d.inner.DialHop(ctx, hop, dig, parent)
	if err != nil {
		return nil, err
	}
	return &escapeInheritConn{SimTransportConn: c.(*sim.SimTransportConn), parent: d}, nil
}

type escapeInheritConn struct {
	*sim.SimTransportConn
	parent *escapeInheritDialer
}

func (c *escapeInheritConn) OpenSession(ctx context.Context) (ports.RemoteSession, error) {
	s, err := c.SimTransportConn.OpenSession(ctx)
	if err != nil {
		return nil, err
	}
	simSess := s.(*sim.SimRemoteSession)
	if c.parent.directTTY {
		simSess.SetDirectNativeTTY(true)
	}
	c.parent.mu.Lock()
	c.parent.lastSess = simSess
	c.parent.mu.Unlock()
	return simSess, nil
}

func (d *escapeInheritDialer) lastEscapeChar() algebraic.Option[option.EscapeCharSpec] {
	d.mu.Lock()
	s := d.lastSess
	d.mu.Unlock()
	if s == nil {
		return algebraic.None[option.EscapeCharSpec]()
	}
	return s.LastEscapeChar()
}

// TestEngine_InteractiveAndSubsystem_InheritPolicyEscapeChar 验证 InteractiveSSH、RunSubsystem 与 ExecPrivileged
// 在请求未显式指定 EscapeChar 时均继承节点/策略级 EscapeChar，且策略覆盖为非默认转义符时自动清空默认预渲染帮助文本防失配。
func TestEngine_InteractiveAndSubsystem_InheritPolicyEscapeChar(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	ctrlA, err := option.ParseEscapeChar("^a")
	if err != nil {
		t.Fatalf("ParseEscapeChar(^a): %v", err)
	}
	noneEsc, err := option.ParseEscapeChar("none")
	if err != nil {
		t.Fatalf("ParseEscapeChar(none): %v", err)
	}

	assertEmulatedEscapeInheritance(t, ctx, ctrlA)
	assertDirectNativeTTYEscapeInheritance(t, ctx, ctrlA, noneEsc)
	assertPrivilegedClearsStaleHelpOnNonDefaultPolicy(t, ctx, ctrlA)
}

func assertEmulatedEscapeInheritance(t *testing.T, ctx context.Context, ctrlA option.EscapeCharSpec) {
	t.Helper()
	// 1. InteractiveSSH 未传 req.EscapeChar 时继承节点策略 ^A，识别 ^A?（清空错配默认帮助）与 ^A. 断连返回 255。
	term1 := sim.NewSimTerminalPort(true, 100, 30)
	term1.SetInput([]byte("\r\x01?\r\x01."))
	term1.SetBlockInputAfterData(false)
	eng1, _, clean1 := mustBuildPolicyEscapeEngine(t, ctx, term1, nil, ctrlA, false)
	defer clean1()
	out1, err := eng1.InteractiveSSH(ctx, engine.InteractiveSSHRequest{
		TargetSpec:     "node-pol-esc",
		EscapeHelpText: "STALE_DEFAULT_TILDE_HELP\r\n",
	})
	if err != nil {
		t.Fatalf("InteractiveSSH(policy ^A) 失败: %v", err)
	}
	assertEngineOutcomeCode(t, "interactive_policy_ctrla", out1, 255)
	got1 := string(term1.Output())
	if !strings.Contains(got1, "^A?") || strings.Contains(got1, "STALE_DEFAULT_TILDE_HELP") {
		t.Fatalf("InteractiveSSH 应渲染准确 ^A 帮助并清除失配默认帮助，实际=%q", got1)
	}

	// 2. RunSubsystem 未传 req.EscapeChar 且启用 TTY 时同样继承节点策略 ^A，识别 ^A? 与 ^A. 断连返回 255。
	term2 := sim.NewSimTerminalPort(true, 100, 30)
	term2.SetInput([]byte("\r\x01?\r\x01."))
	term2.SetBlockInputAfterData(false)
	eng2, _, clean2 := mustBuildPolicyEscapeEngine(t, ctx, term2, nil, ctrlA, false)
	defer clean2()
	out2, err := eng2.RunSubsystem(ctx, engine.SubsystemRequest{
		RemoteCall:     engine.RemoteCall{TargetInput: engine.TargetInput{TargetSpec: "node-pol-esc"}},
		Subsystem:      "netconf",
		RequestTTY:     engine.RequestTTYYes,
		Stdin:          bytes.NewReader(nil),
		EscapeHelpText: "STALE_DEFAULT_TILDE_HELP\r\n",
	})
	if err != nil {
		t.Fatalf("RunSubsystem(policy ^A) 失败: %v", err)
	}
	assertEngineOutcomeCode(t, "subsystem_policy_ctrla", out2, 255)
	got2 := string(term2.Output())
	if !strings.Contains(got2, "^A?") || strings.Contains(got2, "STALE_DEFAULT_TILDE_HELP") {
		t.Fatalf("RunSubsystem 应渲染准确 ^A 帮助并清除失配默认帮助，实际=%q", got2)
	}
}

func assertDirectNativeTTYEscapeInheritance(t *testing.T, ctx context.Context, ctrlA, noneEsc option.EscapeCharSpec) {
	t.Helper()
	term := sim.NewSimTerminalPort(true, 100, 30)
	eng, dial, clean := mustBuildPolicyEscapeEngine(t, ctx, term, nil, ctrlA, true)
	defer clean()

	// 1. InteractiveSSH 未显式传 EscapeChar -> 继承策略 ^A。
	if _, err := eng.InteractiveSSH(ctx, engine.InteractiveSSHRequest{TargetSpec: "node-pol-esc"}); err != nil {
		t.Fatalf("InteractiveSSH(DirectTTY inherit): %v", err)
	}
	if got, ok := dial.lastEscapeChar().Get(); !ok || !got.Equal(ctrlA) {
		t.Fatalf("InteractiveSSH 未继承策略 EscapeChar=^A: ok=%v got=%v", ok, got)
	}

	// 2. InteractiveSSH 显式传 EscapeChar=none -> 覆盖策略 ^A。
	if _, err := eng.InteractiveSSH(ctx, engine.InteractiveSSHRequest{
		TargetSpec: "node-pol-esc", EscapeChar: algebraic.Some(noneEsc),
	}); err != nil {
		t.Fatalf("InteractiveSSH(DirectTTY override): %v", err)
	}
	if got, ok := dial.lastEscapeChar().Get(); !ok || !got.IsDisabled() {
		t.Fatalf("InteractiveSSH 显式 EscapeChar=none 未覆盖策略: ok=%v got=%v", ok, got)
	}

	// 3. RunSubsystem 未显式传 EscapeChar -> 继承策略 ^A。
	if _, err := eng.RunSubsystem(ctx, engine.SubsystemRequest{
		RemoteCall: engine.RemoteCall{TargetInput: engine.TargetInput{TargetSpec: "node-pol-esc"}},
		Subsystem:  "netconf", RequestTTY: engine.RequestTTYYes, Stdin: bytes.NewReader(nil),
	}); err != nil {
		t.Fatalf("RunSubsystem(DirectTTY inherit): %v", err)
	}
	if got, ok := dial.lastEscapeChar().Get(); !ok || !got.Equal(ctrlA) {
		t.Fatalf("RunSubsystem 未继承策略 EscapeChar=^A: ok=%v got=%v", ok, got)
	}

	// 4. RunSubsystem 显式传 EscapeChar=none -> 覆盖策略 ^A。
	if _, err := eng.RunSubsystem(ctx, engine.SubsystemRequest{
		RemoteCall: engine.RemoteCall{TargetInput: engine.TargetInput{TargetSpec: "node-pol-esc"}},
		Subsystem:  "netconf", RequestTTY: engine.RequestTTYYes, Stdin: bytes.NewReader(nil),
		EscapeChar: algebraic.Some(noneEsc),
	}); err != nil {
		t.Fatalf("RunSubsystem(DirectTTY override): %v", err)
	}
	if got, ok := dial.lastEscapeChar().Get(); !ok || !got.IsDisabled() {
		t.Fatalf("RunSubsystem 显式 EscapeChar=none 未覆盖策略: ok=%v got=%v", ok, got)
	}
}

func assertPrivilegedClearsStaleHelpOnNonDefaultPolicy(t *testing.T, ctx context.Context, ctrlA option.EscapeCharSpec) {
	t.Helper()
	term := sim.NewSimTerminalPort(true, 100, 30)
	term.SetInput([]byte("\r\x01?\r\x01."))
	term.SetBlockInputAfterData(false)
	esc := &enginePrivEscapeEscalator{SimPrivilegeEscalator: sim.NewSimPrivilegeEscalator()}
	eng, _, clean := mustBuildPolicyEscapeEngine(t, ctx, term, esc, ctrlA, false)
	defer clean()

	cmdPlan, _ := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind: execution.PlanKindCommand, Profile: execution.DefaultServerLaunchProfile(), Command: "vim",
	})
	sudoReq, _ := engine.NewPrivilegeRequest(engine.PrivilegeRequestSpec{Method: engine.PrivilegeMethodSudo, Command: cmdPlan})
	out, err := eng.ExecPrivileged(ctx, engine.PrivilegeExecRequest{
		RemoteCall:     engine.RemoteCall{TargetInput: engine.TargetInput{TargetSpec: "node-pol-esc"}},
		Privilege:      sudoReq,
		RequestTTY:     engine.RequestTTYYes,
		Stdin:          bytes.NewReader(nil),
		EscapeHelpText: "STALE_DEFAULT_TILDE_HELP\r\n",
	})
	if err != nil {
		t.Fatalf("ExecPrivileged(policy ^A) 失败: %v", err)
	}
	assertEngineOutcomeCode(t, "priv_exec_policy_ctrla", out, 255)
	got := string(term.Output())
	if !strings.Contains(got, "^A?") || strings.Contains(got, "STALE_DEFAULT_TILDE_HELP") {
		t.Fatalf("ExecPrivileged 策略继承非默认 ^A 时应清空失配默认帮助并渲染 ^A 帮助，实际=%q", got)
	}
}

func mustBuildPolicyEscapeEngine(
	t *testing.T,
	ctx context.Context,
	term *sim.SimTerminalPort,
	esc ports.PrivilegeEscalationPort,
	polEsc option.EscapeCharSpec,
	directTTY bool,
) (*engine.Engine, *escapeInheritDialer, func()) {
	t.Helper()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(20261231)
	auditClust := sim.NewSimAuditCluster()
	auditSink, _ := auditClust.NewSinkFromEntropy(rng.Fork())
	vault := sim.NewSimVault(rng.Fork())
	hid, _ := inventory.ParseHostID("h-pol-esc")
	ep, _ := netaddr.ParseEndpoint("10.33.0.10:22")
	host, _ := inventory.NewHost(inventory.HostSpec{ID: hid, Endpoint: ep})
	iid, _ := inventory.ParseIdentityID("id-pol-esc")
	u, _ := option.ParseUsername("ops")
	auth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	ident, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: iid, User: u, Auth: auth})
	nid, _ := inventory.ParseNodeID("node-pol-esc")
	node, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nid, HostRef: hid, IdentityRef: algebraic.Some(iid),
		Origin:  inventory.NewOriginManaged(),
		Options: option.UnsetOptionLayer().WithEscapeChar(polEsc),
	})
	g, _ := inventory.NewGraph(inventory.GraphSpec{
		Hosts: []inventory.Host{host}, Identities: []inventory.Identity{ident}, Nodes: []inventory.Node{node},
	})
	invStore, _ := sim.NewSimInventoryStore(g)
	dial := &escapeInheritDialer{inner: sim.NewSimDialer(clk, rng.Fork()), directTTY: directTTY}
	if esc == nil {
		esc = sim.NewSimPrivilegeEscalator()
	}
	var zeroLocalID ports.LocalIdentityInfo
	var zeroProbe ports.ShellProbeResult
	eng, err := engine.New(engine.Config{
		Profile: engine.PolicyProfileDirectOperator, Guardrail: engine.DefaultGuardrailConfig(),
		Clock: clk, Entropy: rng.Fork(), AuditSink: auditSink, Reconciler: auditClust,
		ScopedFS: sim.NewSimScopedRootFS(clk), HostTrust: sim.NewSimHostTrust(),
		Env: sim.NewSimEnvPort(map[string]string{"USER": "ops"}, zeroLocalID), Terminal: term,
		Vault: vault, VaultControl: vault, InventoryStore: invStore,
		PrivilegeEscalation: esc, ShellProbe: sim.NewSimShellProbe(zeroProbe),
		Dialer: dial,
	})
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	return eng, dial, func() { _ = eng.Close(ctx); _ = auditSink.Close() }
}
