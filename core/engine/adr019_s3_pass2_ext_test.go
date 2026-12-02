package engine_test

import (
	"context"
	"sync"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/ports"
)

type agentCaptureDialer struct {
	inner     *sim.SimDialer
	mu        sync.Mutex
	hops      []plan.HopSpec
	lastAgent algebraic.Option[inventory.AgentSpec]
}

func (d *agentCaptureDialer) DialHop(ctx context.Context, hop plan.HopSpec, dig plan.HopDigest, parent ports.TransportConn) (ports.TransportConn, error) {
	d.mu.Lock()
	d.hops = append(d.hops, hop)
	d.mu.Unlock()
	c, err := d.inner.DialHop(ctx, hop, dig, parent)
	if err != nil {
		return nil, err
	}
	return &agentCaptureConn{SimTransportConn: c.(*sim.SimTransportConn), parent: d}, nil
}

type agentCaptureConn struct {
	*sim.SimTransportConn
	parent *agentCaptureDialer
}

func (c *agentCaptureConn) OpenSession(ctx context.Context) (ports.RemoteSession, error) {
	s, err := c.SimTransportConn.OpenSession(ctx)
	if err != nil {
		return nil, err
	}
	return &agentCaptureSess{RemoteSession: s, sub: s.(ports.SubsystemRemoteSession), parent: c.parent}, nil
}

type agentCaptureSess struct {
	ports.RemoteSession
	sub    ports.SubsystemRemoteSession
	parent *agentCaptureDialer
}

func (s *agentCaptureSess) Start(ctx context.Context, cmd execution.CommandPlan, streams ports.ExecStreams) error {
	s.parent.mu.Lock()
	s.parent.lastAgent = streams.ForwardAgent
	s.parent.mu.Unlock()
	return s.RemoteSession.Start(ctx, cmd, streams)
}

func (s *agentCaptureSess) StartShell(ctx context.Context, streams ports.ExecStreams) error {
	s.parent.mu.Lock()
	s.parent.lastAgent = streams.ForwardAgent
	s.parent.mu.Unlock()
	return s.RemoteSession.StartShell(ctx, streams)
}

func (s *agentCaptureSess) StartSubsystem(ctx context.Context, name string, streams ports.ExecStreams) error {
	s.parent.mu.Lock()
	s.parent.lastAgent = streams.ForwardAgent
	s.parent.mu.Unlock()
	return s.sub.StartSubsystem(ctx, name, streams)
}

// TestEngine_S3Pass2_CustomForwardAgentPropagationAndAdHocRulesFlags 验证：
//  1. Carbon P1-1：Engine.Exec / InteractiveSSH / RunSubsystem 未显式覆写 ForwardAgent/IdentityAgent 时，
//     自动透传 resolved.Policy()（含托管节点 Profile 继承）的自定义 ForwardAgent 路径（而非退化为 "default"）；
//     显式 req.ForwardAgent 自动镜像入 CLIOptions，使 hop.Transport().ForwardAgent() 与 dial.Dialer S2-Note-1 对齐；
//  2. ADR-021 R-B4 / R-B2：TargetInput / ExecRequest / PlaybookRequest 暴露零值 false 的 AllowAdHocRules / AllowDNSResolve，
//     零值 false 时恒不命中 AdHocRules 且 0 DNS；显式置 true 时 Exec 与 RunPlaybook 命中 AdHocRules -> Profile，
//     仅 ProbeDNSAddress+AllowDNSResolve=true 触发只读 DNS 探测（常规连接计划期 0 单 IP 冻结）。
func TestEngine_S3Pass2_CustomForwardAgentPropagationAndDNSFlags(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(20261210)
	auditClust := sim.NewSimAuditCluster()
	auditSink, _ := auditClust.NewSinkFromEntropy(rng.Fork())
	resolver := sim.NewSimDNSResolver(clk)
	resolver.SetHost("app.corp.example", "198.51.100.77")
	capDial := &agentCaptureDialer{inner: sim.NewSimDialer(clk, rng.Fork())}

	invStore, rules := buildPass2ManagedAndAdHocRig(t)

	gCfg := engine.DefaultGuardrailConfig()
	gCfg.ApprovalThreshold = security.RiskDangerous
	var zeroID ports.LocalIdentityInfo
	eng, err := engine.New(engine.Config{
		Profile:         engine.PolicyProfileDirectOperator,
		Guardrail:       gCfg,
		Clock:           clk,
		Entropy:         rng.Fork(),
		AuditSink:       auditSink,
		ScopedFS:        sim.NewSimScopedRootFS(clk),
		HostTrust:       sim.NewSimHostTrust(),
		Env:             sim.NewSimEnvPort(map[string]string{"USER": "ops"}, zeroID),
		AllowAdHocRules: true,
		AdHocRules:      rules,
		DNSResolver:     resolver,
		InventoryStore:  invStore,
		Forwarder:       sim.NewSimForwarder(),
		Dialer:          capDial,
	})
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	defer closeEngineChecked(t, eng)

	assertCustomForwardAgentPropagated(t, ctx, eng, capDial)
	assertAllowAdHocRulesAndDNSProbeFlags(t, ctx, eng, capDial, resolver)
}

func buildPass2ManagedAndAdHocRig(t *testing.T) (*sim.SimInventoryStore, inventory.AdHocRuleSet) {
	t.Helper()
	customFA, _ := option.ParseForwardAgent("/run/restricted-agent.sock")
	adhocFA, _ := option.ParseForwardAgent("/run/adhoc-rule-agent.sock")
	opsUser, _ := option.ParseUsername("ops")
	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	epFA, _ := netaddr.ParseEndpoint("10.66.0.10:22")
	hID, _ := inventory.ParseHostID("h-custom-fa")
	iID, _ := inventory.ParseIdentityID("id-ops")
	profFAID, _ := inventory.ParseProfileID("prof-custom-fa")
	profAdHocID, _ := inventory.ParseProfileID("prof-corp-adhoc")
	nID, _ := inventory.ParseNodeID("custom-fa")

	hObj, _ := inventory.NewHost(inventory.HostSpec{ID: hID, Endpoint: epFA})
	iObj, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: iID, User: opsUser, Auth: agentAuth})
	profFA, err := inventory.NewProfile(inventory.ProfileSpec{
		ID:      profFAID,
		Options: option.UnsetOptionLayer().WithForwardAgentSpec(customFA),
	})
	if err != nil {
		t.Fatalf("NewProfile(profFA): %v", err)
	}
	profAdHoc, err := inventory.NewProfile(inventory.ProfileSpec{
		ID:      profAdHocID,
		Options: option.UnsetOptionLayer().WithForwardAgentSpec(adhocFA),
	})
	if err != nil {
		t.Fatalf("NewProfile(profAdHoc): %v", err)
	}
	nObj, err := inventory.NewNode(inventory.NodeSpec{
		ID: nID, HostRef: hID, Profiles: []inventory.ProfileID{profFAID},
		Origin: inventory.NewOriginManaged(),
	})
	if err != nil {
		t.Fatalf("NewNode(custom-fa): %v", err)
	}
	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts:           []inventory.Host{hObj},
		Identities:      []inventory.Identity{iObj},
		Profiles:        []inventory.Profile{profFA, profAdHoc},
		DefaultIdentity: algebraic.Some(iID),
		Nodes:           []inventory.Node{nObj},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	store, err := sim.NewSimInventoryStore(g)
	if err != nil {
		t.Fatalf("NewSimInventoryStore: %v", err)
	}
	rule, err := inventory.NewAdHocRule(inventory.AdHocRuleSpec{
		Name:    "corp-domain-rule",
		Domains: []string{"corp.example"},
		Profile: profAdHocID,
	})
	if err != nil {
		t.Fatalf("NewAdHocRule: %v", err)
	}
	rules, err := inventory.NewAdHocRuleSet([]inventory.AdHocRule{rule})
	if err != nil {
		t.Fatalf("NewAdHocRuleSet: %v", err)
	}
	return store, rules
}

func assertCustomForwardAgentPropagated(t *testing.T, ctx context.Context, eng *engine.Engine, capDial *agentCaptureDialer) {
	t.Helper()
	// 1. Exec / InteractiveSSH / RunSubsystem 均从 resolved.Policy()（经 Profile 继承）透传自定义 /run/restricted-agent.sock。
	if _, err := eng.Exec(ctx, engine.ExecRequest{TargetSpec: "custom-fa", Command: "id"}); err != nil {
		t.Fatalf("Exec(custom-fa): %v", err)
	}
	if ag, ok := capDial.lastAgent.Get(); !ok || ag.String() != "/run/restricted-agent.sock" {
		t.Fatalf("Exec 应透传策略自定义代理路径，实际=(%v,%v)", ag, ok)
	}
	if _, err := eng.InteractiveSSH(ctx, engine.InteractiveSSHRequest{TargetSpec: "custom-fa"}); err != nil {
		t.Fatalf("InteractiveSSH(custom-fa): %v", err)
	}
	if ag, ok := capDial.lastAgent.Get(); !ok || ag.String() != "/run/restricted-agent.sock" {
		t.Fatalf("InteractiveSSH 应透传策略自定义代理路径，实际=(%v,%v)", ag, ok)
	}
	if _, err := eng.RunSubsystem(ctx, engine.SubsystemRequest{
		RemoteCall: engine.RemoteCall{TargetInput: engine.TargetInput{TargetSpec: "custom-fa"}},
		Subsystem:  "sftp",
	}); err != nil {
		t.Fatalf("RunSubsystem(custom-fa): %v", err)
	}
	if ag, ok := capDial.lastAgent.Get(); !ok || ag.String() != "/run/restricted-agent.sock" {
		t.Fatalf("RunSubsystem 应透传策略自定义代理路径，实际=(%v,%v)", ag, ok)
	}

	// 2. 显式 req.ForwardAgent 自动镜像入 CLIOptions，确保 hop.Transport().ForwardAgent()==true。
	capDial.hops = nil
	explicitFA, _ := option.ParseForwardAgent("/run/explicit-agent.sock")
	if _, err := eng.Exec(ctx, engine.ExecRequest{
		TargetSpec: "ops@10.66.0.20:22", Command: "id", ForwardAgent: algebraic.Some(explicitFA), ExplicitForwardAgent: true,
	}); err != nil {
		t.Fatalf("Exec(explicitFA): %v", err)
	}
	if len(capDial.hops) == 0 || !capDial.hops[0].Transport().ForwardAgent() {
		t.Fatalf("显式 req.ForwardAgent 必须镜像入 CLIOptions 使 hop.Transport().ForwardAgent()==true，实际=%+v", capDial.hops)
	}
	if ag, ok := capDial.lastAgent.Get(); !ok || ag.String() != "/run/explicit-agent.sock" {
		t.Fatalf("显式 req.ForwardAgent 透传失配: got=(%v,%v)", ag, ok)
	}
}

func assertAllowAdHocRulesAndDNSProbeFlags(t *testing.T, ctx context.Context, eng *engine.Engine, capDial *agentCaptureDialer, resolver *sim.SimDNSResolver) {
	t.Helper()
	// 3. ADR-021 R-B4：AllowAdHocRules 零值 false -> 不命中 AdHocRules 且 0 DNS。
	capDial.lastAgent = algebraic.None[inventory.AgentSpec]()
	if _, err := eng.Exec(ctx, engine.ExecRequest{TargetSpec: "ops@app.corp.example", Command: "id"}); err != nil {
		t.Fatalf("Exec(app.corp.example, AllowAdHocRules=false): %v", err)
	}
	if capDial.lastAgent.IsSome() {
		t.Fatalf("AllowAdHocRules=false 不应命中 AdHocRules Profile，实际 ForwardAgent=%v", capDial.lastAgent)
	}
	if resolver.LookupCount() != 0 {
		t.Fatalf("AllowDNSResolve=false 期望 0 DNS，实际=%d", resolver.LookupCount())
	}

	// 4. 显式 AllowAdHocRules=true -> 命中 corp-domain-rule -> prof-corp-adhoc（仍保持计划期 0 DNS 单 IP 冻结）。
	capDial.lastAgent = algebraic.None[inventory.AgentSpec]()
	if _, err := eng.Exec(ctx, engine.ExecRequest{
		TargetSpec: "ops@app.corp.example", Command: "id", AllowAdHocRules: true,
	}); err != nil {
		t.Fatalf("Exec(app.corp.example, AllowAdHocRules=true): %v", err)
	}
	if ag, ok := capDial.lastAgent.Get(); !ok || ag.String() != "/run/adhoc-rule-agent.sock" {
		t.Fatalf("Exec(AllowAdHocRules=true) 应命中 AdHocRule Profile 自定义代理路径，实际=(%v,%v)", ag, ok)
	}
	if resolver.LookupCount() != 0 {
		t.Fatalf("ADR-021 R-B2 常规连接计划期不应冻结单 IP，期望 0 DNS，实际=%d", resolver.LookupCount())
	}

	// 5. 只读诊断探测：AllowDNSResolve=true + ProbeDNSAddress=true 触发只读 DNS 探测。
	if _, err := eng.ResolveTarget(ctx, engine.ResolveTargetRequest{
		Target: "ops@app.corp.example", AllowDNSResolve: true, ProbeDNSAddress: true, AllowAdHocRules: true,
	}); err != nil {
		t.Fatalf("ResolveTarget(ProbeDNSAddress=true): %v", err)
	}
	if resolver.LookupCount() == 0 {
		t.Fatalf("ResolveTarget(AllowDNSResolve=true, ProbeDNSAddress=true) 期望触发只读 DNS 探测")
	}

	// 6. Playbook 选择器开启 AllowAdHocRules=true 时临时目标同样透传 AdHocRule Profile。
	capDial.lastAgent = algebraic.None[inventory.AgentSpec]()
	stID, _ := playbook.ParseStepID("s1")
	shAct, _ := playbook.NewStepShell(playbook.StepShellSpec{Command: "echo ok"})
	st, _ := playbook.NewStep(playbook.StepSpec{ID: stID, Name: "s1", Action: shAct})
	pbID, _ := playbook.ParsePlaybookID("pb-adhoc")
	sel, _ := playbook.NewTargetSelector(playbook.TargetSelectorSpec{All: true})
	pb, _ := playbook.NewPlaybook(playbook.PlaybookSpec{
		Version: playbook.VersionV2, ID: pbID, Name: "pb-adhoc", OnError: playbook.OnErrorFailFast,
		Target: sel, Steps: algebraic.NewNonEmpty(st),
	})
	if res, err := eng.RunPlaybook(ctx, engine.PlaybookRequest{
		Playbook:        pb,
		Selection:       algebraic.Some(engine.SelectionRequest{Targets: []string{"ops@app.corp.example"}}),
		AllowAdHocRules: true,
	}); err != nil || !res.IsValid() || res.Aborted() {
		t.Fatalf("RunPlaybook(AllowAdHocRules=true): err=%v res=%+v", err, res)
	}
}
