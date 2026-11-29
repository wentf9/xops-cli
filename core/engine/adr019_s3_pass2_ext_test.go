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

// TestEngine_S3Pass2_CustomForwardAgentPropagationAndDNSFlags 验证：
//  1. Carbon P1-1：Engine.Exec / InteractiveSSH / RunSubsystem 未显式覆写 ForwardAgent/IdentityAgent 时，
//     自动透传 resolved.Policy() 的自定义 ForwardAgent 路径（而非退化为 "default"）；
//     显式 req.ForwardAgent 自动镜像入 CLIOptions，使 hop.Transport().ForwardAgent() 与 dial.Dialer S2-Note-1 对齐；
//  2. Carbon P1-5：TargetInput / ExecRequest / PlaybookRequest 暴露零值 false 的 AllowDNSResolve / AllowFullAdHocTier4，
//     CLI 显式置 true 时激活规范化，零值 false 时恒 0 DNS 调用。
func TestEngine_S3Pass2_CustomForwardAgentPropagationAndDNSFlags(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(20261210)
	auditClust := sim.NewSimAuditCluster()
	auditSink, _ := auditClust.NewSinkFromEntropy(rng.Fork())
	var emptyGraph inventory.Graph
	invStore, _ := sim.NewSimInventoryStore(emptyGraph)
	resolver := sim.NewSimCanonicalResolver(clk)
	resolver.SetHost("app.corp.example", "198.51.100.77")
	capDial := &agentCaptureDialer{inner: sim.NewSimDialer(clk, rng.Fork())}

	customFA, _ := option.ParseForwardAgent("/run/restricted-agent.sock")
	opsUser, _ := option.ParseUsername("ops")
	doms, _ := option.ParseCanonicalDomains([]string{"corp.example"})
	epFA, _ := netaddr.ParseEndpoint("10.66.0.10:22")
	vhFA, _ := ports.NewOpenSSHVirtualHost(ports.OpenSSHVirtualHostSpec{
		Alias: "custom-fa", Endpoint: algebraic.Some(epFA), User: algebraic.Some(opsUser),
		Layer: option.UnsetOptionLayer().WithUser(opsUser).WithForwardAgentSpec(customFA),
	})
	epApp, _ := netaddr.ParseEndpoint("app:22")
	vhApp, _ := ports.NewOpenSSHVirtualHost(ports.OpenSSHVirtualHostSpec{
		Alias: "app", Endpoint: algebraic.Some(epApp), User: algebraic.Some(opsUser),
		Layer: option.UnsetOptionLayer().WithUser(opsUser).WithCanonicalizeHostname(option.CanonicalizeAlways).WithCanonicalDomains(doms),
	})
	openSSH := &adversarialOpenSSHSource{
		virtuals: []ports.OpenSSHVirtualHost{vhFA, vhApp},
		byTarget: map[string]option.OptionLayer{
			"custom-fa": option.UnsetOptionLayer().WithUser(opsUser).WithForwardAgentSpec(customFA),
			"app":       option.UnsetOptionLayer().WithUser(opsUser).WithCanonicalizeHostname(option.CanonicalizeAlways).WithCanonicalDomains(doms),
		},
	}

	gCfg := engine.DefaultGuardrailConfig()
	gCfg.ApprovalThreshold = security.RiskDangerous
	var zeroID ports.LocalIdentityInfo
	eng, err := engine.New(engine.Config{
		Profile:           engine.PolicyProfileDirectOperator,
		Guardrail:         gCfg,
		Clock:             clk,
		Entropy:           rng.Fork(),
		AuditSink:         auditSink,
		ScopedFS:          sim.NewSimScopedRootFS(clk),
		HostTrust:         sim.NewSimHostTrust(),
		Env:               sim.NewSimEnvPort(map[string]string{"USER": "ops"}, zeroID),
		OpenSSH:           openSSH,
		CanonicalResolver: resolver,
		InventoryStore:    invStore,
		Forwarder:         sim.NewSimForwarder(),
		Dialer:            capDial,
	})
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	defer closeEngineChecked(t, eng)

	assertCustomForwardAgentPropagated(t, ctx, eng, capDial)
	assertAllowDNSResolveFlags(t, ctx, eng, resolver)
}

func assertCustomForwardAgentPropagated(t *testing.T, ctx context.Context, eng *engine.Engine, capDial *agentCaptureDialer) {
	t.Helper()
	// 1. Exec / InteractiveSSH / RunSubsystem 均从 resolved.Policy() 透传自定义 /run/restricted-agent.sock。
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

func assertAllowDNSResolveFlags(t *testing.T, ctx context.Context, eng *engine.Engine, resolver *sim.SimCanonicalResolver) {
	t.Helper()
	// 3. Carbon P1-5：AllowDNSResolve 零值 false -> 0 DNS；置 true 后 Exec 与 RunPlaybook 均触发规范化。
	if _, err := eng.Exec(ctx, engine.ExecRequest{TargetSpec: "app", Command: "id"}); err != nil {
		t.Fatalf("Exec(app, AllowDNS=false): %v", err)
	}
	if resolver.LookupCount() != 0 {
		t.Fatalf("AllowDNSResolve=false 期望 0 DNS，实际=%d", resolver.LookupCount())
	}
	if _, err := eng.Exec(ctx, engine.ExecRequest{TargetSpec: "app", Command: "id", AllowDNSResolve: true}); err != nil {
		t.Fatalf("Exec(app, AllowDNS=true): %v", err)
	}
	if resolver.LookupCount() == 0 {
		t.Fatalf("Exec(AllowDNSResolve=true) 期望触发 CanonicalResolver")
	}

	// Playbook 目标选择器开启 AllowDNSResolve=true 时亦可执行两轮规范化。
	beforePB := resolver.LookupCount()
	stID, _ := playbook.ParseStepID("s1")
	shAct, _ := playbook.NewStepShell(playbook.StepShellSpec{Command: "echo ok"})
	st, _ := playbook.NewStep(playbook.StepSpec{ID: stID, Name: "s1", Action: shAct})
	pbID, _ := playbook.ParsePlaybookID("pb-dns")
	appNID, _ := inventory.ParseNodeID("app")
	sel, _ := playbook.NewTargetSelector(playbook.TargetSelectorSpec{Nodes: []inventory.NodeID{appNID}})
	pb, _ := playbook.NewPlaybook(playbook.PlaybookSpec{
		Version: playbook.VersionV2, ID: pbID, Name: "pb-dns", OnError: playbook.OnErrorFailFast,
		Target: sel, Steps: algebraic.NewNonEmpty(st),
	})
	if res, err := eng.RunPlaybook(ctx, engine.PlaybookRequest{Playbook: pb, AllowDNSResolve: true}); err != nil || !res.IsValid() || res.Aborted() {
		t.Fatalf("RunPlaybook(AllowDNSResolve=true): err=%v res=%+v", err, res)
	}
	if resolver.LookupCount() <= beforePB {
		t.Fatalf("RunPlaybook(AllowDNSResolve=true) 期望触发 CanonicalResolver: before=%d after=%d", beforePB, resolver.LookupCount())
	}
}
