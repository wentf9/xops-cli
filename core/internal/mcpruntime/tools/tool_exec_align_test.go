package tools

import (
	"context"
	"encoding/json/jsontext"
	"errors"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools/internal/toolutil"
	"github.com/wentf9/xops-cli/core/internal/sim"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	"github.com/wentf9/xops-cli/core/ports"
)

type execAlignFixture struct {
	reg      *Registry
	nodeFish execution.LaunchProfile
	autoPol  inventory.PrivilegePolicy
	suPatPol inventory.PrivilegePolicy
	nonePol  inventory.PrivilegePolicy
	nodeRef  secret.Ref
}

func mustBuildExecAlignFixture(t *testing.T) execAlignFixture {
	t.Helper()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(20261130)
	auditSink, err := sim.NewSimAuditCluster().NewSinkFromEntropy(rng.Fork())
	if err != nil {
		t.Fatalf("NewSinkFromEntropy: %v", err)
	}
	t.Cleanup(func() { _ = auditSink.Close() })
	pol, _ := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{ApprovalThreshold: security.RiskDangerous})
	g, err := gate.NewGate(gate.GateConfig{
		Profile: gate.PolicyProfileStrictAgent, Policy: pol, AuditSink: auditSink, Clock: clk, Entropy: rng.Fork(),
	})
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}

	globalCsh, _ := execution.NewLaunchProfile(execution.LaunchProfileSpec{
		Dialect: algebraic.Some(execution.DialectCsh), Interpreter: execution.InterpreterCsh, Login: execution.LoginModeInherit,
	})
	nodeFish, _ := execution.NewLaunchProfile(execution.LaunchProfileSpec{
		Dialect: algebraic.Some(execution.DialectFish), Interpreter: execution.InterpreterFish, Login: execution.LoginModeInherit,
	})
	autoPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{
		Method: inventory.PrivilegePolicyAuto, NonInteractive: true,
	})
	suPatPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{
		Method: inventory.PrivilegePolicySu, PromptPattern: algebraic.Some("Mot de passe:"),
	})
	nonePol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicyNone})
	nodeRef, _ := secret.ParseRef("sim-aes256gcm/node-priv-pw")

	hid, _ := inventory.ParseHostID("h-align")
	ch, _ := netaddr.ParseCanonicalHost("10.21.0.10")
	ep, _ := netaddr.NewEndpoint(ch, 22)
	host, _ := inventory.NewHost(inventory.HostSpec{ID: hid, Endpoint: ep})
	iid, _ := inventory.ParseIdentityID("id-align")
	user, _ := option.ParseUsername("ops")
	auth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	ident, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: iid, User: user, Auth: auth})

	nidAuto, _ := inventory.ParseNodeID("fish-auto")
	nAuto, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nidAuto, HostRef: hid, IdentityRef: algebraic.Some(iid), Execution: algebraic.Some(nodeFish),
		Privilege: algebraic.Some(autoPol), PrivilegePasswordRef: algebraic.Some(nodeRef), Origin: inventory.NewOriginManaged(),
	})
	nidSu, _ := inventory.ParseNodeID("fish-su-pat")
	nSu, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nidSu, HostRef: hid, IdentityRef: algebraic.Some(iid), Execution: algebraic.Some(nodeFish),
		Privilege: algebraic.Some(suPatPol), PrivilegePasswordRef: algebraic.Some(nodeRef), Origin: inventory.NewOriginManaged(),
	})
	nidNone, _ := inventory.ParseNodeID("priv-none")
	nNone, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nidNone, HostRef: hid, IdentityRef: algebraic.Some(iid), Privilege: algebraic.Some(nonePol), Origin: inventory.NewOriginManaged(),
	})
	nidPlain, _ := inventory.ParseNodeID("plain-node")
	nPlain, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nidPlain, HostRef: hid, IdentityRef: algebraic.Some(iid), Origin: inventory.NewOriginManaged(),
	})

	graph, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: []inventory.Host{host}, Identities: []inventory.Identity{ident},
		Nodes: []inventory.Node{nAuto, nSu, nNone, nPlain}, KnownStores: []string{"sim-aes256gcm"},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	store, err := sim.NewSimInventoryStore(graph)
	if err != nil {
		t.Fatalf("NewSimInventoryStore: %v", err)
	}
	idInfo, _ := ports.NewLocalIdentityInfo(ports.LocalIdentityInfoSpec{LocalHost: "ws", LocalUser: "ops", LocalUID: "1000", HomeDir: "/home/ops"})
	invSvc, err := ucinv.NewService(ucinv.ServiceConfig{
		Env: sim.NewSimEnvPort(nil, idInfo), Store: store, Gate: g, Clock: clk, Entropy: rng.Fork(),
		DefaultExecution: algebraic.Some(globalCsh), KnownStores: []string{"sim-aes256gcm"},
	})
	if err != nil {
		t.Fatalf("ucinv.NewService: %v", err)
	}
	reg, err := NewRegistry(RegistryConfig{Gate: g, Inventory: invSvc})
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	return execAlignFixture{
		reg: reg, nodeFish: nodeFish, autoPol: autoPol, suPatPol: suPatPol, nonePol: nonePol, nodeRef: nodeRef,
	}
}

func mustDecodeTerminalExecArgs(t *testing.T, raw string) terminalExecArgs {
	t.Helper()
	args, err := toolutil.DecodeToolArgs[terminalExecArgs](jsontext.Value(raw))
	if err != nil {
		t.Fatalf("DecodeToolArgs(%s): %v", raw, err)
	}
	return args
}

// TestExecSingle_InheritsNodeExecutionWithoutGlobalShadowing 验证 MCP terminal_exec action=exec
// 完整透传节点级 NodeExecution（如 fish），且未配置节点 Execution 的节点与 AdHoc 目标保持 None 不被 Global 污染。
func TestExecSingle_InheritsNodeExecutionWithoutGlobalShadowing(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	fx := mustBuildExecAlignFixture(t)
	outBuf, errBuf := toolutil.NewBoundedBuffer(1024), toolutil.NewBoundedBuffer(1024)

	fishArgs := mustDecodeTerminalExecArgs(t, `{"action":"exec","target":"fish-auto","command":"echo hi"}`)
	reqFish, err := fx.reg.buildExecSingleRequest(ctx, fishArgs, algebraic.None[security.RiskLevel](), algebraic.None[gate.ApprovalSubmission](), outBuf, errBuf)
	if err != nil {
		t.Fatalf("buildExecSingleRequest(fish-auto): %v", err)
	}
	assertOptEqual(t, "fish-auto.NodeExecution", reqFish.NodeExecution, algebraic.Some(fx.nodeFish))

	for _, target := range []string{"plain-node", "ops@10.21.0.99"} {
		args := mustDecodeTerminalExecArgs(t, `{"action":"exec","target":"`+target+`","command":"echo hi"}`)
		req, err := fx.reg.buildExecSingleRequest(ctx, args, algebraic.None[security.RiskLevel](), algebraic.None[gate.ApprovalSubmission](), outBuf, errBuf)
		if err != nil {
			t.Fatalf("buildExecSingleRequest(%s): %v", target, err)
		}
		assertOptEqual(t, target+".NodeExecution", req.NodeExecution, algebraic.None[execution.LaunchProfile]())
	}
}

// TestExecPrivileged_InheritsNodeExecutionPrivilegeAndPasswordRef 验证 MCP terminal_exec action=exec_privileged
// 与 Engine.ExecPrivileged 对齐：继承 Node.Execution、Node.Privilege（含 auto/non_interactive/prompt_pattern）与
// Node.PrivilegePasswordRef，支持显式 privilege_method="auto" 及全参数覆写，并恒保持 PromptMode=PrivilegePromptDeny。
func TestExecPrivileged_InheritsNodeExecutionPrivilegeAndPasswordRef(t *testing.T) {
	defer goleak.VerifyNone(t)
	fx := mustBuildExecAlignFixture(t)
	assertExecPrivInheritAutoAndSuPattern(t, fx)
	assertExecPrivExplicitAutoAndOverrides(t, fx)
	assertExecPrivInvalidParamsFailClosed(t, fx)
}

func assertExecPrivInheritAutoAndSuPattern(t *testing.T, fx execAlignFixture) {
	t.Helper()
	ctx := context.Background()
	outBuf, errBuf := toolutil.NewBoundedBuffer(1024), toolutil.NewBoundedBuffer(1024)

	// 1. 省略 privilege_method/password_ref/non_interactive -> 完整继承 fish-auto 的 Node.Execution + Policy(auto, non_interactive=true) + PasswordRef。
	autoArgs := mustDecodeTerminalExecArgs(t, `{"action":"exec_privileged","target":"fish-auto","command":"id","target_user":"deploy","timeout":"12s"}`)
	reqAuto, err := fx.reg.buildExecPrivilegedRequest(ctx, autoArgs, algebraic.None[security.RiskLevel](), algebraic.None[gate.ApprovalSubmission](), outBuf, errBuf)
	if err != nil {
		t.Fatalf("buildExecPrivilegedRequest(fish-auto): %v", err)
	}
	if reqAuto.Privilege.IsValid() || reqAuto.PromptMode != ports.PrivilegePromptDeny || !reqAuto.Command.IsSome() {
		t.Fatalf("节点策略继承路径应走 Policy+Command 且 PromptMode=Deny: %+v", reqAuto)
	}
	assertOptEqual(t, "auto.NodeExecution", reqAuto.NodeExecution, algebraic.Some(fx.nodeFish))
	assertOptEqual(t, "auto.Policy", reqAuto.Policy, algebraic.Some(fx.autoPol))
	assertOptEqual(t, "auto.PasswordRef", reqAuto.PasswordRef, algebraic.Some(fx.nodeRef))
	wantUser, _ := option.ParseUsername("deploy")
	assertOptEqual(t, "auto.TargetUser", reqAuto.TargetUser, algebraic.Some(wantUser))
	assertOptEqual(t, "auto.Timeout", reqAuto.Timeout, algebraic.Some(algebraic.FromStdDuration(12*time.Second)))

	// 2. 省略 privilege_method -> 继承 su + 自定义 prompt_pattern；显式 non_interactive=true 仅覆写该位并保留 prompt_pattern。
	suArgs := mustDecodeTerminalExecArgs(t, `{"action":"exec_privileged","target":"fish-su-pat","command":"whoami"}`)
	reqSu, err := fx.reg.buildExecPrivilegedRequest(ctx, suArgs, algebraic.None[security.RiskLevel](), algebraic.None[gate.ApprovalSubmission](), outBuf, errBuf)
	if err != nil {
		t.Fatalf("buildExecPrivilegedRequest(fish-su-pat): %v", err)
	}
	assertOptEqual(t, "su.NodeExecution", reqSu.NodeExecution, algebraic.Some(fx.nodeFish))
	assertOptEqual(t, "su.Policy", reqSu.Policy, algebraic.Some(fx.suPatPol))
	assertOptEqual(t, "su.PasswordRef", reqSu.PasswordRef, algebraic.Some(fx.nodeRef))
	if reqSu.PromptMode != ports.PrivilegePromptDeny {
		t.Fatalf("MCP exec_privileged 必须恒 PromptMode=Deny，实际=%v", reqSu.PromptMode)
	}

	suNIArgs := mustDecodeTerminalExecArgs(t, `{"action":"exec_privileged","target":"fish-su-pat","command":"whoami","non_interactive":true}`)
	reqSuNI, err := fx.reg.buildExecPrivilegedRequest(ctx, suNIArgs, algebraic.None[security.RiskLevel](), algebraic.None[gate.ApprovalSubmission](), outBuf, errBuf)
	if err != nil {
		t.Fatalf("buildExecPrivilegedRequest(fish-su-pat non_interactive): %v", err)
	}
	wantSuNI, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{
		Method: inventory.PrivilegePolicySu, NonInteractive: true, PromptPattern: algebraic.Some("Mot de passe:"),
	})
	assertOptEqual(t, "suNI.Policy", reqSuNI.Policy, algebraic.Some(wantSuNI))
}

func assertExecPrivExplicitAutoAndOverrides(t *testing.T, fx execAlignFixture) {
	t.Helper()
	ctx := context.Background()
	outBuf, errBuf := toolutil.NewBoundedBuffer(1024), toolutil.NewBoundedBuffer(1024)

	// 1. 显式 privilege_method="auto" 在无节点策略的 plain-node 上可构造 Policy(auto, non_interactive=false)。
	plainAutoArgs := mustDecodeTerminalExecArgs(t, `{"action":"exec_privileged","target":"plain-node","command":"id","privilege_method":"auto"}`)
	reqPlainAuto, err := fx.reg.buildExecPrivilegedRequest(ctx, plainAutoArgs, algebraic.None[security.RiskLevel](), algebraic.None[gate.ApprovalSubmission](), outBuf, errBuf)
	if err != nil {
		t.Fatalf("buildExecPrivilegedRequest(plain auto): %v", err)
	}
	wantPlainAuto, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicyAuto})
	assertOptEqual(t, "plainAuto.Policy", reqPlainAuto.Policy, algebraic.Some(wantPlainAuto))
	if reqPlainAuto.Privilege.IsValid() || !reqPlainAuto.Command.IsSome() || reqPlainAuto.PromptMode != ports.PrivilegePromptDeny {
		t.Fatalf("显式 auto 必须构造 Policy+Command 且 PromptMode=Deny: %+v", reqPlainAuto)
	}

	// 2. 显式 privilege_method="auto" + non_interactive=false 覆盖 fish-auto 节点的 non_interactive=true。
	autoOverrideArgs := mustDecodeTerminalExecArgs(t, `{"action":"exec_privileged","target":"fish-auto","command":"id","privilege_method":"auto","non_interactive":false}`)
	reqAutoOvr, err := fx.reg.buildExecPrivilegedRequest(ctx, autoOverrideArgs, algebraic.None[security.RiskLevel](), algebraic.None[gate.ApprovalSubmission](), outBuf, errBuf)
	if err != nil {
		t.Fatalf("buildExecPrivilegedRequest(auto override): %v", err)
	}
	assertOptEqual(t, "autoOvr.Policy", reqAutoOvr.Policy, algebraic.Some(wantPlainAuto))

	// 3. 显式 privilege_method="sudo" + password_ref 覆盖节点策略与节点凭据引用，同时保留 NodeExecution。
	ovrRef, _ := secret.ParseRef("sim-aes256gcm/override-pw")
	ovrArgs := mustDecodeTerminalExecArgs(t, `{"action":"exec_privileged","target":"fish-su-pat","command":"id","privilege_method":"sudo","non_interactive":true,"password_ref":"sim-aes256gcm/override-pw","target_user":"root","timeout":"20s"}`)
	reqOvr, err := fx.reg.buildExecPrivilegedRequest(ctx, ovrArgs, algebraic.None[security.RiskLevel](), algebraic.None[gate.ApprovalSubmission](), outBuf, errBuf)
	if err != nil {
		t.Fatalf("buildExecPrivilegedRequest(explicit override): %v", err)
	}
	if !reqOvr.Privilege.IsValid() || reqOvr.Privilege.Method() != ports.PrivilegeMethodSudo || !reqOvr.Privilege.NonInteractive() {
		t.Fatalf("显式 sudo 覆写未生成合法 PrivilegeRequest: %+v", reqOvr.Privilege)
	}
	if reqOvr.Policy.IsSome() || reqOvr.Command.IsSome() || reqOvr.PromptMode != ports.PrivilegePromptDeny {
		t.Fatalf("显式具体提权方式不得同时填充 Policy/Command 且必须保持 PromptMode=Deny: %+v", reqOvr)
	}
	assertOptEqual(t, "ovr.NodeExecution", reqOvr.NodeExecution, algebraic.Some(fx.nodeFish))
	assertOptEqual(t, "ovr.PasswordRef", reqOvr.PasswordRef, algebraic.Some(ovrRef))
	wantRoot, _ := option.ParseUsername("root")
	assertOptEqual(t, "ovr.TargetUser", reqOvr.Privilege.TargetUser(), algebraic.Some(wantRoot))
	assertOptEqual(t, "ovr.Timeout", reqOvr.Privilege.Timeout(), algebraic.Some(algebraic.FromStdDuration(20*time.Second)))
}

func assertExecPrivInvalidParamsFailClosed(t *testing.T, fx execAlignFixture) {
	t.Helper()
	ctx := context.Background()
	outBuf, errBuf := toolutil.NewBoundedBuffer(1024), toolutil.NewBoundedBuffer(1024)

	badPayloads := []struct {
		name string
		raw  string
	}{
		{"plain_missing_method", `{"action":"exec_privileged","target":"plain-node","command":"id"}`},
		{"explicit_none_method", `{"action":"exec_privileged","target":"fish-auto","command":"id","privilege_method":"none"}`},
		{"explicit_empty_method", `{"action":"exec_privileged","target":"fish-auto","command":"id","privilege_method":""}`},
		{"explicit_invalid_method", `{"action":"exec_privileged","target":"fish-auto","command":"id","privilege_method":"pkexec"}`},
		{"node_none_with_non_interactive", `{"action":"exec_privileged","target":"priv-none","command":"id","non_interactive":true}`},
	}
	for _, tc := range badPayloads {
		args := mustDecodeTerminalExecArgs(t, tc.raw)
		if _, err := fx.reg.buildExecPrivilegedRequest(ctx, args, algebraic.None[security.RiskLevel](), algebraic.None[gate.ApprovalSubmission](), outBuf, errBuf); !errors.Is(err, protocol.ErrInvalidParams) {
			t.Fatalf("非法入参 %s 期望 protocol.ErrInvalidParams，实际=%v", tc.name, err)
		}
	}

	// 节点持久化 Privilege=none 且未传 non_interactive 时按 Engine 对齐透传 Policy=none（交由 session 拒绝 privilege_none）。
	noneArgs := mustDecodeTerminalExecArgs(t, `{"action":"exec_privileged","target":"priv-none","command":"id"}`)
	reqNone, err := fx.reg.buildExecPrivilegedRequest(ctx, noneArgs, algebraic.None[security.RiskLevel](), algebraic.None[gate.ApprovalSubmission](), outBuf, errBuf)
	if err != nil {
		t.Fatalf("buildExecPrivilegedRequest(priv-none): %v", err)
	}
	assertOptEqual(t, "none.Policy", reqNone.Policy, algebraic.Some(fx.nonePol))
	if reqNone.PromptMode != ports.PrivilegePromptDeny {
		t.Fatalf("MCP exec_privileged(priv-none) 必须保持 PromptMode=Deny，实际=%v", reqNone.PromptMode)
	}

	// MCP file/transfer CallBase 纵深防御：恒设置 Privilege.PromptMode=PrivilegePromptDeny 且 Policy=None。
	base, err := fx.reg.buildTransferCallBase(ctx, "fish-auto", algebraic.None[security.RiskLevel](), algebraic.None[protocol.ApprovalSubmissionDTO]())
	if err != nil {
		t.Fatalf("buildTransferCallBase(fish-auto): %v", err)
	}
	if base.Privilege.Policy.IsSome() || base.Privilege.PromptMode != ports.PrivilegePromptDeny {
		t.Fatalf("MCP transfer CallBase 必须显式置 PromptMode=Deny 且不激活提权策略: %+v", base.Privilege)
	}
}
