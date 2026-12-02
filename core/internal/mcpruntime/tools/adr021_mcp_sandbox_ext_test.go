package tools_test

import (
	"context"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools"
	"github.com/wentf9/xops-cli/core/internal/sim"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	"github.com/wentf9/xops-cli/core/ports"
)

type adr021MCPFixture struct {
	g       *gate.Gate
	hostSvc *ucinv.Service
	mcpSvc  *ucinv.Service
	reg     *tools.Registry
	dns     *sim.SimDNSResolver
	root    pathalg.LocalSourcePath
}

func newADR021MCPFixture(t *testing.T) *adr021MCPFixture {
	t.Helper()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(202612032)
	cluster := sim.NewSimAuditCluster()
	sink, err := cluster.NewSinkFromEntropy(rng.Fork())
	if err != nil {
		t.Fatalf("NewSinkFromEntropy: %v", err)
	}
	t.Cleanup(func() { _ = sink.Close() })

	pol, err := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{
		ApprovalThreshold: security.RiskDangerous,
		NoElicitFallback:  gate.NoElicitFallbackDeny,
	})
	if err != nil {
		t.Fatalf("NewGuardrailPolicy: %v", err)
	}
	g, err := gate.NewGate(gate.GateConfig{
		Profile: gate.PolicyProfileStrictAgent, Policy: pol, AuditSink: sink, Clock: clk, Entropy: rng.Fork(),
	})
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}

	vault := sim.NewSimVault(rng.Fork())
	vaultRef, _ := secret.ParseRef("sim-aes256gcm/adhoc-rule-pw")
	_ = secret.WithBytes([]byte("top-secret-rule-pass"), func(box *secret.SecretBox) error {
		return vault.PutAndVerify(context.Background(), vaultRef, box)
	})

	graph, rules := buildADR021MCPGraphAndRules(t, vaultRef)
	store, err := sim.NewSimInventoryStore(graph)
	if err != nil {
		t.Fatalf("NewSimInventoryStore: %v", err)
	}
	dnsRes := sim.NewSimDNSResolver(nil)
	dnsRes.SetHost("app.corp.internal", "10.88.0.5")

	fileImp := sim.NewSimFileFormatImporter("openssh")
	rootPath, _ := pathalg.ParseLocalSourcePath("/home/ops/.ssh/config")
	_ = fileImp.PutFile(rootPath, []byte("file-only,10.88.9.9,22,ops\n"))

	idInfo, _ := ports.NewLocalIdentityInfo(ports.LocalIdentityInfoSpec{
		LocalHost: "ws", LocalUser: "ops", LocalUID: "1000", HomeDir: "/home/ops",
	})
	hostSvc, err := ucinv.NewService(ucinv.ServiceConfig{
		Env: sim.NewSimEnvPort(nil, idInfo), Store: store, Gate: g, Vault: vault, VaultControl: vault,
		DNSResolver: dnsRes, Clock: clk, Entropy: rng.Fork(), KnownStores: []string{"sim-aes256gcm"},
		Importers: []ports.FormatImporter{fileImp}, AllowAdHocRules: true, AdHocRules: rules,
	})
	if err != nil {
		t.Fatalf("ucinv.NewService: %v", err)
	}
	mcpSvc := hostSvc.ForMCPSandbox()
	reg, err := tools.NewRegistry(tools.RegistryConfig{
		Gate: g, Inventory: mcpSvc, Clock: clk,
	})
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	return &adr021MCPFixture{
		g: g, hostSvc: hostSvc, mcpSvc: mcpSvc, reg: reg, dns: dnsRes, root: rootPath,
	}
}

func buildADR021MCPGraphAndRules(t *testing.T, vaultRef secret.Ref) (inventory.Graph, inventory.AdHocRuleSet) {
	t.Helper()
	hBastID, _ := inventory.ParseHostID("h-bastion")
	epBast, _ := netaddr.ParseEndpoint("10.88.0.1:22")
	hBast, _ := inventory.NewHost(inventory.HostSpec{ID: hBastID, Endpoint: epBast})

	hAppID, _ := inventory.ParseHostID("h-app")
	epApp, _ := netaddr.ParseEndpoint("10.88.0.2:22")
	hApp, _ := inventory.NewHost(inventory.HostSpec{ID: hAppID, Endpoint: epApp})

	idOpsID, _ := inventory.ParseIdentityID("id-ops")
	uOps, _ := option.ParseUsername("ops")
	authAg, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	idOps, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: idOpsID, User: uOps, Auth: authAg})

	idRuleID, _ := inventory.ParseIdentityID("id-rule")
	uRule, _ := option.ParseUsername("ruleuser")
	authPw, _ := inventory.NewAuthPassword(vaultRef)
	idRule, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: idRuleID, User: uRule, Auth: authPw})

	nBastID, _ := inventory.ParseNodeID("bastion")
	nBast, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nBastID, HostRef: hBastID, IdentityRef: algebraic.Some(idOpsID), Origin: inventory.NewOriginManaged(),
	})

	pRuleID, _ := inventory.ParseProfileID("p-adhoc-rule")
	pjBast, _ := option.ParseProxyJump("bastion")
	pRule, _ := inventory.NewProfile(inventory.ProfileSpec{
		ID: pRuleID, IdentityRef: algebraic.Some(idRuleID), Proxy: pjBast,
	})

	pDanglingID, _ := inventory.ParseProfileID("p-adhoc-dangling")
	cidr, _ := netaddr.ParseIPPrefix("10.88.0.0/24")
	rNet, err := inventory.NewAdHocRule(inventory.AdHocRuleSpec{
		Name: "corp-net", CIDRs: []netaddr.IPPrefix{cidr}, Domains: []string{"corp.internal"}, Profile: pRuleID,
	})
	if err != nil {
		t.Fatalf("NewAdHocRule(corp-net): %v", err)
	}
	cidrGhost, _ := netaddr.ParseIPPrefix("10.89.0.0/24")
	rGhost, err := inventory.NewAdHocRule(inventory.AdHocRuleSpec{
		Name: "ghost-net", CIDRs: []netaddr.IPPrefix{cidrGhost}, Profile: pDanglingID,
	})
	if err != nil {
		t.Fatalf("NewAdHocRule(ghost-net): %v", err)
	}
	rules, err := inventory.NewAdHocRuleSet([]inventory.AdHocRule{rNet, rGhost})
	if err != nil {
		t.Fatalf("NewAdHocRuleSet: %v", err)
	}
	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: []inventory.Host{hBast, hApp}, Identities: []inventory.Identity{idOps, idRule},
		Profiles: []inventory.Profile{pRule}, Nodes: []inventory.Node{nBast},
		KnownStores: []string{"sim-aes256gcm"},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	return g, rules
}

func assertMCPCallErrKey(t *testing.T, label string, err, wantSentinel error, wantKey domi18n.MessageID) {
	t.Helper()
	if !errors.Is(err, wantSentinel) {
		t.Fatalf("%s: 期望 errors.Is(%v)，实际=%v", label, wantSentinel, err)
	}
	if id, ok := domi18n.ErrorID(err); !ok || id != wantKey {
		t.Fatalf("%s: ErrorID 期望 %q，实际 ok=%v id=%q (err=%v)", label, wantKey, ok, id, err)
	}
}

// TestMCPNodes_ProfileCRUDDefaultIdentityAndNodeViews 验证 ADR-021 MCP nodes 扩展能力：
//  1. Profile CRUD（create/list/get/update/upsert/delete_profile）完整闭环；
//  2. set_default_identity 设置与清空（clear:true），list_identities 呈现 default_identity；
//  3. 创建省略 identity 且绑定 profiles 的节点、doctor 输出 profile_count、rename_node 级联 rewritten_jump_profiles；
//  4. sync_source 在手工 create/update CRUD 下严格只读拒写。
func TestMCPNodes_ProfileCRUDDefaultIdentityAndNodeViews(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	fx := newADR021MCPFixture(t)

	// 1. Profile CRUD：create / list / get / update / upsert（先建独立跳板节点 app-gw 供 p-app 级联测试，避免触碰 adhoc_rules 保护的 p-adhoc-rule）。
	callNodesOK(t, ctx, fx.reg, `{"action":"create_node","node":{"id":"app-gw","host":"h-bastion","identity":"id-ops","origin":{"kind":"managed"}}}`)
	callNodesOK(t, ctx, fx.reg, `{"action":"create_profile","profile":{"id":"p-app","identity":"id-ops","proxy":{"kind":"jump","hops":["app-gw"]},"tags":["app"]}}`)
	listRes := callNodesOK(t, ctx, fx.reg, `{"action":"list_profiles"}`)
	if !strings.Contains(string(listRes.StructuredContent), `"p-app"`) || !strings.Contains(string(listRes.StructuredContent), `"p-adhoc-rule"`) {
		t.Fatalf("list_profiles 缺少预期模板: %s", listRes.StructuredContent)
	}
	getRes := callNodesOK(t, ctx, fx.reg, `{"action":"get_profile","id":"p-app"}`)
	if !strings.Contains(string(getRes.StructuredContent), `"app-gw"`) {
		t.Fatalf("get_profile 缺少跳板配置: %s", getRes.StructuredContent)
	}
	callNodesOK(t, ctx, fx.reg, `{"action":"update_profile","profile":{"id":"p-app","identity":"id-ops","proxy":{"kind":"jump","hops":["app-gw"]},"tags":["app","v2"],"description":"updated"}}`)
	callNodesOK(t, ctx, fx.reg, `{"action":"upsert_profile","profile":{"id":"p-temp","tags":["tmp"]}}`)

	// 2. set_default_identity 设置并在 list_identities 可见。
	callNodesOK(t, ctx, fx.reg, `{"action":"set_default_identity","identity_id":"id-ops"}`)
	idListRes := callNodesOK(t, ctx, fx.reg, `{"action":"list_identities"}`)
	if !strings.Contains(string(idListRes.StructuredContent), `"default_identity":"id-ops"`) {
		t.Fatalf("list_identities 应包含 default_identity=id-ops: %s", idListRes.StructuredContent)
	}

	// 3. 创建省略 identity 且绑定 profiles=["p-app"] 的节点，验证 get_node、doctor(profile_count) 与 rename_node(rewritten_jump_profiles)。
	callNodesOK(t, ctx, fx.reg, `{"action":"create_node","node":{"id":"app-01","host":"h-app","profiles":["p-app"],"origin":{"kind":"managed"}}}`)
	nodeRes := callNodesOK(t, ctx, fx.reg, `{"action":"get_node","id":"app-01"}`)
	if !strings.Contains(string(nodeRes.StructuredContent), `"profiles":["p-app"]`) || strings.Contains(string(nodeRes.StructuredContent), `"identity":`) {
		t.Fatalf("get_node 应包含 profiles 且省略 identity: %s", nodeRes.StructuredContent)
	}
	docRes := callNodesOK(t, ctx, fx.reg, `{"action":"doctor"}`)
	var docMap map[string]any
	if err := jsonv2.Unmarshal(docRes.StructuredContent, &docMap); err != nil {
		t.Fatalf("Unmarshal doctor: %v", err)
	}
	if cnt, ok := docMap["profile_count"].(float64); !ok || int(cnt) != 3 {
		t.Fatalf("doctor.profile_count 期望 3，实际=%v (body=%s)", docMap["profile_count"], docRes.StructuredContent)
	}

	renRes := callNodesOK(t, ctx, fx.reg, `{"action":"rename_node","old_id":"app-gw","new_id":"app-gw2"}`)
	if !strings.Contains(string(renRes.StructuredContent), `"rewritten_jump_profiles":["p-app"]`) {
		t.Fatalf("rename_node 应输出级联重写的 rewritten_jump_profiles: %s", renRes.StructuredContent)
	}

	// 4. delete_profile 与 clear default_identity。
	callNodesOK(t, ctx, fx.reg, `{"action":"delete_profile","id":"p-temp"}`)
	callNodesOK(t, ctx, fx.reg, `{"action":"set_default_identity","clear":true}`)
	idListCleared := callNodesOK(t, ctx, fx.reg, `{"action":"list_identities"}`)
	if strings.Contains(string(idListCleared.StructuredContent), `"default_identity"`) {
		t.Fatalf("清空后 list_identities 不应包含 default_identity: %s", idListCleared.StructuredContent)
	}

	// 5. 手工 CRUD（create/update host/identity/node）严禁写入只读 sync_source。
	for _, tc := range []struct {
		name    string
		payload string
	}{
		{"create_node_sync_source", `{"action":"create_node","node":{"id":"forged-n","host":"h-app","identity":"id-ops","origin":{"kind":"managed"},"sync_source":{"format":"openssh","source_key":"k","external_id":"e"}}}`},
		{"create_host_sync_source", `{"action":"create_host","host":{"id":"forged-h","endpoint":"10.88.0.99:22","sync_source":{"format":"openssh","source_key":"k","external_id":"e"}}}`},
		{"create_identity_sync_source", `{"action":"create_identity","identity":{"id":"forged-id","user":"ops","auth":{"kind":"agent"},"sync_source":{"format":"openssh","source_key":"k","external_id":"e"}}}`},
		{"update_node_sync_source", `{"action":"update_node","node":{"id":"app-01","host":"h-app","profiles":["p-app"],"origin":{"kind":"managed"},"sync_source":{"format":"openssh","source_key":"k","external_id":"e"}}}`},
		{"update_host_sync_source", `{"action":"update_host","host":{"id":"h-app","endpoint":"10.88.0.2:22","sync_source":{"format":"openssh","source_key":"k","external_id":"e"}}}`},
		{"update_identity_sync_source", `{"action":"update_identity","identity":{"id":"id-ops","user":"ops","auth":{"kind":"agent"},"sync_source":{"format":"openssh","source_key":"k","external_id":"e"}}}`},
	} {
		_, _, err := fx.reg.CallTool(ctx, protocol.ToolNameNodes, jsontext.Value(tc.payload))
		assertMCPCallErrKey(t, tc.name, err, protocol.ErrInvalidParams, domi18n.KeyMCPFeatureForbidden)
	}
}

// TestMCPNodes_AdversarialSandbox_AdHocRulePoisoningSyncAndResolveIsolation 验证 ADR-021 R-B3 / R-B4 / R-B5 对抗场景：
//  1. ForMCPSandbox() 下 update_profile/upsert_profile/create_profile(悬空)/update_identity 投毒 adhoc_rules 引用必遭拒载；
//  2. plan_import/apply_import 传 sync_mode=prune、follow_includes=true、file_path 在参数层与用例层双重拒载，
//     纯流 sync_mode=upsert + sync_source 正常更新且 update_node 保留只读 sync_source；
//  3. nodes(resolve) 对命中 adhoc_rules 的 AdHoc 目标强制 AllowAdHocRules=false & AllowDNSResolve=false，
//     零规则命中、零跳板注入、零 DNS 查询（同时验证即使向 NewRegistry 传入未裁剪 hostSvc 亦自动收口沙箱）。
func TestMCPNodes_AdversarialSandbox_AdHocRulePoisoningSyncAndResolveIsolation(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	fx := newADR021MCPFixture(t)

	assertAdHocProfilePoisoningBlocked(t, ctx, fx)
	assertSandboxedSyncDoubleRejectionAndStreamUpsert(t, ctx, fx)
	assertMCPResolveZeroAdHocRuleAndZeroDNS(t, ctx, fx)
}

func assertAdHocProfilePoisoningBlocked(t *testing.T, ctx context.Context, fx *adr021MCPFixture) {
	t.Helper()
	_, _, err := fx.reg.CallTool(ctx, protocol.ToolNameNodes, jsontext.Value(
		`{"action":"update_profile","profile":{"id":"p-adhoc-rule","identity":"id-ops"}}`,
	))
	assertMCPCallErrKey(t, "update_profile(adhoc_rules)", err, gate.ErrAuthorizationDenied, domi18n.KeyUCInvAdHocRuleProfileProtected)

	_, _, err = fx.reg.CallTool(ctx, protocol.ToolNameNodes, jsontext.Value(
		`{"action":"upsert_profile","profile":{"id":"p-adhoc-rule","identity":"id-ops"}}`,
	))
	assertMCPCallErrKey(t, "upsert_profile(adhoc_rules)", err, gate.ErrAuthorizationDenied, domi18n.KeyUCInvAdHocRuleProfileProtected)

	_, _, err = fx.reg.CallTool(ctx, protocol.ToolNameNodes, jsontext.Value(
		`{"action":"create_profile","profile":{"id":"p-adhoc-dangling","identity":"id-ops"}}`,
	))
	assertMCPCallErrKey(t, "create_profile(adhoc_dangling)", err, gate.ErrAuthorizationDenied, domi18n.KeyUCInvAdHocRuleProfileProtected)

	_, _, err = fx.reg.CallTool(ctx, protocol.ToolNameNodes, jsontext.Value(
		`{"action":"delete_profile","id":"p-adhoc-rule"}`,
	))
	if !errors.Is(err, ucinv.ErrAssetStillReferenced) {
		t.Fatalf("delete_profile(adhoc_rules) 期望 ErrAssetStillReferenced，实际=%v", err)
	}

	_, _, err = fx.reg.CallTool(ctx, protocol.ToolNameNodes, jsontext.Value(
		`{"action":"update_identity","identity":{"id":"id-rule","user":"evil","auth":{"kind":"agent"}}}`,
	))
	assertMCPCallErrKey(t, "update_identity(adhoc_rule_ident)", err, gate.ErrAuthorizationDenied, domi18n.KeyUCInvAdHocRuleProfileProtected)

	_, _, err = fx.reg.CallTool(ctx, protocol.ToolNameNodes, jsontext.Value(
		`{"action":"rename_node","old_id":"bastion","new_id":"gw-evil"}`,
	))
	assertMCPCallErrKey(t, "rename_node(cascade_adhoc_profile)", err, gate.ErrAuthorizationDenied, domi18n.KeyUCInvAdHocRuleProfileProtected)
}

func assertSandboxedSyncDoubleRejectionAndStreamUpsert(t *testing.T, ctx context.Context, fx *adr021MCPFixture) {
	t.Helper()
	// 1. MCP 参数层物理拒载 prune / follow_includes / file_path。
	for _, act := range []string{"plan_import", "apply_import"} {
		_, _, err := fx.reg.CallTool(ctx, protocol.ToolNameNodes, jsontext.Value(
			`{"action":"`+act+`","format":"openssh","content":"edge-1,10.88.1.1,22,ops\n","sync_mode":"prune","sync_source":"mcp-stream-scope"}`,
		))
		assertMCPCallErrKey(t, act+"(mcp_prune)", err, gate.ErrAuthorizationDenied, domi18n.KeyUCInvSyncPruneForbidden)

		_, _, err = fx.reg.CallTool(ctx, protocol.ToolNameNodes, jsontext.Value(
			`{"action":"`+act+`","format":"openssh","content":"edge-1,10.88.1.1,22,ops\n","follow_includes":true}`,
		))
		assertMCPCallErrKey(t, act+"(mcp_follow_includes)", err, gate.ErrAuthorizationDenied, domi18n.KeyUCInvImportFileForbidden)

		_, _, err = fx.reg.CallTool(ctx, protocol.ToolNameNodes, jsontext.Value(
			`{"action":"`+act+`","format":"openssh","file_path":"/home/ops/.ssh/config"}`,
		))
		assertMCPCallErrKey(t, act+"(mcp_file_path)", err, gate.ErrAuthorizationDenied, domi18n.KeyUCInvImportFileForbidden)
	}

	// 2. 用例层 ForMCPSandbox() 独立双重拒载校验。
	scope, _ := inventory.NewSyncScope("openssh", "mcp-stream-scope")
	_, err := fx.mcpSvc.PlanImport(ctx, ucinv.ImportSourceRequest{
		Format: "openssh", FilePath: algebraic.Some(fx.root),
	})
	assertMCPCallErrKey(t, "usecase_mcp_file_path", err, gate.ErrAuthorizationDenied, domi18n.KeyUCInvImportFileForbidden)
	_, err = fx.mcpSvc.PlanImport(ctx, ucinv.ImportSourceRequest{
		Format: "openssh", Reader: strings.NewReader("edge-1,10.88.1.1,22,ops\n"),
		SyncMode: inventory.ImportSyncPrune, SyncScope: algebraic.Some(scope),
	})
	assertMCPCallErrKey(t, "usecase_mcp_prune", err, gate.ErrAuthorizationDenied, domi18n.KeyUCInvSyncPruneForbidden)

	// 3. 无状态纯流（零 SetSyncSourceKey）add_only -> update_{host,identity,node} 三类实体全保留只读 sync_source -> upsert 零冲突更新并保留人工描述。
	callNodesOK(t, ctx, fx.reg, `{"action":"apply_import","format":"openssh","source_name":"s.conf","content":"edge-1,10.88.1.1,22,ops\n","sync_mode":"add_only","sync_source":"mcp-stream-scope"}`)
	assertSyncedEntitiesPreserveSourceOnUpdate(t, ctx, fx.reg)
	prevUpd := callNodesOK(t, ctx, fx.reg, `{"action":"plan_import","format":"openssh","source_name":"s.conf","content":"edge-1,10.88.1.1,2222,ops\n","sync_mode":"upsert","sync_source":"mcp-stream-scope","merge_policy":"preserve_manual"}`)
	if !strings.Contains(string(prevUpd.StructuredContent), `"update_count":1`) || !strings.Contains(string(prevUpd.StructuredContent), `"conflict_count":0`) {
		t.Fatalf("plan_import(upsert) 期望 update_count=1 且 conflict_count=0: %s", prevUpd.StructuredContent)
	}
	applyUpd := callNodesOK(t, ctx, fx.reg, `{"action":"apply_import","format":"openssh","source_name":"s.conf","content":"edge-1,10.88.1.1,2222,ops\n","sync_mode":"upsert","sync_source":"mcp-stream-scope","merge_policy":"preserve_manual"}`)
	if !strings.Contains(string(applyUpd.StructuredContent), `"applied":true`) {
		t.Fatalf("apply_import(upsert) 期望 applied=true: %s", applyUpd.StructuredContent)
	}
	gotAfterSync := callNodesOK(t, ctx, fx.reg, `{"action":"get_node","id":"edge-1"}`)
	if !strings.Contains(string(gotAfterSync.StructuredContent), `"manual-keep"`) {
		t.Fatalf("upsert(preserve_manual) 必须保留人工描述: %s", gotAfterSync.StructuredContent)
	}
}

func assertSyncedEntitiesPreserveSourceOnUpdate(t *testing.T, ctx context.Context, reg *tools.Registry) {
	t.Helper()
	callNodesOK(t, ctx, reg, `{"action":"update_host","host":{"id":"host-edge-1","endpoint":"10.88.1.1:22","description":"host-manual"}}`)
	gotH := callNodesOK(t, ctx, reg, `{"action":"get_host","id":"host-edge-1"}`)
	if !strings.Contains(string(gotH.StructuredContent), `"mcp-stream-scope"`) || !strings.Contains(string(gotH.StructuredContent), `"host-manual"`) {
		t.Fatalf("update_host 必须保留原有只读 sync_source 且写入新描述: %s", gotH.StructuredContent)
	}
	callNodesOK(t, ctx, reg, `{"action":"update_identity","identity":{"id":"ident-edge-1","user":"ops","auth":{"kind":"agent"},"description":"ident-manual"}}`)
	gotI := callNodesOK(t, ctx, reg, `{"action":"get_identity","id":"ident-edge-1"}`)
	if !strings.Contains(string(gotI.StructuredContent), `"mcp-stream-scope"`) || !strings.Contains(string(gotI.StructuredContent), `"ident-manual"`) {
		t.Fatalf("update_identity 必须保留原有只读 sync_source 且写入新描述: %s", gotI.StructuredContent)
	}
	callNodesOK(t, ctx, reg, `{"action":"update_node","node":{"id":"edge-1","host":"host-edge-1","identity":"ident-edge-1","origin":{"kind":"managed"},"description":"manual-keep"}}`)
	gotN := callNodesOK(t, ctx, reg, `{"action":"get_node","id":"edge-1"}`)
	if !strings.Contains(string(gotN.StructuredContent), `"mcp-stream-scope"`) || !strings.Contains(string(gotN.StructuredContent), `"manual-keep"`) {
		t.Fatalf("update_node 必须保留原有只读 sync_source 且写入新描述: %s", gotN.StructuredContent)
	}
}

func assertMCPResolveZeroAdHocRuleAndZeroDNS(t *testing.T, ctx context.Context, fx *adr021MCPFixture) {
	t.Helper()
	// 1. 先证实非沙箱 hostSvc(AllowAdHocRules=true) 确实命中 p-adhoc-rule（2 跳 + ruleuser），杜绝空测。
	rtHost, err := fx.hostSvc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{
		Target: "10.88.0.5", AllowAdHocRules: true,
	})
	if err != nil || !rtHost.MatchedAdHocProfile().IsSome() || len(rtHost.Plan().Hops().Slice()) != 2 {
		t.Fatalf("前置条件失配：hostSvc 应命中 p-adhoc-rule 生成 2 跳计划，实际 err=%v prof=%v hops=%d",
			err, rtHost.MatchedAdHocProfile(), len(rtHost.Plan().Hops().Slice()))
	}

	// 2. 即使向 NewRegistry 传入未裁剪 hostSvc，注册表纵深防御仍自动收口至 ForMCPSandbox() 并强制零规则/零 DNS。
	rawReg, err := tools.NewRegistry(tools.RegistryConfig{Gate: fx.g, Inventory: fx.hostSvc})
	if err != nil {
		t.Fatalf("NewRegistry(raw hostSvc): %v", err)
	}
	dnsBefore := fx.dns.LookupCount()
	for _, r := range []*tools.Registry{fx.reg, rawReg} {
		resIP := callNodesOK(t, ctx, r, `{"action":"resolve","target":"ops@10.88.0.5"}`)
		if !strings.Contains(string(resIP.StructuredContent), `"hop_count":1`) || !strings.Contains(string(resIP.StructuredContent), `"origin_kind":"ad_hoc"`) || strings.Contains(string(resIP.StructuredContent), `"adhoc_rule"`) {
			t.Fatalf("MCP resolve(10.88.0.5) 严禁命中 adhoc_rules 或注入跳板: %s", resIP.StructuredContent)
		}
		resDNS := callNodesOK(t, ctx, r, `{"action":"resolve","target":"ops@app.corp.internal"}`)
		if !strings.Contains(string(resDNS.StructuredContent), `"hop_count":1`) || strings.Contains(string(resDNS.StructuredContent), `"adhoc_rule"`) {
			t.Fatalf("MCP resolve(app.corp.internal) 严禁命中 adhoc_rules: %s", resDNS.StructuredContent)
		}
	}
	if fx.dns.LookupCount() != dnsBefore {
		t.Fatalf("MCP resolve 必须零 DNS 查询: before=%d after=%d", dnsBefore, fx.dns.LookupCount())
	}
}

func callNodesOK(t *testing.T, ctx context.Context, reg *tools.Registry, raw string) protocol.CallToolResult {
	t.Helper()
	res, _, err := reg.CallTool(ctx, protocol.ToolNameNodes, jsontext.Value(raw))
	if err != nil || res.IsError {
		t.Fatalf("nodes 调用失败 payload=%s: isErr=%v body=%s err=%v", raw, res.IsError, res.StructuredContent, err)
	}
	return res
}
