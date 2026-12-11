package nodeops_test

import (
	"context"
	jsonv2 "encoding/json/v2"
	"maps"
	"slices"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools/internal/nodeops"
	"github.com/wentf9/xops-cli/core/internal/sim"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
)

func buildListNodesFilterGraph(t *testing.T) (inventory.Graph, inventory.Node) {
	t.Helper()
	hWebID, _ := inventory.ParseHostID("h-web")
	epWeb, _ := netaddr.ParseEndpoint("10.0.1.10:22")
	hWeb, _ := inventory.NewHost(inventory.HostSpec{ID: hWebID, Endpoint: epWeb})

	hAPIID, _ := inventory.ParseHostID("h-api")
	epAPI, _ := netaddr.ParseEndpoint("10.0.2.20:2222")
	hAPI, _ := inventory.NewHost(inventory.HostSpec{ID: hAPIID, Endpoint: epAPI})

	hDBID, _ := inventory.ParseHostID("h-db")
	epDB, _ := netaddr.ParseEndpoint("10.0.3.30:5432")
	tUS, _ := inventory.ParseTag("region-us")
	hDB, _ := inventory.NewHost(inventory.HostSpec{ID: hDBID, Endpoint: epDB, Tags: []inventory.Tag{tUS}})

	idDirectID, _ := inventory.ParseIdentityID("id-direct")
	uRoot, _ := option.ParseUsername("root")
	pwRef, _ := secret.ParseRef("offline/root-pw")
	authPW, _ := inventory.NewAuthPassword(pwRef)
	idDirect, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: idDirectID, User: uRoot, Auth: authPW})

	idProfID, _ := inventory.ParseIdentityID("id-prof")
	uDeploy, _ := option.ParseUsername("deployer")
	authAgent, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	idProf, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: idProfID, User: uDeploy, Auth: authAgent})

	idDefID, _ := inventory.ParseIdentityID("id-default")
	uFallback, _ := option.ParseUsername("fallback")
	idDef, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: idDefID, User: uFallback, Auth: authAgent})

	profID, _ := inventory.ParseProfileID("prof-app")
	tTierApp, _ := inventory.ParseTag("tier-app")
	profApp, _ := inventory.NewProfile(inventory.ProfileSpec{
		ID: profID, IdentityRef: algebraic.Some(idProfID), Tags: []inventory.Tag{tTierApp},
	})
	profWebID, _ := inventory.ParseProfileID("prof-web")
	profWeb, _ := inventory.NewProfile(inventory.ProfileSpec{ID: profWebID})

	tProd, _ := inventory.ParseTag("prod")
	tWeb, _ := inventory.ParseTag("web")
	tStaging, _ := inventory.ParseTag("staging")
	aFE, _ := inventory.ParseAlias("frontend")
	aAlpha, _ := inventory.ParseAlias("fe-alpha")
	aBE, _ := inventory.ParseAlias("backend")
	privSudo, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	privPwRef, _ := secret.ParseRef("offline/web-sudo")
	proxyCmd, err := option.ParseProxyCommand("ssh -W %h:%p bastion")
	if err != nil {
		t.Fatalf("ParseProxyCommand: %v", err)
	}
	launchProf, err := execution.POSIXLaunchProfile(execution.InterpreterBash, execution.LoginModeDisabled)
	if err != nil {
		t.Fatalf("POSIXLaunchProfile: %v", err)
	}
	nodeOpts, err := option.ParseOptionLayer("ConnectTimeout=15")
	if err != nil {
		t.Fatalf("ParseOptionLayer: %v", err)
	}
	syncSrc, err := inventory.NewSyncSource(inventory.SyncSourceSpec{
		Format: "openssh", SourceKey: "prod-ssh", ExternalID: "web-01",
	})
	if err != nil {
		t.Fatalf("NewSyncSource: %v", err)
	}

	nWebID, _ := inventory.ParseNodeID("web-01")
	nWeb, err := inventory.NewNode(inventory.NodeSpec{
		ID: nWebID, HostRef: hWebID, IdentityRef: algebraic.Some(idDirectID),
		Profiles: []inventory.ProfileID{profWebID}, Aliases: []inventory.Alias{aFE, aAlpha},
		Tags: []inventory.Tag{tProd, tWeb}, Proxy: proxyCmd, Execution: algebraic.Some(launchProf),
		Options: nodeOpts, Privilege: algebraic.Some(privSudo), PrivilegePasswordRef: algebraic.Some(privPwRef),
		Origin: inventory.NewOriginManaged(), SyncSource: algebraic.Some(syncSrc),
		Description: "Primary Nginx Gateway",
	})
	if err != nil {
		t.Fatalf("NewNode web-01: %v", err)
	}
	nAPIID, _ := inventory.ParseNodeID("api-01")
	nAPI, err := inventory.NewNode(inventory.NodeSpec{
		ID: nAPIID, HostRef: hAPIID, Profiles: []inventory.ProfileID{profID},
		Aliases: []inventory.Alias{aBE}, Tags: []inventory.Tag{tStaging},
		Origin: inventory.NewOriginManaged(), Description: "Order API Service",
	})
	if err != nil {
		t.Fatalf("NewNode api-01: %v", err)
	}
	nDBID, _ := inventory.ParseNodeID("db-01")
	nDB, err := inventory.NewNode(inventory.NodeSpec{
		ID: nDBID, HostRef: hDBID,
		Origin: inventory.NewOriginManaged(), Description: "Analytics Postgres",
	})
	if err != nil {
		t.Fatalf("NewNode db-01: %v", err)
	}

	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts:           []inventory.Host{hWeb, hAPI, hDB},
		Identities:      []inventory.Identity{idDirect, idProf, idDef},
		Profiles:        []inventory.Profile{profApp, profWeb},
		DefaultIdentity: algebraic.Some(idDefID),
		Nodes:           []inventory.Node{nWeb, nAPI, nDB},
		KnownStores:     []string{"offline"},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	return g, nWeb
}

func newListNodesFilterFixture(t *testing.T) (nodeopsFixture, inventory.Node) {
	t.Helper()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(20261205)
	cluster := sim.NewSimAuditCluster()
	sink, err := cluster.NewSinkFromEntropy(rng.Fork())
	if err != nil {
		t.Fatalf("NewSinkFromEntropy: %v", err)
	}
	t.Cleanup(func() { _ = sink.Close() })
	pol, _ := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{ApprovalThreshold: security.RiskDangerous})
	g, _ := gate.NewGate(gate.GateConfig{
		Profile: gate.PolicyProfileStrictAgent, Policy: pol, AuditSink: sink, Clock: clk, Entropy: rng.Fork(),
	})
	graph, nWeb := buildListNodesFilterGraph(t)
	store, err := sim.NewSimInventoryStore(graph)
	if err != nil {
		t.Fatalf("NewSimInventoryStore: %v", err)
	}
	inv, err := ucinv.NewService(ucinv.ServiceConfig{
		Store: store, Gate: g, Clock: clk, Entropy: rng.Fork(),
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	return nodeopsFixture{g: g, cluster: cluster, sink: sink, inv: inv.ForMCPSandbox()}, nWeb
}

func queryListNodesJSON(t *testing.T, fx nodeopsFixture, args nodeops.Args) []map[string]any {
	t.Helper()
	args.Action = "list_nodes"
	res, err := nodeops.Query(context.Background(), fx.inv, fx.g, args, ucinv.QueryRequest{})
	if err != nil {
		t.Fatalf("Query(list_nodes %+v): %v", args, err)
	}
	var obj map[string]any
	if err := jsonv2.Unmarshal(res.StructuredContent, &obj); err != nil {
		t.Fatalf("Unmarshal list_nodes: %v", err)
	}
	rawNodes, ok := obj["nodes"].([]any)
	if !ok {
		t.Fatalf("nodes 非数组: %+v", obj)
	}
	out := make([]map[string]any, 0, len(rawNodes))
	for _, it := range rawNodes {
		out = append(out, it.(map[string]any))
	}
	return out
}

func extractNodeIDs(nodes []map[string]any) []string {
	ids := make([]string, 0, len(nodes))
	for _, n := range nodes {
		ids = append(ids, n["id"].(string))
	}
	return ids
}

func TestWave24_ListNodes_FilterAndIncludeResolved(t *testing.T) {
	defer goleak.VerifyNone(t)
	fx, nWeb := newListNodesFilterFixture(t)

	allDefault := queryListNodesJSON(t, fx, nodeops.Args{})
	if !slices.Equal(extractNodeIDs(allDefault), []string{"api-01", "db-01", "web-01"}) {
		t.Fatalf("默认列表顺序失配: %v", extractNodeIDs(allDefault))
	}
	for _, n := range allDefault {
		if _, hasEP := n["endpoint"]; hasEP {
			t.Fatalf("include_resolved=false 不应包含 endpoint: %+v", n)
		}
		if _, hasUser := n["user"]; hasUser {
			t.Fatalf("include_resolved=false 不应包含 user: %+v", n)
		}
	}

	assertTagAndQueryFilters(t, fx)

	assertIncludeResolvedNodes(t, fx, nWeb)
}

func assertIncludeResolvedNodes(t *testing.T, fx nodeopsFixture, nWeb inventory.Node) {
	t.Helper()
	resolved := queryListNodesJSON(t, fx, nodeops.Args{IncludeResolved: true})
	byID := make(map[string]map[string]any, len(resolved))
	for _, n := range resolved {
		byID[n["id"].(string)] = n
	}
	if byID["web-01"]["endpoint"] != "10.0.1.10:22" || byID["web-01"]["user"] != "root" {
		t.Fatalf("web-01 直连身份摘要失配: %+v", byID["web-01"])
	}
	if byID["api-01"]["endpoint"] != "10.0.2.20:2222" || byID["api-01"]["user"] != "deployer" {
		t.Fatalf("api-01 Profile 继承身份摘要失配: %+v", byID["api-01"])
	}
	if byID["db-01"]["endpoint"] != "10.0.3.30:5432" || byID["db-01"]["user"] != "fallback" {
		t.Fatalf("db-01 DefaultIdentity 兜底身份摘要失配: %+v", byID["db-01"])
	}
	for id, n := range byID {
		if _, hasAuth := n["auth"]; hasAuth {
			t.Fatalf("节点 %s 不得暴露 auth: %+v", id, n)
		}
		if _, hasPW := n["password_ref"]; hasPW {
			t.Fatalf("节点 %s 不得暴露 password_ref: %+v", id, n)
		}
	}
	assertNodeKeyParity(t, nWeb, byID["web-01"])
}

func assertNodeKeyParity(t *testing.T, orig inventory.Node, resolvedItem map[string]any) {
	t.Helper()
	rawOrig, err := jsonv2.Marshal(orig, jsonv2.Deterministic(true))
	if err != nil {
		t.Fatalf("Marshal orig: %v", err)
	}
	var origMap map[string]any
	if err := jsonv2.Unmarshal(rawOrig, &origMap); err != nil {
		t.Fatalf("Unmarshal origMap: %v", err)
	}
	if len(origMap) != 14 {
		t.Fatalf("样本节点必须覆盖全部 14 个 inventory.Node 线协议键，实际=%d (%v)", len(origMap), origMap)
	}
	wantCanon, _ := jsonv2.Marshal(origMap, jsonv2.Deterministic(true))
	stripped := maps.Clone(resolvedItem)
	delete(stripped, "endpoint")
	delete(stripped, "user")
	rawStripped, _ := jsonv2.Marshal(stripped, jsonv2.Deterministic(true))
	if string(rawStripped) != string(wantCanon) {
		t.Fatalf("resolvedNodeDTO 原始节点字段漂移:\ngot =%s\nwant=%s", rawStripped, wantCanon)
	}
}

func assertTagAndQueryFilters(t *testing.T, fx nodeopsFixture) {
	t.Helper()
	cases := []struct {
		name string
		args nodeops.Args
		want []string
	}{
		{"tag_direct", nodeops.Args{Tag: "prod"}, []string{"web-01"}},
		{"tag_trimmed", nodeops.Args{Tag: "  prod  "}, []string{"web-01"}},
		{"tag_profile_inherited", nodeops.Args{Tag: "tier-app"}, []string{"api-01"}},
		{"tag_host_inherited", nodeops.Args{Tag: "region-us"}, []string{"db-01"}},
		{"tag_exact_no_substring", nodeops.Args{Tag: "pro"}, []string{}},
		{"query_id_case_insensitive", nodeops.Args{Query: "API"}, []string{"api-01"}},
		{"query_alias", nodeops.Args{Query: "FE-ALPHA"}, []string{"web-01"}},
		{"query_description", nodeops.Args{Query: "postgres"}, []string{"db-01"}},
		{"query_host_id", nodeops.Args{Query: "h-web"}, []string{"web-01"}},
		{"query_no_match", nodeops.Args{Query: "nonexistent"}, []string{}},
		{"tag_and_query_both", nodeops.Args{Tag: "prod", Query: "nginx"}, []string{"web-01"}},
		{"tag_and_query_disjoint", nodeops.Args{Tag: "prod", Query: "postgres"}, []string{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := extractNodeIDs(queryListNodesJSON(t, fx, tc.args))
			if !slices.Equal(got, tc.want) {
				t.Fatalf("%s: got=%v want=%v", tc.name, got, tc.want)
			}
		})
	}
}

func TestWave3_ListNodes_QueryMatchesHostEndpoint(t *testing.T) {
	defer goleak.VerifyNone(t)
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(20261206)
	cluster := sim.NewSimAuditCluster()
	sink, err := cluster.NewSinkFromEntropy(rng.Fork())
	if err != nil {
		t.Fatalf("NewSinkFromEntropy: %v", err)
	}
	t.Cleanup(func() { _ = sink.Close() })
	pol, _ := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{ApprovalThreshold: security.RiskDangerous})
	g, _ := gate.NewGate(gate.GateConfig{
		Profile: gate.PolicyProfileStrictAgent, Policy: pol, AuditSink: sink, Clock: clk, Entropy: rng.Fork(),
	})

	hWebID, _ := inventory.ParseHostID("prod-web-host")
	epWeb, _ := netaddr.ParseEndpoint("10.99.88.77:2222")
	hWeb, _ := inventory.NewHost(inventory.HostSpec{ID: hWebID, Endpoint: epWeb})

	hDBID, _ := inventory.ParseHostID("staging-db-host")
	epDB, _ := netaddr.ParseEndpoint("db.internal.example:5432")
	hDB, _ := inventory.NewHost(inventory.HostSpec{ID: hDBID, Endpoint: epDB})

	idDefID, _ := inventory.ParseIdentityID("id-ops")
	uOps, _ := option.ParseUsername("ops")
	authAgent, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	idDef, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: idDefID, User: uOps, Auth: authAgent})

	nWebID, _ := inventory.ParseNodeID("web-prod")
	nWeb, _ := inventory.NewNode(inventory.NodeSpec{ID: nWebID, HostRef: hWebID, Origin: inventory.NewOriginManaged()})
	nDBID, _ := inventory.ParseNodeID("db-staging")
	nDB, _ := inventory.NewNode(inventory.NodeSpec{ID: nDBID, HostRef: hDBID, Origin: inventory.NewOriginManaged()})

	graph, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts:           []inventory.Host{hWeb, hDB},
		Identities:      []inventory.Identity{idDef},
		DefaultIdentity: algebraic.Some(idDefID),
		Nodes:           []inventory.Node{nWeb, nDB},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	store, err := sim.NewSimInventoryStore(graph)
	if err != nil {
		t.Fatalf("NewSimInventoryStore: %v", err)
	}
	inv, err := ucinv.NewService(ucinv.ServiceConfig{Store: store, Gate: g, Clock: clk, Entropy: rng.Fork()})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	fx := nodeopsFixture{g: g, cluster: cluster, sink: sink, inv: inv.ForMCPSandbox()}

	cases := []struct {
		name  string
		query string
		want  []string
	}{
		{"match_ipv4", "10.99.88.77", []string{"web-prod"}},
		{"match_port", ":2222", []string{"web-prod"}},
		{"match_fqdn_case_insensitive", "INTERNAL.EXAMPLE", []string{"db-staging"}},
		{"no_match_ip", "10.99.88.99", []string{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := extractNodeIDs(queryListNodesJSON(t, fx, nodeops.Args{Query: tc.query}))
			if !slices.Equal(got, tc.want) {
				t.Fatalf("query=%q: got=%v want=%v", tc.query, got, tc.want)
			}
		})
	}
}
