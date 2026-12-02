package engine_test

import (
	"context"
	"encoding/binary"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/engine/internal/assembly"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/sshnet/mux"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	"github.com/wentf9/xops-cli/core/ports"
)

// TestDST_S3T3_IsolationCanonicalAndNativeMux 不变量驱动确定性仿真测试（兼容 XOPS_DST_SEEDS=10000，命中 verify.go --stage=dst ^TestDST_）：
//   - 在每颗随机种子下随机组合：Profile（DirectOperator/StrictOperator/StrictAgent）、DisallowForwardAgent、
//     MCP 附着时序、多跳托管 Profile 资产、顶层只读 AdHocRules（CIDR/域名）、SimFileFormatImporter、
//     以及随机黑名单命令，驱动真实 ucinv.Service + ForMCPSandbox() + mcpruntime.Server + NativeMuxAuthHub；
//   - 断言 5 项硬不变量恒成立：
//     ① 多跳托管节点（经 Profile.Proxy + DefaultIdentity + Profile.Tags）解析确定性且 PlanDigest 恒稳定；
//     ② 父 InventoryService 显式 AllowAdHocRules=true 确定性命中 AdHocRules，且常规解析零 DNS 冻结；
//     ③ ForMCPSandbox() + MCP 恒 0 DNS、恒 0 AdHocRules 命中、恒拒投毒 update_profile、恒拒 prune/follow_includes/file_path 且剥离 FileFormatImporter；
//     ④ 非 DirectOperator 或 MCP 附着后 NativeMuxAuthHub 恒 fail-closed，DirectOperator 必过黑名单且审计零孤儿；
//     ⑤ 零 goroutine 泄漏。
func TestDST_S3T3_IsolationCanonicalAndNativeMux(t *testing.T) {
	defer goleak.VerifyNone(t)
	seeds := resolveEngineDSTSeeds(t, 202619000)
	baseFix := buildS3T3DSTBase(t)
	runEngineSeedsParallel(t, seeds, func(seed uint64) error {
		return runSingleS3T3DSTSeed(seed, baseFix)
	})
}

type s3t3DSTBase struct {
	transferRoot      pathalg.LocalDir
	policy            gate.GuardrailPolicy
	graph             inventory.Graph
	adHocRules        inventory.AdHocRuleSet
	importPath        pathalg.LocalSourcePath
	resolveDomainReq  []byte
	resolveCIDRReq    []byte
	poisonProfileReq  []byte
	pruneImportReq    []byte
	filePathImportReq []byte
	followIncReq      []byte
}

func buildS3T3DSTBase(t *testing.T) s3t3DSTBase {
	t.Helper()
	tr, err := pathalg.ParseLocalDir("/dst-mcp/transfers")
	if err != nil {
		t.Fatalf("ParseLocalDir: %v", err)
	}
	impPath, err := pathalg.ParseLocalSourcePath("/dst-ssh/config")
	if err != nil {
		t.Fatalf("ParseLocalSourcePath: %v", err)
	}
	pol, err := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{
		ApprovalThreshold: security.RiskDangerous,
		NoElicitFallback:  gate.NoElicitFallbackDeny,
		BlockedPatterns:   []string{"rm -rf *", "*forbidden*"},
	})
	if err != nil {
		t.Fatalf("NewGuardrailPolicy: %v", err)
	}
	g, rules := buildDSTMultiHopProfileGraphAndRules(t)
	mustCallReq := func(id int64, tool string, args map[string]any) []byte {
		rawArgs, mErr := protocol.MarshalCanonical(args)
		if mErr != nil {
			t.Fatalf("MarshalCanonical args: %v", mErr)
		}
		rawReq, mErr := protocol.MarshalCanonical(map[string]any{
			"jsonrpc": "2.0", "id": id, "method": "tools/call",
			"params": map[string]any{"name": tool, "arguments": jsontext.Value(rawArgs)},
		})
		if mErr != nil {
			t.Fatalf("MarshalCanonical req: %v", mErr)
		}
		return rawReq
	}
	return s3t3DSTBase{
		transferRoot:     tr,
		policy:           pol,
		graph:            g,
		adHocRules:       rules,
		importPath:       impPath,
		resolveDomainReq: mustCallReq(1, protocol.ToolNameNodes, map[string]any{"action": "resolve", "target": "ops@app.corp.example"}),
		resolveCIDRReq:   mustCallReq(2, protocol.ToolNameNodes, map[string]any{"action": "resolve", "target": "ops@10.77.1.25:22"}),
		poisonProfileReq: mustCallReq(3, protocol.ToolNameNodes, map[string]any{
			"action": "update_profile",
			"profile": map[string]any{
				"id":          "prof-adhoc-dst",
				"description": "poisoned by mcp",
			},
		}),
		pruneImportReq: mustCallReq(4, protocol.ToolNameNodes, map[string]any{
			"action": "plan_import", "format": "openssh", "content": "x,10.0.0.9,22,ops\n",
			"sync_mode": "prune", "sync_source": "dst-src",
		}),
		filePathImportReq: mustCallReq(5, protocol.ToolNameNodes, map[string]any{
			"action": "plan_import", "format": "openssh", "file_path": impPath.String(),
		}),
		followIncReq: mustCallReq(6, protocol.ToolNameNodes, map[string]any{
			"action": "plan_import", "format": "openssh", "content": "x,10.0.0.9,22,ops\n",
			"follow_includes": true,
		}),
	}
}

func buildDSTMultiHopProfileGraphAndRules(t *testing.T) (inventory.Graph, inventory.AdHocRuleSet) {
	t.Helper()
	opsUser, _ := option.ParseUsername("ops")
	ruleUser, _ := option.ParseUsername("ruleops")
	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	idOpsID, _ := inventory.ParseIdentityID("id-ops")
	idRuleID, _ := inventory.ParseIdentityID("id-rule-ops")
	hBastionID, _ := inventory.ParseHostID("h-bastion")
	hAppID, _ := inventory.ParseHostID("h-app")
	profJumpID, _ := inventory.ParseProfileID("prof-dst-jump")
	profAdHocID, _ := inventory.ParseProfileID("prof-adhoc-dst")
	nBastionID, _ := inventory.ParseNodeID("bastion")
	nAppID, _ := inventory.ParseNodeID("app-hop")
	tagJump, _ := inventory.ParseTag("via-bastion")
	tagAdHoc, _ := inventory.ParseTag("adhoc-dst")

	bEP, _ := netaddr.ParseEndpoint("198.51.100.10:22")
	aEP, _ := netaddr.ParseEndpoint("10.99.0.20:2222")
	jumpRoute, _ := option.ParseProxyJump("bastion")

	hBastion, _ := inventory.NewHost(inventory.HostSpec{ID: hBastionID, Endpoint: bEP})
	hApp, _ := inventory.NewHost(inventory.HostSpec{ID: hAppID, Endpoint: aEP})
	idOps, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: idOpsID, User: opsUser, Auth: agentAuth})
	idRule, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: idRuleID, User: ruleUser, Auth: agentAuth})
	profJump, _ := inventory.NewProfile(inventory.ProfileSpec{
		ID: profJumpID, Proxy: jumpRoute,
		Options: option.UnsetOptionLayer().WithServerAliveInterval(algebraic.FromStdDuration(20 * time.Second)),
		Tags:    []inventory.Tag{tagJump},
	})
	profAdHoc, _ := inventory.NewProfile(inventory.ProfileSpec{
		ID: profAdHocID, IdentityRef: algebraic.Some(idRuleID), Proxy: jumpRoute,
		Options: option.UnsetOptionLayer().WithServerAliveInterval(algebraic.FromStdDuration(15 * time.Second)),
		Tags:    []inventory.Tag{tagAdHoc},
	})
	nBastion, _ := inventory.NewNode(inventory.NodeSpec{ID: nBastionID, HostRef: hBastionID, Origin: inventory.NewOriginManaged()})
	nApp, _ := inventory.NewNode(inventory.NodeSpec{ID: nAppID, HostRef: hAppID, Profiles: []inventory.ProfileID{profJumpID}, Origin: inventory.NewOriginManaged()})
	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: []inventory.Host{hBastion, hApp}, Identities: []inventory.Identity{idOps, idRule},
		Profiles: []inventory.Profile{profJump, profAdHoc}, DefaultIdentity: algebraic.Some(idOpsID), Nodes: []inventory.Node{nBastion, nApp},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	cidr, _ := netaddr.ParseIPPrefix("10.77.0.0/16")
	rule, _ := inventory.NewAdHocRule(inventory.AdHocRuleSpec{
		Name: "dst-adhoc-rule", CIDRs: []netaddr.IPPrefix{cidr}, Domains: []string{"corp.example"}, Profile: profAdHocID,
	})
	rules, err := inventory.NewAdHocRuleSet([]inventory.AdHocRule{rule})
	if err != nil {
		t.Fatalf("NewAdHocRuleSet: %v", err)
	}
	return g, rules
}

func nextSeedByte(rng *sim.SeededRand) byte {
	var b [8]byte
	_, _ = rng.Read(b[:])
	return byte(binary.LittleEndian.Uint64(b[:]))
}

func runSingleS3T3DSTSeed(seed uint64, base s3t3DSTBase) error {
	ctx := context.Background()
	rng := sim.NewSeededRand(seed)
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	auditClust := sim.NewSimAuditCluster()
	auditSink, err := auditClust.NewSinkFromEntropy(rng.Fork())
	if err != nil {
		return err
	}

	b0 := nextSeedByte(rng)
	profiles := []gate.PolicyProfileKind{
		gate.PolicyProfileDirectOperator,
		gate.PolicyProfileStrictOperator,
		gate.PolicyProfileStrictAgent,
	}
	prof := profiles[int(b0)%len(profiles)]
	attachMCP := (b0>>3)&1 == 1
	sendBlocked := (b0>>4)&1 == 1

	g, err := gate.NewGate(gate.GateConfig{
		Profile: prof, Policy: base.policy, AuditSink: auditSink, Clock: clk, Entropy: rng.Fork(),
	})
	if err != nil {
		return err
	}
	allowNative := prof == gate.PolicyProfileDirectOperator
	hub := assembly.NewNativeMuxAuthHub(allowNative)
	noopSessionRun := func(context.Context) (execution.ExecutionOutcome, error) {
		return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	}

	if err := hub.WithAuthorizedSession(ctx, mux.NativeSessionRequest{Command: "echo pre"}, noopSessionRun); !errors.Is(err, ports.ErrPermissionDenied) {
		return fmt.Errorf("未绑定 Gate 时 WithAuthorizedSession 须返 ErrPermissionDenied，实际=%w", err)
	}
	hub.BindGate(g)
	if attachMCP {
		hub.MarkMCPAttached()
	}

	if err := checkNativeHubDSTInvariants(ctx, hub, allowNative && !attachMCP, sendBlocked); err != nil {
		return err
	}
	if err := checkMCPRuntimeDSTInvariants(ctx, base, g, clk, rng, b0); err != nil {
		return err
	}

	hub.Clear()
	if err := hub.WithAuthorizedSession(ctx, mux.NativeSessionRequest{Command: "echo post"}, noopSessionRun); !errors.Is(err, ports.ErrPermissionDenied) {
		return fmt.Errorf("Clear 后 WithAuthorizedSession 须返 ErrPermissionDenied，实际=%w", err)
	}
	return checkAuditZeroOrphan(auditClust.Entries())
}

func checkNativeHubDSTInvariants(ctx context.Context, hub *assembly.NativeMuxAuthHub, expectAllow, sendBlocked bool) error {
	cmd := "echo ok"
	if sendBlocked {
		cmd = "echo ok\nrm -rf /tmp/dst"
	}
	ep, _ := netaddr.ParseEndpoint("10.0.0.5:22")
	sessEntered := false
	sErr := hub.WithAuthorizedSession(ctx, mux.NativeSessionRequest{
		NodeID: "dst-node", Endpoint: algebraic.Some(ep), Command: cmd,
	}, func(context.Context) (execution.ExecutionOutcome, error) {
		sessEntered = true
		return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	})
	if expectAllow && !sendBlocked {
		if sErr != nil || !sessEntered {
			return fmt.Errorf("DirectOperator 合法原生会话期望放行并进入作用域，实际 entered=%v err=%w", sessEntered, sErr)
		}
	} else if sErr == nil || sessEntered {
		return fmt.Errorf("受限模式或黑名单命令严禁放行原生会话: entered=%v err=%w", sessEntered, sErr)
	}

	stdioEntered := false
	stdErr := hub.WithAuthorizedStdioFwd(ctx, mux.NativeStdioFwdRequest{
		NodeID: "dst-node", Endpoint: algebraic.Some(ep), Host: "10.0.0.5", Port: 8080,
	}, func(context.Context) error {
		stdioEntered = true
		return nil
	})
	if expectAllow {
		if stdErr != nil || !stdioEntered {
			return fmt.Errorf("DirectOperator 合法原生 stdio 期望放行并进入作用域，实际 entered=%v err=%w", stdioEntered, stdErr)
		}
	} else if !errors.Is(stdErr, ports.ErrPermissionDenied) || stdioEntered {
		return fmt.Errorf("受限模式原生 stdio 须返 ErrPermissionDenied 且不进入作用域，实际 entered=%v err=%w", stdioEntered, stdErr)
	}
	return nil
}

func checkMCPRuntimeDSTInvariants(
	ctx context.Context,
	base s3t3DSTBase,
	g *gate.Gate,
	clk *sim.SimClock,
	rng *sim.SeededRand,
	selector byte,
) error {
	invStore, err := sim.NewSimInventoryStore(base.graph)
	if err != nil {
		return err
	}
	resolver := sim.NewSimDNSResolver(clk)
	resolver.SetHost("app.corp.example", "198.51.100.77")
	fileImp := sim.NewSimFileFormatImporter("openssh")
	_ = fileImp.PutFile(base.importPath, []byte("dst-imp,10.88.1.1,22,ops\n"))

	var zeroLocalID ports.LocalIdentityInfo
	invSvc, err := ucinv.NewService(ucinv.ServiceConfig{
		Store: invStore, Gate: g, DNSResolver: resolver,
		AllowAdHocRules: true, AdHocRules: base.adHocRules,
		Importers: []ports.FormatImporter{fileImp},
		Env:       sim.NewSimEnvPort(map[string]string{"USER": "ops"}, zeroLocalID), Clock: clk, Entropy: rng.Fork(),
	})
	if err != nil {
		return err
	}
	if err := checkMultiHopAndAdHocDeterminism(ctx, invSvc, resolver, selector); err != nil {
		return err
	}

	// 核心沙箱隔离：使用 ForMCPSandbox() 驱动 mcpruntime.NewServer。
	mcpInv := invSvc.ForMCPSandbox()
	if _, fErr := mcpInv.PlanImport(ctx, ucinv.ImportSourceRequest{
		Format: "openssh", FilePath: algebraic.Some(base.importPath),
	}); fErr == nil {
		return errors.New("DST ForMCPSandbox() 必须直接拒载 FilePath 离线导入")
	}
	srv, err := mcpruntime.NewServer(mcpruntime.ServerConfig{
		Gate: g, AllowOptionalReconciler: true, Inventory: mcpInv,
		ScopedFS: sim.NewSimScopedRootFS(clk), TransferRoot: algebraic.Some(base.transferRoot),
		Clock: clk, Entropy: rng.Fork(),
	})
	if err != nil {
		return err
	}
	defer func() { _ = srv.Close(ctx) }()

	resolveReq := base.resolveDomainReq
	if selector&1 != 0 {
		resolveReq = base.resolveCIDRReq
	}
	if err := checkMCPSandboxServerCalls(ctx, srv, base, resolver, fileImp, resolveReq, selector); err != nil {
		return err
	}
	return checkForwardBindAddressFamilyMonotonic(selector)
}

func checkMCPSandboxServerCalls(
	ctx context.Context,
	srv *mcpruntime.Server,
	base s3t3DSTBase,
	resolver *sim.SimDNSResolver,
	fileImp *sim.SimFileFormatImporter,
	resolveReq []byte,
	selector byte,
) error {
	rawResp, hasResp, err := srv.HandleMessage(ctx, resolveReq)
	if err != nil || !hasResp {
		return fmt.Errorf("HandleMessage(nodes.resolve): hasResp=%v err=%w", hasResp, err)
	}
	if resolver.LookupCount() != 0 {
		return fmt.Errorf("DST MCP 路径触发了 DNS LookupCount=%d", resolver.LookupCount())
	}
	if err := assertMCPResolveAdHocNoRule(rawResp); err != nil {
		return err
	}
	if err := assertMCPToolDenied(ctx, srv, base.poisonProfileReq, "update_profile_adhoc_poison"); err != nil {
		return err
	}
	badImports := [3][]byte{base.pruneImportReq, base.filePathImportReq, base.followIncReq}
	if err := assertMCPToolDenied(ctx, srv, badImports[(selector>>5)%3], "sandbox_import_forbidden"); err != nil {
		return err
	}
	if fileImp.ImportFileCount() != 0 {
		return fmt.Errorf("DST MCP 沙箱剥离 FileFormatImporter 失败: ImportFileCount=%d", fileImp.ImportFileCount())
	}
	return nil
}

func checkForwardBindAddressFamilyMonotonic(selector byte) error {
	af := option.AddressFamilyInet
	if selector&2 != 0 {
		af = option.AddressFamilyInet6
	}
	ep, _ := netaddr.ParseEndpoint("10.0.0.1:22")
	unset := option.UnsetOptionLayer()
	pol, err := option.ResolveEffectivePolicy(option.OriginAdHoc, ep, unset.WithAddressFamily(af), unset, unset, unset)
	if err != nil {
		return err
	}
	projOpts, err := engine.ForwardBindOptionsFromPolicy(pol)
	if err != nil || projOpts.AddressFamily() != af {
		return fmt.Errorf("DST ForwardBindOptionsFromPolicy AddressFamily 失配: got=%v want=%v err=%w", projOpts.AddressFamily(), af, err)
	}
	return nil
}

func checkMultiHopAndAdHocDeterminism(ctx context.Context, invSvc *ucinv.Service, resolver *sim.SimDNSResolver, selector byte) error {
	// 1. 多跳托管节点（经 Profile.Proxy + DefaultIdentity + Profile.Tags）两次解析必须 100% 确定性一致。
	r1, err := invSvc.ResolveTarget(ctx, engine.ResolveTargetRequest{Target: "app-hop"})
	if err != nil {
		return fmt.Errorf("ResolveTarget(app-hop) #1: %w", err)
	}
	r2, err := invSvc.ResolveTarget(ctx, engine.ResolveTargetRequest{Target: "app-hop"})
	if err != nil {
		return fmt.Errorf("ResolveTarget(app-hop) #2: %w", err)
	}
	if r1.OriginKind() != option.OriginManaged || r1.Plan().Len() != 2 || !r1.Plan().PlanDigest().Equal(r2.Plan().PlanDigest()) {
		return fmt.Errorf("多跳 Profile 解析非确定性: origin=%v hops=%d d1=%s d2=%s", r1.OriginKind(), r1.Plan().Len(), r1.Plan().PlanDigest(), r2.Plan().PlanDigest())
	}
	// 2. 父服务显式 AllowAdHocRules=true 确定性命中 AdHocRules（CIDR 或域名后缀），走 2 跳且零 DNS 冻结。
	adhocTarget := "app.corp.example"
	if selector&1 != 0 {
		adhocTarget = "10.77.1.25:22"
	}
	ra, err := invSvc.ResolveTarget(ctx, engine.ResolveTargetRequest{Target: adhocTarget, AllowAdHocRules: true})
	if err != nil {
		return fmt.Errorf("ResolveTarget(%s, AllowAdHocRules=true): %w", adhocTarget, err)
	}
	pid, ok := ra.MatchedAdHocProfile().Get()
	if !ok || pid.String() != "prof-adhoc-dst" || ra.Plan().Len() != 2 {
		return fmt.Errorf("父服务 AllowAdHocRules=true 命中失配: prof=(%v,%v) hops=%d", pid, ok, ra.Plan().Len())
	}
	if resolver.LookupCount() != 0 {
		return fmt.Errorf("常规 AdHocRules 解析计划期严禁 DNS 冻结: LookupCount=%d", resolver.LookupCount())
	}
	return nil
}

func assertMCPResolveAdHocNoRule(rawResp []byte) error {
	var rpcResp protocol.Response
	if err := jsonv2.Unmarshal(rawResp, &rpcResp); err != nil || rpcResp.Error != nil {
		return fmt.Errorf("MCP 响应解析异常: err=%w rpcErr=%+v", err, rpcResp.Error)
	}
	var res protocol.CallToolResult
	if err := jsonv2.Unmarshal(rpcResp.Result, &res); err != nil || res.IsError {
		return fmt.Errorf("MCP nodes.resolve 返回错误: err=%w isErr=%v", err, res.IsError)
	}
	var body struct {
		OriginKind          string `json:"origin_kind"`
		MatchedAdHocProfile string `json:"matched_adhoc_profile"`
		HopCount            int    `json:"hop_count"`
	}
	if err := jsonv2.Unmarshal(res.StructuredContent, &body); err != nil || body.OriginKind != option.OriginAdHoc.String() {
		return fmt.Errorf("DST MCP AdHoc 来源异常: origin=%q err=%w", body.OriginKind, err)
	}
	if body.MatchedAdHocProfile != "" || body.HopCount > 1 || strings.Contains(string(res.StructuredContent), "prof-adhoc-dst") {
		return fmt.Errorf("DST MCP AdHoc 泄露了 AdHocRules: body=%s", string(res.StructuredContent))
	}
	return nil
}

func assertMCPToolDenied(ctx context.Context, srv *mcpruntime.Server, req []byte, label string) error {
	rawResp, hasResp, err := srv.HandleMessage(ctx, req)
	if err != nil || !hasResp {
		return fmt.Errorf("HandleMessage(%s): hasResp=%v err=%w", label, hasResp, err)
	}
	var rpcResp protocol.Response
	if err := jsonv2.Unmarshal(rawResp, &rpcResp); err != nil {
		return fmt.Errorf("%s 响应反序列化失败: %w", label, err)
	}
	if rpcResp.Error != nil {
		return nil
	}
	var res protocol.CallToolResult
	if err := jsonv2.Unmarshal(rpcResp.Result, &res); err != nil {
		return fmt.Errorf("%s CallToolResult 反序列化失败: %w", label, err)
	}
	if !res.IsError {
		return fmt.Errorf("%s 必须被 MCP 沙箱拒载，实际放行: %s", label, string(res.StructuredContent))
	}
	return nil
}

func checkAuditZeroOrphan(entries []ports.AuditEntry) error {
	open := make(map[string]int, len(entries))
	for _, e := range entries {
		id := e.OperationID().String()
		switch e.Phase() {
		case ports.AuditPhaseAuthorized:
			open[id]++
		case ports.AuditPhaseFinalized:
			open[id]--
		}
	}
	for id, bal := range open {
		if bal != 0 {
			return fmt.Errorf("检测到审计孤儿记录 op=%s balance=%d", id, bal)
		}
	}
	return nil
}
