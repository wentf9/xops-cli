package inventory_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domdns "github.com/wentf9/xops-cli/core/domain/dns"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/sim"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	"github.com/wentf9/xops-cli/core/internal/usecase/inventory/internal/invmutate"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestInventory_ImportGateParamsAntiReplay(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	pol, err := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{
		ApprovalThreshold: security.RiskModerate,
	})
	if err != nil {
		t.Fatalf("NewGuardrailPolicy: %v", err)
	}
	h := newInvHarness(t, nil)
	pid, _ := ports.ParseProcessInstanceID("proc-import-replay")
	sink, err := h.cluster.NewSink(pid)
	if err != nil {
		t.Fatalf("NewSink: %v", err)
	}
	t.Cleanup(func() { _ = sink.Close() })
	gStrict, err := gate.NewGate(gate.GateConfig{
		Profile: gate.PolicyProfileStrictOperator, Policy: pol, AuditSink: sink, Clock: h.clock, Entropy: h.rng.Fork(),
	})
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}

	fileImp := sim.NewSimFileFormatImporter("openssh")
	rootPath, _ := pathalg.ParseLocalSourcePath("/home/ops/.ssh/config")
	subPath, _ := pathalg.ParseLocalSourcePath("/home/ops/.ssh/sub.conf")
	_ = fileImp.PutFile(rootPath, []byte("include /home/ops/.ssh/sub.conf\nweb1,10.1.0.1,22,ops\n"))
	_ = fileImp.PutFile(subPath, []byte("web2,10.1.0.2,22,ops\n"))

	svc, err := ucinv.NewService(ucinv.ServiceConfig{
		Env: mustLocalEnv(t, nil), Store: h.store, Gate: gStrict, Vault: h.vault, VaultControl: h.vault,
		Clock: h.clock, Entropy: h.rng.Fork(), KnownStores: []string{testStoreName},
		Importers: []ports.FormatImporter{fileImp},
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	scopeA, _ := inventory.NewSyncScope("openssh", "scope-a")
	scopeB, _ := inventory.NewSyncScope("openssh", "scope-b")
	baseReq := ucinv.ApplyImportRequest{
		Source: ucinv.ImportSourceRequest{
			Format: "openssh", FilePath: algebraic.Some(rootPath),
			SyncMode: inventory.ImportSyncAddOnly, SyncScope: algebraic.Some(scopeA), FollowIncludes: false,
		},
		DryRun: false,
	}
	_, noChErr := svc.ApplyImport(ctx, baseReq)
	requireInvApprovalUnavailable(t, "ApplyImport(no approver)", noChErr)

	denyAppr := newInvApprover(ports.ApprovalDecisionDenied)
	probeBinding := func(req ucinv.ApplyImportRequest) security.OperationBinding {
		req.Source.Approver = denyAppr
		_, pErr := svc.ApplyImport(ctx, req)
		if !errors.Is(pErr, gate.ErrApprovalRejected) || !denyAppr.LastRequest().IsValid() {
			t.Fatalf("期望 gate.ErrApprovalRejected 与有效审批请求，实际=%v", pErr)
		}
		return denyAppr.LastRequest().Envelope().Binding()
	}
	baseBinding := probeBinding(baseReq)

	tamperCases := []struct {
		name string
		req  ucinv.ApplyImportRequest
	}{
		{"tamper_sync_mode", ucinv.ApplyImportRequest{Source: ucinv.ImportSourceRequest{
			Format: "openssh", FilePath: algebraic.Some(rootPath), SyncMode: inventory.ImportSyncUpsert, SyncScope: algebraic.Some(scopeA),
		}}},
		{"tamper_sync_source", ucinv.ApplyImportRequest{Source: ucinv.ImportSourceRequest{
			Format: "openssh", FilePath: algebraic.Some(rootPath), SyncMode: inventory.ImportSyncAddOnly, SyncScope: algebraic.Some(scopeB),
		}}},
		{"tamper_follow_includes", ucinv.ApplyImportRequest{Source: ucinv.ImportSourceRequest{
			Format: "openssh", FilePath: algebraic.Some(rootPath), SyncMode: inventory.ImportSyncAddOnly, SyncScope: algebraic.Some(scopeA), FollowIncludes: true,
		}}},
		{"tamper_symlink_policy", ucinv.ApplyImportRequest{Source: ucinv.ImportSourceRequest{
			Format: "openssh", FilePath: algebraic.Some(rootPath), SyncMode: inventory.ImportSyncAddOnly, SyncScope: algebraic.Some(scopeA), SymlinkPolicy: pathalg.SymlinkFollowOperatorSource,
		}}},
		{"tamper_dry_run", ucinv.ApplyImportRequest{Source: ucinv.ImportSourceRequest{
			Format: "openssh", FilePath: algebraic.Some(rootPath), SyncMode: inventory.ImportSyncAddOnly, SyncScope: algebraic.Some(scopeA),
		}, DryRun: true}},
	}
	for _, tc := range tamperCases {
		if baseBinding.Equal(probeBinding(tc.req)) {
			t.Fatalf("%s: INV-E4 审批参数变更必须导致 OperationBinding 变化", tc.name)
		}
	}

	tamperAppr := newInvApprover(ports.ApprovalDecisionApproved)
	tamperAppr.SetTamperDigest(true)
	tamperReq := baseReq
	tamperReq.Source.Approver = tamperAppr
	if _, err := svc.ApplyImport(ctx, tamperReq); !errors.Is(err, gate.ErrApprovalMismatch) {
		t.Fatalf("篡改审批回执摘要期望 ErrApprovalMismatch，实际=%v", err)
	}

	baseReq.Source.Approver = newInvApprover(ports.ApprovalDecisionApproved)
	res, err := svc.ApplyImport(ctx, baseReq)
	if err != nil || !res.Applied() {
		t.Fatalf("受信任 Approver 批准 ApplyImport 应成功，实际 res=%+v err=%v", res, err)
	}
}

func TestInventory_DeclarativeSyncFileImporterUpdatePruneAndGuards(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	fileImp := sim.NewSimFileFormatImporter("openssh")
	rootPath, _ := pathalg.ParseLocalSourcePath("/home/ops/.ssh/config")
	subPath, _ := pathalg.ParseLocalSourcePath("/home/ops/.ssh/conf.d/app.conf")
	_ = fileImp.PutFile(rootPath, []byte("include /home/ops/.ssh/conf.d/app.conf\nedge-1,10.10.0.1,22,ops\n"))
	_ = fileImp.PutFile(subPath, []byte("app-1,10.10.0.2,22,ops\n"))

	h := newInvHarness(t, []ports.FormatImporter{fileImp})
	idDef := mustIdentWithAuth(t, "id-keep-def", "keep", mustAgentAuth(t))
	mustCreateIdentity(t, h.svc, idDef)
	if _, err := h.svc.SetDefaultIdentity(ctx, ucinv.SetDefaultIdentityRequest{IdentityID: algebraic.Some(idDef.ID())}); err != nil {
		t.Fatalf("SetDefaultIdentity: %v", err)
	}
	pKeep := mustNewProfile(t, inventory.ProfileSpec{ID: mustParseProfileID(t, "p-keep")})
	mustCreateProfile(t, h.svc, pKeep)

	if _, err := h.svc.PlanImport(ctx, ucinv.ImportSourceRequest{
		Format: "openssh", Reader: strings.NewReader("x,10.0.0.1,22,ops\n"), SyncMode: inventory.ImportSyncUpsert,
	}); !isErrWithKey(err, ucinv.ErrInvalidRequest, domi18n.KeyUCInvSyncScopeRequired) {
		t.Fatalf("流式 Upsert 缺 SyncScope 期望 KeyUCInvSyncScopeRequired，实际=%v", err)
	}

	res1, err := h.svc.ApplyImport(ctx, ucinv.ApplyImportRequest{
		Source: ucinv.ImportSourceRequest{
			Format: "openssh", FilePath: algebraic.Some(rootPath),
			SyncMode: inventory.ImportSyncUpsert, FollowIncludes: true,
		},
	})
	if err != nil || !res1.Applied() || res1.Report().AddCount == 0 {
		t.Fatalf("初始 FileFormatImporter Upsert 失败: res=%+v err=%v", res1, err)
	}

	_ = fileImp.PutFile(subPath, []byte("app-1,10.10.0.2,2222,ops\n"))
	resUpd, err := h.svc.ApplyImport(ctx, ucinv.ApplyImportRequest{
		Source: ucinv.ImportSourceRequest{
			Format: "openssh", FilePath: algebraic.Some(rootPath),
			SyncMode: inventory.ImportSyncUpsert, FollowIncludes: true,
		},
	})
	if err != nil || !resUpd.Applied() || resUpd.Report().AddCount != 0 || resUpd.Report().UpdateCount == 0 {
		t.Fatalf("纯 Update 同步必须实际落盘（import.go:158 修复）: applied=%v report=%+v err=%v", resUpd.Applied(), resUpd.Report(), err)
	}
	gotAppHost, _, _ := h.svc.GetHost(ctx, mustParseHostID(t, "host-app-1"), ucinv.QueryRequest{})
	if gotAppHost.Endpoint().Port() != 2222 {
		t.Fatalf("纯 Update 后端口应更新为 2222，实际=%d", gotAppHost.Endpoint().Port())
	}

	_ = fileImp.PutFile(rootPath, []byte("edge-1,10.10.0.1,22,ops\n"))
	_ = fileImp.RemoveFile(subPath)
	resPrune, err := h.svc.ApplyImport(ctx, ucinv.ApplyImportRequest{
		Source: ucinv.ImportSourceRequest{
			Format: "openssh", FilePath: algebraic.Some(rootPath),
			SyncMode: inventory.ImportSyncPrune, FollowIncludes: true,
		},
	})
	if err != nil || !resPrune.Applied() || resPrune.Report().AddCount != 0 || resPrune.Report().PruneCount == 0 {
		t.Fatalf("纯 Prune 同步必须实际落盘: applied=%v report=%+v err=%v", resPrune.Applied(), resPrune.Report(), err)
	}
	if _, _, err := h.svc.GetNode(ctx, mustParseNodeID(t, "app-1"), ucinv.QueryRequest{}); !errors.Is(err, ucinv.ErrAssetNotFound) {
		t.Fatalf("app-1 应已被 Prune 裁剪，实际 err=%v", err)
	}
	snap, _ := h.store.Load(ctx)
	if len(snap.Graph().Profiles()) != 1 || !snap.Graph().DefaultIdentity().IsSome() {
		t.Fatalf("ApplyImport(Prune) 不得擦除 Profiles/DefaultIdentity: profs=%d def=%v", len(snap.Graph().Profiles()), snap.Graph().DefaultIdentity())
	}

	assertImportSyncGuardsAndMCPStreamUpsert(t, ctx, h, fileImp, rootPath)
}

func assertImportSyncGuardsAndMCPStreamUpsert(
	t *testing.T,
	ctx context.Context,
	h *invTestHarness,
	fileImp *sim.SimFileFormatImporter,
	rootPath pathalg.LocalSourcePath,
) {
	t.Helper()
	svcGlobProxy, _ := ucinv.NewService(ucinv.ServiceConfig{
		Env: mustLocalEnv(t, nil), Store: h.store, Gate: h.gate, Vault: h.vault, VaultControl: h.vault,
		Clock: h.clock, Entropy: h.rng.Fork(), KnownStores: []string{testStoreName},
		Importers: []ports.FormatImporter{fileImp}, GlobalOptions: option.UnsetOptionLayer().WithProxyRoute(mustProxyJump(t, "edge-1")),
	})
	_ = fileImp.PutFile(rootPath, []byte("other-1,10.10.0.9,22,ops\n"))
	if _, err := svcGlobProxy.ApplyImport(ctx, ucinv.ApplyImportRequest{
		Source: ucinv.ImportSourceRequest{Format: "openssh", FilePath: algebraic.Some(rootPath), SyncMode: inventory.ImportSyncPrune},
	}); !errors.Is(err, ucinv.ErrImportConflict) {
		t.Fatalf("GlobalProxy 保护的 edge-1 被 Prune 期望 ErrImportConflict，实际=%v", err)
	}

	ruleDeny, _ := security.NewNodeOverrideRuleWithFloor("edge-*", security.RiskSafe, security.DecisionKindDeny)
	ov, _ := security.NewNodeOverrides(ruleDeny)
	polDeny, _ := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{
		ApprovalThreshold: security.RiskDangerous, NodeOverrides: algebraic.Some(ov),
	})
	pid, _ := ports.ParseProcessInstanceID("proc-imp-deny")
	sinkDeny, _ := h.cluster.NewSink(pid)
	t.Cleanup(func() { _ = sinkDeny.Close() })
	gDeny, _ := gate.NewGate(gate.GateConfig{
		Profile: gate.PolicyProfileDirectOperator, Policy: polDeny, AuditSink: sinkDeny, Clock: h.clock, Entropy: h.rng.Fork(),
	})
	svcDeny, _ := ucinv.NewService(ucinv.ServiceConfig{
		Env: mustLocalEnv(t, nil), Store: h.store, Gate: gDeny, Vault: h.vault, VaultControl: h.vault,
		Clock: h.clock, Entropy: h.rng.Fork(), KnownStores: []string{testStoreName}, Importers: []ports.FormatImporter{fileImp},
	})
	_ = fileImp.PutFile(rootPath, []byte("edge-1,10.10.0.1,2299,ops\n"))
	if _, err := svcDeny.ApplyImport(ctx, ucinv.ApplyImportRequest{
		Source: ucinv.ImportSourceRequest{Format: "openssh", FilePath: algebraic.Some(rootPath), SyncMode: inventory.ImportSyncUpsert},
	}); !errors.Is(err, gate.ErrAuthorizationDenied) {
		t.Fatalf("Update 影响 Deny 节点 edge-1 期望 ErrAuthorizationDenied，实际=%v", err)
	}

	scopeRoot, _ := inventory.NewSyncScope("openssh", rootPath.String())
	mcpSvc := h.svc.ForMCPSandbox()
	resMCP, err := mcpSvc.ApplyImport(ctx, ucinv.ApplyImportRequest{
		Source: ucinv.ImportSourceRequest{
			Format: "openssh", SourceName: "different-display-name.conf", Reader: strings.NewReader("edge-1,10.10.0.1,2288,ops\n"),
			SyncMode: inventory.ImportSyncUpsert, SyncScope: algebraic.Some(scopeRoot),
		},
	})
	if err != nil || !resMCP.Applied() || resMCP.Report().UpdateCount == 0 {
		t.Fatalf("ForMCPSandbox 无状态流式 Upsert 应成功: res=%+v err=%v", resMCP, err)
	}
	gotEdgeHost, _, _ := h.svc.GetHost(ctx, mustParseHostID(t, "host-edge-1"), ucinv.QueryRequest{})
	if gotEdgeHost.Endpoint().Port() != 2288 {
		t.Fatalf("无状态流式 Upsert 应将 edge-1 端口更新至 2288，实际=%d", gotEdgeHost.Endpoint().Port())
	}

	csvScope, _ := inventory.NewSyncScope("csv", "corp-cmdb-sync")
	if resCSV1, cErr := mcpSvc.ApplyImport(ctx, ucinv.ApplyImportRequest{
		Source: ucinv.ImportSourceRequest{
			Format: "csv", SourceName: "upload-1.csv", Reader: strings.NewReader("cmdb-1,10.22.0.1,22,ops\n"),
			SyncMode: inventory.ImportSyncUpsert, SyncScope: algebraic.Some(csvScope),
		},
	}); cErr != nil || !resCSV1.Applied() || resCSV1.Report().AddCount == 0 {
		t.Fatalf("CSV 无状态流式 Upsert 首次新增失败: res=%+v err=%v", resCSV1, cErr)
	}
	if resCSV2, cErr := mcpSvc.ApplyImport(ctx, ucinv.ApplyImportRequest{
		Source: ucinv.ImportSourceRequest{
			Format: "csv", SourceName: "upload-2.csv", Reader: strings.NewReader("cmdb-1,10.22.0.1,2200,ops\n"),
			SyncMode: inventory.ImportSyncUpsert, SyncScope: algebraic.Some(csvScope),
		},
	}); cErr != nil || !resCSV2.Applied() || resCSV2.Report().UpdateCount == 0 {
		t.Fatalf("CSV 无状态流式 Upsert 二次纯更新失败: res=%+v err=%v", resCSV2, cErr)
	}
}

func TestInventory_PlanTimeNoDNSFreezeAndReadOnlyProbe(t *testing.T) {
	defer goleak.VerifyNone(t)
	res := sim.NewSimDNSResolver(nil)
	res.SetHost("app.corp.internal", "10.44.0.10", "10.44.0.11")

	svc, err := ucinv.NewService(ucinv.ServiceConfig{Env: mustLocalEnv(t, nil), DNSResolver: res})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	rtNorm := mustResolveOK(t, svc, ucinv.ResolveTargetRequest{Target: "ops@app.corp.internal", AllowDNSResolve: true})
	if hop, _ := rtNorm.Plan().Target(); hop.ResolvedEndpoint().IsSome() || res.LookupCount() != 0 {
		t.Fatalf("常规连接计划期必须 0 次 DNS 且不冻结 IP: count=%d re=%v", res.LookupCount(), hop.ResolvedEndpoint())
	}
	rtProbe := mustResolveOK(t, svc, ucinv.ResolveTargetRequest{Target: "ops@app.corp.internal", AllowDNSResolve: true, ProbeDNSAddress: true})
	if hop, _ := rtProbe.Plan().Target(); hop.ResolvedEndpoint().IsSome() || res.LookupCount() != 1 {
		t.Fatalf("ProbeDNSAddress 仅做只读探测不得冻结 ResolvedEndpoint: count=%d re=%v", res.LookupCount(), hop.ResolvedEndpoint())
	}
	if !hasTraceStep(rtProbe.Trace(), domdns.TierCustomDNS, domdns.MatchDNSAddress) &&
		!hasTraceStep(rtProbe.Trace(), domdns.TierSystemDNS, domdns.MatchDNSAddress) {
		t.Fatalf("ProbeDNSAddress 应记录 MatchDNSAddress 追踪步: %+v", rtProbe.Trace().Steps())
	}
	beforeMCP := res.LookupCount()
	mcpSvc := svc.ForMCPSandbox()
	_ = mustResolveOK(t, mcpSvc, ucinv.ResolveTargetRequest{Target: "ops@app.corp.internal", AllowDNSResolve: true, ProbeDNSAddress: true})
	if res.LookupCount() != beforeMCP {
		t.Fatalf("ForMCPSandbox 不得发起任何 DNS 探测: before=%d after=%d", beforeMCP, res.LookupCount())
	}
}

func TestInventory_ImportSymlinkPolicyContract(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	fileImp := sim.NewSimFileFormatImporter("openssh")
	rootPath, _ := pathalg.ParseLocalSourcePath("/home/ops/.ssh/real_root.conf")
	rootLink, _ := pathalg.ParseLocalSourcePath("/home/ops/.ssh/link_root.conf")
	subReal, _ := pathalg.ParseLocalSourcePath("/home/ops/.ssh/real_sub.conf")
	subLink, _ := pathalg.ParseLocalSourcePath("/home/ops/.ssh/link_sub.conf")
	_ = fileImp.PutFile(subReal, []byte("sub-1,10.31.0.2,22,ops\n"))
	_ = fileImp.PutSymlink(subLink, subReal)
	_ = fileImp.PutFile(rootPath, []byte("root-1,10.31.0.1,22,ops\ninclude "+subLink.String()+"\n"))
	_ = fileImp.PutSymlink(rootLink, rootPath)

	h := newInvHarness(t, []ports.FormatImporter{fileImp})
	assertImportSymlinkPolicyValidationAndGateParams(t, ctx, h.svc)
	assertImportSymlinkPolicyFileExecution(t, ctx, h.svc, rootPath, rootLink)
}

func assertImportSymlinkPolicyValidationAndGateParams(t *testing.T, ctx context.Context, svc *ucinv.Service) {
	t.Helper()
	b, err := inventory.NewImportBundle(inventory.ImportBundleSpec{SourceFormat: "openssh"})
	if err != nil {
		t.Fatalf("NewImportBundle: %v", err)
	}
	defParams, err := invmutate.ImportGateParams(b, invmutate.ImportGateParamsSpec{})
	if err != nil || defParams["symlink_policy"] != "reject" {
		t.Fatalf("ImportGateParams 默认须恒定写入 symlink_policy=reject: params=%+v err=%v", defParams, err)
	}
	folParams, err := invmutate.ImportGateParams(b, invmutate.ImportGateParamsSpec{SymlinkPolicy: pathalg.SymlinkFollowOperatorSource})
	if err != nil || folParams["symlink_policy"] != "follow_operator_source" {
		t.Fatalf("ImportGateParams 须写入 symlink_policy=follow_operator_source: params=%+v err=%v", folParams, err)
	}

	badReqs := []struct {
		name string
		req  ucinv.ImportSourceRequest
	}{
		{"bundle_follow", ucinv.ImportSourceRequest{Bundle: algebraic.Some(b), SymlinkPolicy: pathalg.SymlinkFollowOperatorSource}},
		{"bundle_contained", ucinv.ImportSourceRequest{Bundle: algebraic.Some(b), SymlinkPolicy: pathalg.SymlinkContainedRelative}},
		{"reader_follow", ucinv.ImportSourceRequest{Format: "openssh", Reader: strings.NewReader("a,10.0.0.1,22,ops\n"), SymlinkPolicy: pathalg.SymlinkFollowOperatorSource}},
		{"reader_contained", ucinv.ImportSourceRequest{Format: "openssh", Reader: strings.NewReader("a,10.0.0.1,22,ops\n"), SymlinkPolicy: pathalg.SymlinkContainedRelative}},
	}
	for _, tc := range badReqs {
		if _, err := svc.PlanImport(ctx, tc.req); !errors.Is(err, ucinv.ErrInvalidRequest) {
			t.Fatalf("%s: PlanImport 期望 ErrInvalidRequest，实际=%v", tc.name, err)
		}
	}
}

func assertImportSymlinkPolicyFileExecution(t *testing.T, ctx context.Context, svc *ucinv.Service, rootPath, rootLink pathalg.LocalSourcePath) {
	t.Helper()
	if _, err := svc.PlanImport(ctx, ucinv.ImportSourceRequest{
		Format: "openssh", FilePath: algebraic.Some(rootLink),
	}); !errors.Is(err, ports.ErrSymlinkRejected) {
		t.Fatalf("根软链默认 SymlinkReject 期望 ports.ErrSymlinkRejected，实际=%v", err)
	}
	if _, err := svc.PlanImport(ctx, ucinv.ImportSourceRequest{
		Format: "openssh", FilePath: algebraic.Some(rootPath), FollowIncludes: true,
	}); !errors.Is(err, ports.ErrSymlinkRejected) {
		t.Fatalf("Include 软链默认 SymlinkReject 期望 ports.ErrSymlinkRejected，实际=%v", err)
	}
	res, err := svc.ApplyImport(ctx, ucinv.ApplyImportRequest{
		Source: ucinv.ImportSourceRequest{
			Format: "openssh", FilePath: algebraic.Some(rootLink),
			FollowIncludes: true, SymlinkPolicy: pathalg.SymlinkFollowOperatorSource,
		},
	})
	if err != nil || !res.Applied() || res.Report().AddCount == 0 {
		t.Fatalf("SymlinkFollowOperatorSource 导入软链源应成功: res=%+v err=%v", res, err)
	}
	if _, _, err := svc.GetNode(ctx, mustParseNodeID(t, "sub-1"), ucinv.QueryRequest{}); err != nil {
		t.Fatalf("跟随软链 Include 导入的子节点 sub-1 应已入库: err=%v", err)
	}
}
