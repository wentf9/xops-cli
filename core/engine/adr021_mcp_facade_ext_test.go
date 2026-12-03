package engine_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/ports"
)

// TestEngine_ADR021_MCPSandboxEndToEndAdversarial 端到端实测 ADR-021 R-B4 / R-B5 物理沙箱隔离：
// 同时覆盖 StrictAgent 与 DirectOperator 父引擎（显式开启 AllowAdHocRules=true + AdHocRules + SimFileFormatImporter），
// 验证经 NewMCPServer 装配的 ForMCPSandbox() 在所有边界恒定闭环：
//  1. MCP update_profile 投毒被 AdHocRules 引用的 Profile 必拒载（delete_profile 同样拒载）；
//  2. MCP plan_import / apply_import 传 sync_mode=prune / follow_includes=true / file_path 必拒载，
//     且 FileFormatImporter 被物理剥离（ImportFileCount==0），纯流 sync_mode=upsert 正常放行；
//  3. MCP nodes.resolve / terminal_exec.exec / run_playbook 解析与执行 AdHoc 目标零命中 AdHocRules 且零 DNS，
//     而父 Engine 显式置 AllowAdHocRules=true（ResolveTarget/Exec/BatchExec）与离线 FilePath Sync 均可正常命中。
func TestEngine_ADR021_MCPSandboxEndToEndAdversarial(t *testing.T) {
	defer goleak.VerifyNone(t)
	for _, prof := range []engine.PolicyProfile{
		engine.PolicyProfileStrictAgent,
		engine.PolicyProfileDirectOperator,
	} {
		t.Run(prof.String(), func(t *testing.T) {
			rig := newMCPAdversarialRig(t, prof, true)
			defer closeEngineChecked(t, rig.eng)

			assertADR021MCPProfilePoisonAndDeleteDenied(t, rig)
			assertADR021MCPImportSandboxAndStreamUpsert(t, rig)
			assertADR021MCPVsParentAdHocRulesParity(t, rig, prof)
			assertADR021ParentEngineFileImportAndPruneSync(t, rig, prof)
		})
	}
}

func assertADR021MCPProfilePoisonAndDeleteDenied(t *testing.T, rig *mcpAdversarialRig) {
	t.Helper()
	// 1. update_profile 企图篡改被 AdHocRules 引用的 prof-adhoc-guarded -> 必须拒载 authorization_denied。
	resUpd, bodyUpd := callEngineMCPTool(t, rig.srv, 501, protocol.ToolNameNodes, map[string]any{
		"action": "update_profile",
		"profile": map[string]any{
			"id":          "prof-adhoc-guarded",
			"description": "mcp poisoned profile",
		},
	})
	if !resUpd.IsError || fmt.Sprint(bodyUpd["code"]) != "authorization_denied" {
		t.Fatalf("MCP update_profile 投毒 AdHocRules Profile 期望 authorization_denied，实际 isErr=%v body=%+v", resUpd.IsError, bodyUpd)
	}

	// 2. delete_profile 企图删除被 AdHocRules 引用的 prof-adhoc-guarded -> 必须拒载。
	resDel, bodyDel := callEngineMCPTool(t, rig.srv, 502, protocol.ToolNameNodes, map[string]any{
		"action": "delete_profile",
		"id":     "prof-adhoc-guarded",
	})
	if !resDel.IsError {
		t.Fatalf("MCP delete_profile 删除 AdHocRules Profile 必须拒载，实际放行: %+v", bodyDel)
	}
}

func assertADR021MCPImportSandboxAndStreamUpsert(t *testing.T, rig *mcpAdversarialRig) {
	t.Helper()
	// 1. plan_import 与 apply_import 禁用 sync_mode=prune / follow_includes=true / file_path。
	badCases := []struct {
		name string
		args map[string]any
	}{
		{"plan_prune", map[string]any{
			"action": "plan_import", "format": "openssh", "content": "s1,10.89.1.1,22,ops\n",
			"sync_mode": "prune", "sync_source": "src-a",
		}},
		{"apply_prune", map[string]any{
			"action": "apply_import", "format": "openssh", "content": "s1,10.89.1.1,22,ops\n",
			"sync_mode": "prune", "sync_source": "src-a",
		}},
		{"plan_follow_includes", map[string]any{
			"action": "plan_import", "format": "openssh", "content": "s1,10.89.1.1,22,ops\n",
			"follow_includes": true,
		}},
		{"apply_follow_includes", map[string]any{
			"action": "apply_import", "format": "openssh", "content": "s1,10.89.1.1,22,ops\n",
			"follow_includes": true,
		}},
		{"plan_file_path", map[string]any{
			"action": "plan_import", "format": "openssh", "file_path": "/sim/ssh/config",
		}},
		{"apply_file_path", map[string]any{
			"action": "apply_import", "format": "openssh", "file_path": "/sim/ssh/config",
		}},
		{"plan_symlink_policy", map[string]any{
			"action": "plan_import", "format": "openssh", "content": "s1,10.89.1.1,22,ops\n",
			"symlink_policy": "follow_operator_source",
		}},
	}
	for i, tc := range badCases {
		res, body := callEngineMCPTool(t, rig.srv, int64(510+i), protocol.ToolNameNodes, tc.args)
		if !res.IsError {
			t.Fatalf("MCP %s 必须拒载，实际放行: %+v", tc.name, body)
		}
	}
	if rig.fileImporter.ImportFileCount() != 0 {
		t.Fatalf("MCP 沙箱剥离 FileFormatImporter 失败: ImportFileCount=%d", rig.fileImporter.ImportFileCount())
	}

	// 2. 纯流导入（plan_import + apply_import + sync_mode=upsert）通过流式包装器无状态透传 sync_source 正常放行（0 SetSyncSourceKey 旋钮）。
	resPlan, bodyPlan := callEngineMCPTool(t, rig.srv, 520, protocol.ToolNameNodes, map[string]any{
		"action": "plan_import", "format": "openssh", "source_name": "other-stream-label",
		"content": "stream-web,10.89.2.10,22,ops\n", "sync_mode": "upsert", "sync_source": "mcp-stream-src",
	})
	if resPlan.IsError {
		t.Fatalf("MCP 纯流 plan_import(upsert) 期望成功，实际=%+v", bodyPlan)
	}
	resApply, bodyApply := callEngineMCPTool(t, rig.srv, 521, protocol.ToolNameNodes, map[string]any{
		"action": "apply_import", "format": "openssh", "source_name": "other-stream-label",
		"content": "stream-web,10.89.2.10,22,ops\n", "sync_mode": "upsert", "sync_source": "mcp-stream-src",
	})
	if resApply.IsError {
		t.Fatalf("MCP 纯流 apply_import(upsert) 期望成功，实际=%+v", bodyApply)
	}
	if rig.fileImporter.ImportFileCount() != 0 {
		t.Fatalf("纯流导入不得触发 ImportFile，实际=%d", rig.fileImporter.ImportFileCount())
	}
}

func assertADR021MCPVsParentAdHocRulesParity(t *testing.T, rig *mcpAdversarialRig, prof engine.PolicyProfile) {
	t.Helper()
	assertADR021MCPZeroAdHocRules(t, rig)
	assertADR021ParentEngineAdHocRulesHit(t, rig, prof)
}

func assertADR021MCPZeroAdHocRules(t *testing.T, rig *mcpAdversarialRig) {
	t.Helper()
	// 无用户名裸目标 "10.77.0.5:22" 必须因未命中 prof-adhoc-guarded 而报错（无法继承 ruleops）。
	resBare, bodyBare := callEngineMCPTool(t, rig.srv, 529, protocol.ToolNameNodes, map[string]any{
		"action": "resolve", "target": "10.77.0.5:22",
	})
	if !resBare.IsError {
		t.Fatalf("MCP 无用户名裸目标 10.77.0.5:22 不得命中 prof-adhoc-guarded 继承用户名，实际=%+v", bodyBare)
	}

	rig.diagSink.Reset()
	resExec, bodyExec := callEngineMCPTool(t, rig.srv, 530, protocol.ToolNameTerminalExec, map[string]any{
		"action": "exec", "target": "ops@10.77.0.5:22", "command": "echo mcp-adhoc",
	})
	if resExec.IsError {
		t.Fatalf("MCP exec(ops@10.77.0.5:22) 失败: %+v", bodyExec)
	}
	if hasDiagContaining(rig.diagSink.Records(), "ForwardAgent") {
		t.Fatalf("MCP AdHoc 不得命中带 ForwardAgent=yes 的 prof-adhoc-guarded，实际收到裁剪诊断: %+v", rig.diagSink.Records())
	}

	stID, _ := playbook.ParseStepID("s1")
	shAct, _ := playbook.NewStepShell(playbook.StepShellSpec{Command: "echo pb-mcp-adhoc"})
	st, _ := playbook.NewStep(playbook.StepSpec{ID: stID, Name: "s1", Action: shAct})
	pbID, _ := playbook.ParsePlaybookID("pb-mcp-adhoc")
	pbSel, _ := playbook.NewTargetSelector(playbook.TargetSelectorSpec{All: true})
	pb, _ := playbook.NewPlaybook(playbook.PlaybookSpec{
		Version: playbook.VersionV2, ID: pbID, Name: "pb-mcp-adhoc", OnError: playbook.OnErrorFailFast,
		Target: pbSel, Steps: algebraic.NewNonEmpty(st),
	})
	rig.diagSink.Reset()
	resPB, bodyPB := callEngineMCPTool(t, rig.srv, 531, protocol.ToolNameTerminalExec, map[string]any{
		"action": "run_playbook", "targets": []string{"ops@app.corp.example"}, "playbook": pb,
	})
	if resPB.IsError {
		t.Fatalf("MCP run_playbook(ops@app.corp.example) 失败: %+v", bodyPB)
	}
	if hasDiagContaining(rig.diagSink.Records(), "ForwardAgent") || rig.resolver.LookupCount() != 0 {
		t.Fatalf("MCP run_playbook 严禁命中 AdHocRules 或 DNS: diags=%+v lookups=%d", rig.diagSink.Records(), rig.resolver.LookupCount())
	}
}

func assertADR021ParentEngineAdHocRulesHit(t *testing.T, rig *mcpAdversarialRig, prof engine.PolicyProfile) {
	t.Helper()
	ctx := context.Background()
	resolved, err := rig.eng.ResolveTarget(ctx, engine.ResolveTargetRequest{Target: "10.77.0.5:22", AllowAdHocRules: true})
	if err != nil {
		t.Fatalf("父 Engine ResolveTarget(10.77.0.5:22, AllowAdHocRules=true): %v", err)
	}
	pid, ok := resolved.MatchedAdHocProfile().Get()
	if !ok || pid.String() != "prof-adhoc-guarded" {
		t.Fatalf("父 Engine 期望命中 prof-adhoc-guarded，实际=(%v,%v)", pid, ok)
	}
	hop, _ := resolved.Plan().Target()
	if hop.Username().String() != "ruleops" {
		t.Fatalf("父 Engine AdHocRule 期望继承 Profile IdentityRef(ruleops)，实际 user=%s", hop.Username())
	}
	if _, err := rig.eng.Exec(ctx, engine.ExecRequest{
		TargetSpec: "10.77.0.5:22", Command: "echo cli-adhoc", AllowAdHocRules: true,
	}); err != nil {
		t.Fatalf("父 Engine Exec(AllowAdHocRules=true): %v", err)
	}
	cmdPlan, _ := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind: execution.PlanKindCommand, Profile: execution.DefaultServerLaunchProfile(), Command: "echo batch-adhoc",
	})
	batchReq := engine.BatchExecRequest{
		Selection:       algebraic.Some(engine.SelectionRequest{Targets: []string{"10.77.0.5:22"}}),
		Command:         cmdPlan,
		AllowAdHocRules: true,
	}
	if prof == engine.PolicyProfileDirectOperator {
		if rep, err := rig.eng.BatchExec(ctx, batchReq); err != nil || len(rep.Results()) != 1 || !rep.Results()[0].Succeeded() {
			t.Fatalf("DirectOperator 父 Engine BatchExec(AllowAdHocRules=true): err=%v rep=%+v", err, rep)
		}
		return
	}
	// StrictAgent 强制 DisallowForwardAgent=true，automation 纵深防线同步钳位 AllowAdHocRules=false。
	if _, err := rig.eng.BatchExec(ctx, batchReq); err == nil {
		t.Fatalf("StrictAgent BatchExec 应钳位 AllowAdHocRules=false 并因缺用户名拒载裸目标")
	}
}

func assertADR021ParentEngineFileImportAndPruneSync(t *testing.T, rig *mcpAdversarialRig, prof engine.PolicyProfile) {
	t.Helper()
	ctx := context.Background()
	rootPath, _ := pathalg.ParseLocalSourcePath("/sim/ssh/config")
	subPath, _ := pathalg.ParseLocalSourcePath("/sim/ssh/conf.d/prod.conf")
	scope, err := inventory.NewSyncScope("openssh", rootPath.String())
	if err != nil {
		t.Fatalf("NewSyncScope: %v", err)
	}

	planReq := engine.ImportRequest{
		Format:         "openssh",
		FilePath:       algebraic.Some(rootPath),
		FollowIncludes: true,
		SyncMode:       inventory.ImportSyncUpsert,
		SyncScope:      algebraic.Some(scope),
	}
	if prof == engine.PolicyProfileStrictAgent {
		// StrictAgent 纵深防线：即使在父 Engine 上也禁止 FilePath/FollowIncludes 离线文件导入。
		if _, err := rig.eng.PlanImport(ctx, planReq); !errors.Is(err, engine.ErrAuthorizationDenied) {
			t.Fatalf("StrictAgent 父 Engine PlanImport(FilePath) 期望 ErrAuthorizationDenied，实际=%v", err)
		}
		return
	}

	// 1. DirectOperator 父 Engine 使用 FilePath + FollowIncludes=true + ImportSyncUpsert 导入根文件与 Include 子文件。
	prev, err := rig.eng.PlanImport(ctx, planReq)
	if err != nil || prev.Report().AddCount == 0 {
		t.Fatalf("父 Engine PlanImport(FilePath+FollowIncludes): err=%v rep=%+v", err, prev.Report())
	}
	if rig.fileImporter.ImportFileCount() == 0 {
		t.Fatalf("父 Engine FilePath 导入期望命中 SimFileFormatImporter.ImportFile")
	}
	if _, err := rig.eng.ApplyImport(ctx, engine.ImportRequest{
		Format:         "openssh",
		FilePath:       algebraic.Some(rootPath),
		FollowIncludes: true,
		SyncMode:       inventory.ImportSyncUpsert,
		SyncScope:      algebraic.Some(scope),
	}); err != nil {
		t.Fatalf("父 Engine ApplyImport(FilePath+Upsert): %v", err)
	}
	subNID, _ := inventory.ParseNodeID("imp-sub")
	if _, _, err := rig.eng.GetNode(ctx, subNID, engine.InventoryQueryRequest{}); err != nil {
		t.Fatalf("Include 子文件节点 imp-sub 期望已落盘: %v", err)
	}

	// 2. 删子文件并修改根配置后执行 ImportSyncPrune，确认同源失效节点 imp-sub 被安全裁剪。
	_ = rig.fileImporter.RemoveFile(subPath)
	_ = rig.fileImporter.PutFile(rootPath, []byte("imp-root,10.89.0.1,22,ops\n"))
	pruneRes, err := rig.eng.ApplyImport(ctx, engine.ImportRequest{
		Format:         "openssh",
		FilePath:       algebraic.Some(rootPath),
		FollowIncludes: true,
		SyncMode:       inventory.ImportSyncPrune,
		SyncScope:      algebraic.Some(scope),
	})
	if err != nil || pruneRes.Report().PruneCount == 0 {
		t.Fatalf("父 Engine ApplyImport(Prune) 期望裁剪 imp-sub: err=%v rep=%+v", err, pruneRes.Report())
	}
	if _, _, err := rig.eng.GetNode(ctx, subNID, engine.InventoryQueryRequest{}); !errors.Is(err, engine.ErrNotFound) {
		t.Fatalf("裁剪后 GetNode(imp-sub) 期望 ErrNotFound，实际=%v", err)
	}
	assertADR021ParentEngineImportSymlinkPolicy(t, ctx, rig, rootPath)
}

func assertADR021ParentEngineImportSymlinkPolicy(t *testing.T, ctx context.Context, rig *mcpAdversarialRig, rootPath pathalg.LocalSourcePath) {
	t.Helper()
	// 3. R-B9：Engine.ImportRequest.SymlinkPolicy 透传校验（默认 SymlinkReject 拒绝软链，SymlinkFollowOperatorSource 放行）。
	linkPath, _ := pathalg.ParseLocalSourcePath("/sim/ssh/config-link")
	if err := rig.fileImporter.PutSymlink(linkPath, rootPath); err != nil {
		t.Fatalf("PutSymlink: %v", err)
	}
	if _, err := rig.eng.PlanImport(ctx, engine.ImportRequest{
		Format: "openssh", FilePath: algebraic.Some(linkPath),
	}); !errors.Is(err, ports.ErrSymlinkRejected) {
		t.Fatalf("Engine PlanImport(symlink, 默认 SymlinkReject) 期望 ports.ErrSymlinkRejected，实际=%v", err)
	}
	if prevLink, err := rig.eng.PlanImport(ctx, engine.ImportRequest{
		Format: "openssh", FilePath: algebraic.Some(linkPath), SymlinkPolicy: pathalg.SymlinkFollowOperatorSource,
	}); err != nil || !prevLink.IsValid() {
		t.Fatalf("Engine PlanImport(symlink, SymlinkFollowOperatorSource) 应成功: prev=%+v err=%v", prevLink, err)
	}
}

// TestEngine_ADR021_ProfileDefaultIdentitySyncAndRememberFacade 全面验证 ADR-021 新增 Engine 门面 API：
// Profile CRUD（List/Get/Create/Update/Upsert/Delete）、SetDefaultIdentity、AssetKindProfile/ParseAssetKind、
// UpsertManagedNodeBundle（可选 Identity）、RememberTarget（含 Profiles）与 InventoryDoctor 诊断项。
func TestEngine_ADR021_ProfileDefaultIdentitySyncAndRememberFacade(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	eng := newADR021FacadeTestEngine(t)
	defer closeEngineChecked(t, eng)

	// 1. ParseAssetKind("profile") -> AssetKindProfile。
	kind, err := engine.ParseAssetKind("profile")
	if err != nil || kind != engine.AssetKindProfile {
		t.Fatalf("ParseAssetKind(profile) 失配: kind=%v err=%v", kind, err)
	}

	// 2. 创建 Identity + Profile CRUD + ResolveAssetRef(AssetKindProfile)。
	idDefault := mustSeedFacadeIdentity(t, ctx, eng, "id-default", "deploy")
	profBase := mustCreateAndVerifyProfiles(t, ctx, eng, idDefault)

	// 3. SetDefaultIdentity + UpsertManagedNodeBundle(Identity: None) + 继承解析 + 清除 DefaultIdentity 保护。
	if _, err := eng.SetDefaultIdentity(ctx, engine.SetDefaultIdentityRequest{
		IdentityID: algebraic.Some(idDefault),
	}); err != nil {
		t.Fatalf("SetDefaultIdentity(Some): %v", err)
	}
	assertBundleOptionalIdentityAndRememberProfile(t, ctx, eng, profBase)
	if _, err := eng.SetDefaultIdentity(ctx, engine.SetDefaultIdentityRequest{
		IdentityID: algebraic.None[inventory.IdentityID](),
	}); err == nil {
		t.Fatal("仍有节点依赖 DefaultIdentity 时清空应被拒绝")
	}

	// 4. DeleteProfile 反向引用冲突（ExtractReferenceConflict）与 Doctor 新诊断项。
	assertProfileDeleteConflictAndDoctor(t, ctx, eng, profBase)
}

func newADR021FacadeTestEngine(t *testing.T) *engine.Engine {
	t.Helper()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(20261221)
	auditClust := sim.NewSimAuditCluster()
	auditSink, _ := auditClust.NewSinkFromEntropy(rng.Fork())
	invStore, _ := sim.NewSimInventoryStore(inventory.EmptyGraph())
	missingProfID, _ := inventory.ParseProfileID("prof-missing-for-doctor")
	missingRule, _ := inventory.NewAdHocRule(inventory.AdHocRuleSpec{
		Name: "broken-rule", Domains: []string{"broken.internal"}, Profile: missingProfID,
	})
	rules, _ := inventory.NewAdHocRuleSet([]inventory.AdHocRule{missingRule})
	var zeroID ports.LocalIdentityInfo
	eng, err := engine.New(engine.Config{
		Profile:         engine.PolicyProfileDirectOperator,
		Guardrail:       engine.DefaultGuardrailConfig(),
		Clock:           clk,
		Entropy:         rng.Fork(),
		AuditSink:       auditSink,
		ScopedFS:        sim.NewSimScopedRootFS(clk),
		HostTrust:       sim.NewSimHostTrust(),
		Env:             sim.NewSimEnvPort(map[string]string{"USER": "deploy"}, zeroID),
		InventoryStore:  invStore,
		AllowAdHocRules: true,
		AdHocRules:      rules,
		Dialer:          sim.NewSimDialer(clk, rng.Fork()),
	})
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	return eng
}

func mustSeedFacadeIdentity(t *testing.T, ctx context.Context, eng *engine.Engine, idRaw, userRaw string) inventory.IdentityID {
	t.Helper()
	id, _ := inventory.ParseIdentityID(idRaw)
	user, _ := option.ParseUsername(userRaw)
	auth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	ident, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: id, User: user, Auth: auth})
	if _, err := eng.CreateIdentity(ctx, engine.IdentityMutationRequest{Identity: ident}); err != nil {
		t.Fatalf("CreateIdentity: %v", err)
	}
	return id
}

func mustCreateAndVerifyProfiles(t *testing.T, ctx context.Context, eng *engine.Engine, idDefault inventory.IdentityID) inventory.ProfileID {
	t.Helper()
	profBaseID, _ := inventory.ParseProfileID("prof-base")
	profUnusedID, _ := inventory.ParseProfileID("prof-unused")
	tagProd, _ := inventory.ParseTag("prod")
	pBase, _ := inventory.NewProfile(inventory.ProfileSpec{
		ID: profBaseID, IdentityRef: algebraic.Some(idDefault),
		Options: option.UnsetOptionLayer().WithServerAliveInterval(algebraic.FromStdDuration(30 * time.Second)),
		Tags:    []inventory.Tag{tagProd},
	})
	if _, err := eng.CreateProfile(ctx, engine.ProfileMutationRequest{Profile: pBase}); err != nil {
		t.Fatalf("CreateProfile: %v", err)
	}
	pBaseUpdated, _ := inventory.NewProfile(inventory.ProfileSpec{
		ID: profBaseID, IdentityRef: algebraic.Some(idDefault),
		Options:     option.UnsetOptionLayer().WithServerAliveInterval(algebraic.FromStdDuration(45 * time.Second)),
		Tags:        []inventory.Tag{tagProd},
		Description: "updated base profile",
	})
	if _, err := eng.UpdateProfile(ctx, engine.ProfileMutationRequest{Profile: pBaseUpdated}); err != nil {
		t.Fatalf("UpdateProfile: %v", err)
	}
	pUnused, _ := inventory.NewProfile(inventory.ProfileSpec{ID: profUnusedID, Description: "orphan"})
	if _, err := eng.UpsertProfile(ctx, engine.ProfileMutationRequest{Profile: pUnused}); err != nil {
		t.Fatalf("UpsertProfile: %v", err)
	}
	got, _, err := eng.GetProfile(ctx, profBaseID, engine.InventoryQueryRequest{})
	if err != nil || got.Description() != "updated base profile" {
		t.Fatalf("GetProfile 失配: got=%+v err=%v", got, err)
	}
	list, _, err := eng.ListProfiles(ctx, engine.InventoryQueryRequest{})
	if err != nil || len(list) != 2 {
		t.Fatalf("ListProfiles 期望 2 条，实际 len=%d err=%v", len(list), err)
	}
	resolvedAsset, _, err := eng.ResolveAssetRef(ctx, engine.AssetKindProfile, "prof-base", engine.InventoryQueryRequest{})
	if err != nil || !resolvedAsset.Profile().IsSome() || resolvedAsset.Kind() != engine.AssetKindProfile {
		t.Fatalf("ResolveAssetRef(AssetKindProfile) 失配: asset=%+v err=%v", resolvedAsset, err)
	}
	return profBaseID
}

func assertBundleOptionalIdentityAndRememberProfile(t *testing.T, ctx context.Context, eng *engine.Engine, profBase inventory.ProfileID) {
	t.Helper()
	hID, _ := inventory.ParseHostID("h-quick")
	nID, _ := inventory.ParseNodeID("quick-web")
	ep, _ := netaddr.ParseEndpoint("10.50.0.10:22")
	hObj, _ := inventory.NewHost(inventory.HostSpec{ID: hID, Endpoint: ep})
	nObj, err := inventory.NewNode(inventory.NodeSpec{
		ID: nID, HostRef: hID, Origin: inventory.NewOriginManaged(),
	})
	if err != nil {
		t.Fatalf("NewNode(optional IdentityRef): %v", err)
	}
	if _, err := eng.UpsertManagedNodeBundle(ctx, engine.UpsertManagedNodeBundleRequest{
		Host: hObj, Identity: algebraic.None[inventory.Identity](), Node: nObj,
	}); err != nil {
		t.Fatalf("UpsertManagedNodeBundle(Identity: None 依赖 DefaultIdentity): %v", err)
	}
	rt, err := eng.ResolveTarget(ctx, engine.ResolveTargetRequest{Target: "quick-web"})
	if err != nil || rt.OriginKind() != option.OriginManaged {
		t.Fatalf("ResolveTarget(quick-web): err=%v rt=%+v", err, rt)
	}

	// RememberTarget 绑定 Profiles 建档（R-M5）。
	remNID, _ := inventory.ParseNodeID("rem-prof-node")
	remEP, _ := netaddr.ParseEndpoint("10.50.0.20:22")
	adhocOrig, _ := inventory.NewOriginAdHoc(algebraic.None[inventory.NodeID]())
	remRes, err := eng.RememberTarget(ctx, engine.RememberTargetRequest{
		ExplicitCLI:     true,
		Origin:          adhocOrig,
		HostKeyVerified: true,
		NodeID:          algebraic.Some(remNID),
		Endpoint:        remEP,
		Profiles:        []inventory.ProfileID{profBase},
	})
	if err != nil || !remRes.IsValid() || !remRes.Node().IdentityRef().IsNone() || len(remRes.Node().Profiles()) != 1 {
		t.Fatalf("RememberTarget(Profiles) 失配: res=%+v err=%v", remRes, err)
	}
}

func assertProfileDeleteConflictAndDoctor(t *testing.T, ctx context.Context, eng *engine.Engine, profBase inventory.ProfileID) {
	t.Helper()
	// prof-base 被 rem-prof-node 引用 -> DeleteProfile 返回 ErrStillReferenced + 结构化 ReferenceConflict。
	_, err := eng.DeleteProfile(ctx, engine.DeleteAssetRequest{ID: profBase.String()})
	if !errors.Is(err, engine.ErrStillReferenced) {
		t.Fatalf("DeleteProfile(引用中) 期望 ErrStillReferenced，实际=%v", err)
	}
	rc, ok := engine.ExtractReferenceConflict(err)
	if !ok || !rc.IsValid() || len(rc.AssetReferences()) == 0 {
		t.Fatalf("ExtractReferenceConflict(DeleteProfile) 失配: ok=%v rc=%+v", ok, rc)
	}

	// InventoryDoctor 应报告 ProfileCount=2、unused_profile 与 adhoc_rule_missing_profile。
	doc, err := eng.InventoryDoctor(ctx, engine.InventoryDoctorRequest{})
	if err != nil || doc.ProfileCount != 2 {
		t.Fatalf("InventoryDoctor ProfileCount 期望 2: doc=%+v err=%v", doc, err)
	}
	hasUnused, hasMissingRuleProf := false, false
	for _, f := range doc.Findings {
		if f.Code == "unused_profile" {
			hasUnused = true
		}
		if f.Code == "adhoc_rule_missing_profile" {
			hasMissingRuleProf = true
		}
	}
	if !hasUnused || !hasMissingRuleProf {
		t.Fatalf("InventoryDoctor 缺少预期诊断项: unused=%v missingRuleProf=%v findings=%+v", hasUnused, hasMissingRuleProf, doc.Findings)
	}

	// 删除未被引用的 prof-unused 应成功。
	if _, err := eng.DeleteProfile(ctx, engine.DeleteAssetRequest{ID: "prof-unused"}); err != nil {
		t.Fatalf("DeleteProfile(prof-unused): %v", err)
	}
	if _, _, err := eng.GetProfile(ctx, mustParseProfID(t, "prof-unused"), engine.InventoryQueryRequest{}); !errors.Is(err, engine.ErrNotFound) {
		t.Fatalf("删除后 GetProfile(prof-unused) 期望 ErrNotFound，实际=%v", err)
	}
}

func mustParseProfID(t *testing.T, raw string) inventory.ProfileID {
	t.Helper()
	id, err := inventory.ParseProfileID(raw)
	if err != nil {
		t.Fatalf("ParseProfileID(%q): %v", raw, err)
	}
	return id
}
