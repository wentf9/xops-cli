package cmdasset

import (
	"context"
	"errors"
	"io"
	"slices"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetfmt"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const maxHostsProbeConcurrency = 32

// runHostsProbe 执行 `xops hosts probe [target] [--all|--nodes|--tags] [--exclude-*] [--privilege] [--save] [--concurrency N] [--json]`：
// 默认只读调用 Engine.ProbeShell（及可选 ProbePrivilegeMethod），仅在显式指定 `--save` 时对受管节点 CAS 写回探测元数据。
func runHostsProbe(ctx context.Context, rt *clikit.Runtime, args []string) int {
	f, err := assetfmt.ParseHostsProbeFlags(args)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSON(clikit.HasJSONFlagForCommand("hosts:probe", args)), err)
	}
	if f.Common.ShowHelp {
		_, _ = io.WriteString(rt.Stdout, HostsHelpText(rt.Loc()))
		return clikit.ExitOK
	}
	jsonOut := rt.EffectiveJSON(f.Common.JSON)
	initOpts := rt.EffectiveInitOptionsFromCommon(f.Common)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(runner clikit.SessionRunner) int {
		probeClient, err := assetfmt.RequireHostProbeClient(runner)
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		targets, err := assetfmt.ResolveHostsProbeTargets(ctx, runner, f)
		if err != nil {
			code := clikit.ExitGeneral
			if errors.Is(err, clikit.ErrUsage) || errors.Is(err, engine.ErrInvalidRequest) {
				code = clikit.ExitUsage
			}
			return rt.Fail(code, jsonOut, err)
		}
		results := executeHostsProbe(ctx, probeClient, targets, f)
		if f.Save {
			applyHostsProbeSave(ctx, runner, results, f.CLIOpts, f.Privilege)
		}
		return assetfmt.RenderHostProbeReport(rt, summarizeProbeResults(results), jsonOut)
	})
}

type probeRunResult struct {
	view  assetfmt.HostProbeItemView
	shell engine.ShellProbeResult
	priv  engine.PrivilegeMethod
}

func executeHostsProbe(ctx context.Context, client clikit.HostProbeClient, targets []string, f assetfmt.HostsProbeFlags) []probeRunResult {
	results := make([]probeRunResult, len(targets))
	if len(targets) == 1 {
		results[0] = probeSingleTarget(ctx, client, targets[0], f)
		return results
	}
	concLimit := min(max(f.Concurrency, 1), maxHostsProbeConcurrency)
	sem := make(chan struct{}, concLimit)
	_ = conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		for idx, target := range targets {
			if err := n.Go(func(runCtx context.Context) error {
				select {
				case sem <- struct{}{}:
				case <-runCtx.Done():
					results[idx] = failedProbeResult(target, runCtx.Err())
					return nil
				}
				defer func() { <-sem }()
				results[idx] = probeSingleTarget(runCtx, client, target, f)
				return nil
			}); err != nil {
				results[idx] = failedProbeResult(target, err)
			}
		}
		return nil
	})
	return results
}

func probeSingleTarget(ctx context.Context, client clikit.HostProbeClient, target string, f assetfmt.HostsProbeFlags) probeRunResult {
	req := engine.ProbeShellRequest{
		RemoteCall: engine.RemoteCall{
			TargetInput: engine.TargetInput{
				TargetSpec:      target,
				CLIOptions:      f.CLIOpts,
				AllowDNSResolve: true,
				AllowAdHocRules: true,
			},
		},
		Timeout: f.Timeout,
	}
	shellRes, err := client.ProbeShell(ctx, req)
	if err != nil {
		return failedProbeResult(target, err)
	}
	out := probeRunResult{
		shell: shellRes,
		view: assetfmt.HostProbeItemView{
			Target:      target,
			OK:          true,
			Dialect:     shellRes.Dialect().String(),
			Interpreter: shellRes.Interpreter().String(),
			OSFamily:    shellRes.OSFamily(),
			ProbeStage:  shellRes.ProbeStage(),
		},
	}
	if f.Privilege {
		method, pErr := client.ProbePrivilegeMethod(ctx, req)
		if pErr != nil {
			out.view.OK = false
			out.view.SetCause(pErr)
			return out
		}
		out.priv = method
		out.view.PrivilegeMethod = method.String()
	}
	return out
}

func failedProbeResult(target string, err error) probeRunResult {
	v := assetfmt.HostProbeItemView{Target: target, OK: false}
	v.SetCause(err)
	return probeRunResult{view: v}
}

func applyHostsProbeSave(ctx context.Context, runner clikit.SessionRunner, results []probeRunResult, cliOpts option.OptionLayer, savePriv bool) {
	invClient, err := assetfmt.RequireInventoryClient(runner)
	if err != nil {
		for i := range results {
			if results[i].view.OK {
				results[i].view.OK = false
				results[i].view.SetCause(err)
			}
		}
		return
	}
	for i := range results {
		if !results[i].view.OK || !results[i].shell.IsValid() {
			continue
		}
		saveOneProbedNode(ctx, invClient, &results[i], cliOpts, savePriv)
	}
}

func saveOneProbedNode(ctx context.Context, invClient clikit.InventoryClient, item *probeRunResult, cliOpts option.OptionLayer, savePriv bool) {
	nodeID, resolved, err := resolveProbedManagedNodeID(ctx, invClient, item.view.Target, cliOpts)
	if err != nil || !nodeID.IsValid() || !resolved.IsValid() {
		return // 非托管 AdHoc 目标或解析失败时严格失败关闭跳过落盘，绝不绕过 INV-E2 校验
	}
	existing, rev, err := invClient.GetNode(ctx, nodeID, engine.InventoryQueryRequest{})
	if err != nil || !assetfmt.IsPersistedManagedOrigin(existing.Origin().Kind()) {
		return // 未托管节点不自动建档（仅持久化托管节点 CAS 写回）
	}
	needsPrivGraph := savePriv && existing.Privilege().IsNone() && len(existing.Profiles()) > 0
	needGraph := existing.IdentityRef().IsNone() || needsPrivGraph
	h, id, graphOpt, err := resolveProbedNodeContext(ctx, invClient, existing, needGraph)
	if err != nil {
		if needsPrivGraph {
			item.view.OK = false
			item.view.SetCause(err)
		}
		return
	}
	if !assetfmt.ProbeSaveScopeMatches(resolved, h, id, cliOpts) {
		return // INV-E2：CLI 重定向探测他机/他用户/代理时严禁覆写原托管节点持久化元数据
	}
	updated, err := buildProbedUpdatedNode(existing, graphOpt, item.shell.LaunchProfile(), item.priv, savePriv)
	if err != nil {
		item.view.OK = false
		item.view.SetCause(err)
		return
	}
	mut, err := invClient.UpdateNode(ctx, engine.NodeMutationRequest{
		Node:             updated,
		ExpectedRevision: algebraic.Some(rev),
		ScopeSummary:     "hosts probe save " + existing.ID().String(),
	})
	if err != nil {
		item.view.OK = false
		item.view.SetCause(err)
		return
	}
	item.view.Saved = true
	item.view.NewRevision = algebraic.Some(mut.Revision())
}

func buildProbedUpdatedNode(
	existing inventory.Node,
	graphOpt algebraic.Option[inventory.Graph],
	launchProfile execution.LaunchProfile,
	probedPriv engine.PrivilegeMethod,
	savePriv bool,
) (zero inventory.Node, err error) {
	privOpt, err := mergeProbedPrivilege(existing, graphOpt, probedPriv, savePriv)
	if err != nil {
		return zero, err
	}
	return inventory.NewNode(inventory.NodeSpec{
		ID:                   existing.ID(),
		HostRef:              existing.HostRef(),
		IdentityRef:          existing.IdentityRef(),
		Profiles:             existing.Profiles(),
		Aliases:              existing.Aliases(),
		Tags:                 existing.Tags(),
		Proxy:                existing.Proxy(),
		Execution:            algebraic.Some(launchProfile),
		Options:              existing.Options(),
		Privilege:            privOpt,
		PrivilegePasswordRef: existing.PrivilegePasswordRef(),
		Origin:               existing.Origin(),
		SyncSource:           existing.SyncSource(),
		Description:          existing.Description(),
	})
}

func resolveProbedNodeContext(
	ctx context.Context,
	invClient clikit.InventoryClient,
	existing inventory.Node,
	needGraph bool,
) (h inventory.Host, id inventory.Identity, graphOpt algebraic.Option[inventory.Graph], err error) {
	if !needGraph {
		directID, _ := existing.IdentityRef().Get()
		if h, _, err = invClient.GetHost(ctx, existing.HostRef(), engine.InventoryQueryRequest{}); err != nil {
			return h, id, graphOpt, err
		}
		id, _, err = invClient.GetIdentity(ctx, directID, engine.InventoryQueryRequest{})
		return h, id, graphOpt, err
	}
	snap, err := invClient.GetInventorySnapshot(ctx, engine.InventoryQueryRequest{})
	if err != nil {
		return h, id, graphOpt, err
	}
	if !snap.IsValid() {
		return h, id, graphOpt, engine.ErrNotFound
	}
	g := snap.Graph()
	var ok bool
	h, id, ok = resolveProbedNodeHostAndIdentityFromGraph(g, existing)
	if !ok {
		return h, id, graphOpt, engine.ErrNotFound
	}
	return h, id, algebraic.Some(g), nil
}

func resolveProbedNodeHostAndIdentityFromGraph(g inventory.Graph, existing inventory.Node) (h inventory.Host, id inventory.Identity, ok bool) {
	effID, hasEff := g.EffectiveNodeIdentity(existing)
	if !hasEff {
		return h, id, false
	}
	var foundHost bool
	if h, foundHost = g.LookupHost(existing.HostRef().String()); !foundHost {
		return h, id, false
	}
	idents := g.Identities()
	idx := slices.IndexFunc(idents, func(item inventory.Identity) bool { return item.ID().Equal(effID) })
	if idx < 0 {
		return h, id, false
	}
	return h, idents[idx], true
}

func resolveProbedManagedNodeID(ctx context.Context, invClient clikit.InventoryClient, rawTarget string, cliOpts option.OptionLayer) (z inventory.NodeID, zr engine.ResolvedTarget, err error) {
	resolved, rErr := invClient.ResolveTarget(ctx, engine.ResolveTargetRequest{
		Target:          rawTarget,
		CLIOptions:      cliOpts,
		AllowDNSResolve: true,
		AllowAdHocRules: true,
	})
	if rErr != nil || !resolved.IsValid() || !assetfmt.IsPersistedManagedOrigin(resolved.OriginKind()) {
		return z, zr, rErr
	}
	nid, pErr := inventory.ParseNodeID(resolved.NodeID())
	return nid, resolved, pErr
}

// findInheritedPrivilegeProfile 按 existing.Profiles() 声明顺序查找首个声明 Privilege 的复用模板，
// 与 domain/inventory.Graph.EffectiveNodePrivilege 保持 100% 同源。
func findInheritedPrivilegeProfile(g inventory.Graph, existing inventory.Node) (zero inventory.Profile, found bool) {
	if !g.IsValid() || !existing.IsValid() {
		return zero, false
	}
	for _, pid := range existing.Profiles() {
		p, ok := g.LookupProfile(pid)
		if !ok {
			return zero, false
		}
		if p.Privilege().IsSome() {
			return p, true
		}
	}
	return zero, false
}

func mergeProbedPrivilege(
	existing inventory.Node,
	graphOpt algebraic.Option[inventory.Graph],
	probed engine.PrivilegeMethod,
	savePriv bool,
) (algebraic.Option[inventory.PrivilegePolicy], error) {
	if !savePriv || !probed.IsValid() {
		return existing.Privilege(), nil
	}
	kind := assetfmt.PrivilegeMethodToPolicyKind(probed)
	if !kind.IsValid() {
		return existing.Privilege(), nil
	}
	if cur, ok := existing.Privilege().Get(); ok && cur.IsValid() {
		return mergeExistingNodePrivilege(cur, kind)
	}
	return mergeInheritedNodePrivilege(existing, graphOpt, kind)
}

// mergeExistingNodePrivilege 处理 R-M7 Case 1：节点自有声明 Privilege 时更新方法、保留 NonInteractive，
// 且仅当方法不变且允许自定义提示正则（su/doas）时保留 PromptPattern，零吞错。
func mergeExistingNodePrivilege(cur inventory.PrivilegePolicy, kind inventory.PrivilegePolicyKind) (algebraic.Option[inventory.PrivilegePolicy], error) {
	var pattern algebraic.Option[string]
	if cur.Method() == kind && kind.AllowsPromptPattern() {
		pattern = cur.PromptPattern()
	}
	pol, err := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{
		Method:         kind,
		NonInteractive: cur.NonInteractive(),
		PromptPattern:  pattern,
	})
	if err != nil {
		return algebraic.None[inventory.PrivilegePolicy](), err
	}
	return algebraic.Some(pol), nil
}

// mergeInheritedNodePrivilege 处理 R-M7 Case 2 / 3A / 3B（严格对齐 ADR-021 R-M1 成对原子提权语义）。
func mergeInheritedNodePrivilege(
	existing inventory.Node,
	graphOpt algebraic.Option[inventory.Graph],
	kind inventory.PrivilegePolicyKind,
) (algebraic.Option[inventory.PrivilegePolicy], error) {
	if len(existing.Profiles()) > 0 {
		g, hasGraph := graphOpt.Get()
		if !hasGraph || !g.IsValid() {
			return algebraic.None[inventory.PrivilegePolicy](), domi18n.EF(engine.ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "inventory_graph"))
		}
		if inheritedProf, hasInherited := findInheritedPrivilegeProfile(g, existing); hasInherited {
			return resolveInheritedPrivilegeConflict(existing, inheritedProf, kind)
		}
	}
	pol, err := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: kind})
	if err != nil {
		return algebraic.None[inventory.PrivilegePolicy](), err
	}
	return algebraic.Some(pol), nil
}

func resolveInheritedPrivilegeConflict(
	existing inventory.Node,
	inheritedProf inventory.Profile,
	kind inventory.PrivilegePolicyKind,
) (algebraic.Option[inventory.PrivilegePolicy], error) {
	inheritedPriv, _ := inheritedProf.Privilege().Get()
	if inheritedPriv.Method() == kind {
		// Case 3A：探测方式与模板继承方式一致，保持 Node.Privilege == None 以完整保留模板提权与 PrivilegePasswordRef。
		return algebraic.None[inventory.PrivilegePolicy](), nil
	}
	if ref, hasProfRef := inheritedProf.PrivilegePasswordRef().Get(); hasProfRef && existing.PrivilegePasswordRef().IsNone() {
		// Case 3B 冲突分支：严禁静默切断模板 PrivilegePasswordRef，亦严禁跨工具盲拷贝，严格失败关闭。
		return algebraic.None[inventory.PrivilegePolicy](), i18n.EF(
			engine.ErrInvalidRequest,
			i18n.KeyCLIHostsProbeSavePrivProfileConflict,
			i18n.BoundStr("probed", kind.String()),
			i18n.BoundStr("node", existing.ID().String()),
			i18n.BoundStr("profile", inheritedProf.ID().String()),
			i18n.BoundStr("inherited", inheritedPriv.Method().String()),
			i18n.BoundStr("ref", ref.String()),
		)
	}
	pol, err := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: kind})
	if err != nil {
		return algebraic.None[inventory.PrivilegePolicy](), err
	}
	return algebraic.Some(pol), nil
}

func summarizeProbeResults(results []probeRunResult) assetfmt.HostProbeReportView {
	view := assetfmt.HostProbeReportView{
		Total:   len(results),
		Results: make([]assetfmt.HostProbeItemView, 0, len(results)),
	}
	for _, r := range results {
		view.Results = append(view.Results, r.view)
		if r.view.OK {
			view.Succeeded++
		} else {
			view.Failed++
		}
		if r.view.Saved {
			view.Saved++
		}
	}
	view.OK = view.Failed == 0
	return view
}
