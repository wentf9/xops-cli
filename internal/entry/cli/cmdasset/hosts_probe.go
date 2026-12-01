package cmdasset

import (
	"context"
	"io"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/playbook"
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
	initOpts := rt.EffectiveInitOptions(f.Common.ConfigFile, f.Common.Policy)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(runner clikit.SessionRunner) int {
		probeClient, err := assetfmt.RequireHostProbeClient(runner)
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		targets, err := resolveHostsProbeTargets(ctx, runner, f)
		if err != nil {
			return rt.Fail(clikit.ExitUsage, jsonOut, err)
		}
		results := executeHostsProbe(ctx, probeClient, targets, f)
		if f.Save {
			applyHostsProbeSave(ctx, runner, results, f.Privilege)
		}
		return assetfmt.RenderHostProbeReport(rt, summarizeProbeResults(results), jsonOut)
	})
}

type probeRunResult struct {
	view  assetfmt.HostProbeItemView
	shell engine.ShellProbeResult
	priv  engine.PrivilegeMethod
}

func resolveHostsProbeTargets(ctx context.Context, runner clikit.SessionRunner, f assetfmt.HostsProbeFlags) ([]string, error) {
	if !f.HasBatchSelector() {
		return []string{f.Pos[0]}, nil
	}
	invClient, err := assetfmt.RequireInventoryClient(runner)
	if err != nil {
		return nil, err
	}
	sel, err := playbook.NewTargetSelector(playbook.TargetSelectorSpec{
		All:          f.AllNodes,
		Nodes:        f.NodeIDs,
		Tags:         f.Tags,
		ExcludeNodes: f.ExcludeNodes,
		ExcludeTags:  f.ExcludeTags,
	})
	if err != nil {
		return nil, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIExecSelectorInvalid)
	}
	nodes, _, err := invClient.ListNodes(ctx, engine.InventoryQueryRequest{})
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(nodes))
	for _, n := range nodes {
		if sel.Matches(n.ID(), n.Tags()) {
			out = append(out, n.ID().String())
		}
	}
	if len(out) == 0 {
		return nil, i18n.EF(clikit.ErrUsage, i18n.KeyCLIExecSelectorInvalid)
	}
	return out, nil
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
				TargetSpec:          target,
				CLIOptions:          f.CLIOpts,
				AllowDNSResolve:     true,
				AllowFullAdHocTier4: true,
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

func applyHostsProbeSave(ctx context.Context, runner clikit.SessionRunner, results []probeRunResult, savePriv bool) {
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
		saveOneProbedNode(ctx, invClient, &results[i], savePriv)
	}
}

func saveOneProbedNode(ctx context.Context, invClient clikit.InventoryClient, item *probeRunResult, savePriv bool) {
	nodeID, err := inventory.ParseNodeID(item.view.Target)
	if err != nil {
		return // 非托管 AdHoc 目标跳过落盘，保留探测结果
	}
	existing, rev, err := invClient.GetNode(ctx, nodeID, engine.InventoryQueryRequest{})
	if err != nil {
		return // 未托管节点不自动建档（仅托管节点 CAS 写回）
	}
	if existing.Origin().Kind() != option.OriginManaged {
		return
	}
	privOpt := mergeProbedPrivilege(existing.Privilege(), item.priv, savePriv)
	updated, err := inventory.NewNode(inventory.NodeSpec{
		ID:                   existing.ID(),
		HostRef:              existing.HostRef(),
		IdentityRef:          existing.IdentityRef(),
		Aliases:              existing.Aliases(),
		Tags:                 existing.Tags(),
		Proxy:                existing.Proxy(),
		Execution:            algebraic.Some(item.shell.LaunchProfile()),
		Options:              existing.Options(),
		Privilege:            privOpt,
		PrivilegePasswordRef: existing.PrivilegePasswordRef(),
		Origin:               existing.Origin(),
		Description:          existing.Description(),
	})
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

func mergeProbedPrivilege(
	existing algebraic.Option[inventory.PrivilegePolicy],
	probed engine.PrivilegeMethod,
	savePriv bool,
) algebraic.Option[inventory.PrivilegePolicy] {
	if !savePriv || !probed.IsValid() {
		return existing
	}
	kind := assetfmt.PrivilegeMethodToPolicyKind(probed)
	if !kind.IsValid() {
		return existing
	}
	nonInteract := false
	var pattern algebraic.Option[string]
	if cur, ok := existing.Get(); ok && cur.IsValid() {
		nonInteract = cur.NonInteractive()
		pattern = cur.PromptPattern()
	}
	if pol, err := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{
		Method:         kind,
		NonInteractive: nonInteract,
		PromptPattern:  pattern,
	}); err == nil {
		return algebraic.Some(pol)
	}
	return existing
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
