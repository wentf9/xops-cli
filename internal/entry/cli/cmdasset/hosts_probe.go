package cmdasset

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetfmt"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetresolve"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type hostProbeClient interface {
	ProbeShell(ctx context.Context, req engine.ProbeShellRequest) (engine.ShellProbeResult, error)
	ProbePrivilegeMethod(ctx context.Context, req engine.ProbeShellRequest) (engine.PrivilegeMethod, error)
}

type nodeUpdateClient interface {
	UpdateNode(ctx context.Context, req engine.NodeMutationRequest) (engine.MutationResult, error)
}

var (
	_ hostProbeClient  = (*engine.SessionFacade)(nil)
	_ nodeUpdateClient = (*engine.InventoryFacade)(nil)
)

const maxHostsProbeConcurrency = 32

func runHostsProbe(ctx context.Context, rt *clikit.Runtime, args []string) int {
	spec := assetfmt.HostsLeafSpec("probe")
	f, err := assetfmt.ParseHostsProbeFlags(args)
	lr := assetfmt.FinishLeafParse(rt, spec, args, f.Common, err, helpOf(i18n.KeyCLIHelpHostsProbe))
	if lr.Handled {
		return lr.ExitCode
	}
	rt, jsonOut := lr.RT, lr.JSONOut
	initOpts := rt.EffectiveInitOptionsFromCommon(f.Common)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(clients clikit.EngineClients) int {
		probeClient, err := clikit.RequireCap[hostProbeClient](clients.Session, "HostProbeClient")
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		targets, err := assetfmt.ResolveHostsProbeTargets(ctx, clients, f)
		if err != nil {
			code := clikit.ExitGeneral
			if errors.Is(err, clikit.ErrUsage) || errors.Is(err, engine.ErrInvalidRequest) {
				code = clikit.ExitUsage
			}
			return rt.Fail(code, jsonOut, err)
		}
		startAll := time.Now()
		results := executeHostsProbe(ctx, probeClient, targets, f)
		if f.Save {
			applyHostsProbeSave(ctx, clients, results, f.CLIOpts, f.Privilege)
		}
		return assetfmt.RenderHostProbeReport(rt, summarizeProbeResults(results, time.Since(startAll), f.Privilege, f.Save), jsonOut)
	})
}

type probeRunResult struct {
	view  assetfmt.HostProbeItemView
	shell engine.ShellProbeResult
	priv  engine.PrivilegeMethod
}

func executeHostsProbe(ctx context.Context, client hostProbeClient, targets []assetfmt.ProbeTarget, f assetfmt.HostsProbeFlags) []probeRunResult {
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
					results[idx] = failedProbeResult(target, 0, runCtx.Err())
					return nil
				}
				defer func() { <-sem }()
				results[idx] = probeSingleTarget(runCtx, client, target, f)
				return nil
			}); err != nil {
				results[idx] = failedProbeResult(target, 0, err)
			}
		}
		return nil
	})
	return results
}

func probeSingleTarget(ctx context.Context, client hostProbeClient, target assetfmt.ProbeTarget, f assetfmt.HostsProbeFlags) probeRunResult {
	started := time.Now()
	req := engine.ProbeShellRequest{
		RemoteCall: engine.RemoteCall{
			TargetInput: engine.TargetInput{
				TargetSpec:      target.Spec,
				CLIOptions:      f.CLIOpts,
				AllowDNSResolve: true,
				AllowAdHocRules: true,
			},
		},
		Timeout: f.Timeout,
	}
	shellRes, err := client.ProbeShell(ctx, req)
	if err != nil {
		return failedProbeResult(target, time.Since(started), err)
	}
	out := probeRunResult{
		shell: shellRes,
		view: assetfmt.HostProbeItemView{
			Target:        target.Spec,
			DisplayTarget: target.Display,
			OK:            true,
			Dialect:       shellRes.Dialect().String(),
			Interpreter:   shellRes.Interpreter().String(),
			OSFamily:      shellRes.OSFamily(),
			ProbeStage:    shellRes.ProbeStage(),
		},
	}
	if f.Privilege {
		method, pErr := client.ProbePrivilegeMethod(ctx, req)
		if pErr != nil {
			out.view.OK = false
			out.view.Duration = time.Since(started)
			out.view.SetCause(pErr)
			return out
		}
		out.priv = method
		out.view.PrivilegeMethod = method.String()
	}
	out.view.Duration = time.Since(started)
	return out
}

func failedProbeResult(target assetfmt.ProbeTarget, elapsed time.Duration, err error) probeRunResult {
	v := assetfmt.HostProbeItemView{Target: target.Spec, DisplayTarget: target.Display, OK: false, Duration: elapsed}
	v.SetCause(err)
	return probeRunResult{view: v}
}

func applyHostsProbeSave(ctx context.Context, clients clikit.EngineClients, results []probeRunResult, cliOpts option.OptionLayer, savePriv bool) {
	readClient, err := clikit.RequireCap[assetresolve.InventoryReadClient](clients.Inventory, "InventoryReadClient")
	var nodeClient nodeUpdateClient
	if err == nil {
		nodeClient, err = clikit.RequireCap[nodeUpdateClient](clients.Inventory, "NodeMutationClient")
	}
	var resolver targetResolverClient
	if err == nil {
		resolver, err = clikit.RequireCap[targetResolverClient](clients.Session, "TargetResolverClient")
	}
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
		saveOneProbedNode(ctx, readClient, nodeClient, resolver, &results[i], cliOpts, savePriv)
	}
}

func saveOneProbedNode(
	ctx context.Context,
	readClient assetresolve.InventoryReadClient,
	nodeClient nodeUpdateClient,
	resolver targetResolverClient,
	item *probeRunResult,
	cliOpts option.OptionLayer,
	savePriv bool,
) {
	nodeID, resolved, err := resolveProbedManagedNodeID(ctx, resolver, item.view.Target, cliOpts)
	if err != nil || !nodeID.IsValid() || !resolved.IsValid() {
		return
	}
	existing, rev, err := readClient.GetNode(ctx, nodeID, engine.InventoryQueryRequest{})
	if err != nil || !assetfmt.IsPersistedManagedOrigin(existing.Origin().Kind()) {
		return
	}
	needsPrivGraph := savePriv && existing.Privilege().IsNone() && len(existing.Profiles()) > 0
	needGraph := existing.IdentityRef().IsNone() || needsPrivGraph
	h, id, graphOpt, err := resolveProbedNodeContext(ctx, readClient, existing, needGraph)
	if err != nil {
		if needsPrivGraph {
			item.view.OK = false
			item.view.SetCause(err)
		}
		return
	}
	if !assetfmt.ProbeSaveScopeMatches(resolved, h, id, cliOpts) {
		return
	}
	updated, err := buildProbedUpdatedNode(existing, graphOpt, item.shell.LaunchProfile(), item.priv, savePriv)
	if err != nil {
		item.view.OK = false
		item.view.SetCause(err)
		return
	}
	mut, err := nodeClient.UpdateNode(ctx, engine.NodeMutationRequest{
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
	invClient assetresolve.InventoryReadClient,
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

func resolveProbedManagedNodeID(ctx context.Context, resolver targetResolverClient, rawTarget string, cliOpts option.OptionLayer) (z inventory.NodeID, zr engine.ResolvedTarget, err error) {
	resolved, rErr := resolver.ResolveTarget(ctx, engine.ResolveTargetRequest{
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
		return algebraic.None[inventory.PrivilegePolicy](), nil
	}
	if ref, hasProfRef := inheritedProf.PrivilegePasswordRef().Get(); hasProfRef && existing.PrivilegePasswordRef().IsNone() {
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

func summarizeProbeResults(results []probeRunResult, totalElapsed time.Duration, showPriv, showSaved bool) assetfmt.HostProbeReportView {
	view := assetfmt.HostProbeReportView{
		Total:         len(results),
		Results:       make([]assetfmt.HostProbeItemView, 0, len(results)),
		TotalDuration: totalElapsed,
		ShowPrivilege: showPriv,
		ShowSaved:     showSaved,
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
