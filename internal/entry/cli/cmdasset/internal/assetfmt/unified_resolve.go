package assetfmt

import (
	"context"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domdns "github.com/wentf9/xops-cli/core/domain/dns"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetresolve"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// FormatResolutionTraceLine 将三级解析溯源轨迹格式化为紧凑人类可读诊断行（零敏感字段）。
func FormatResolutionTraceLine(tr domdns.ResolutionTrace) string {
	if !tr.IsValid() {
		return ""
	}
	v := tr.ToView()
	if len(v.Steps) == 0 && v.ProbeError == "" {
		return ""
	}
	parts := make([]string, 0, len(v.Steps)+1)
	for _, st := range v.Steps {
		parts = append(parts, formatTraceStepSummary(st))
	}
	if v.ProbeError != "" {
		parts = append(parts, "probe_error="+v.ProbeError)
	}
	return "  trace: " + strings.Join(parts, " -> ")
}

func formatTraceStepSummary(st domdns.TraceStepView) string {
	seg := st.Tier + ":" + st.MatchKind
	if st.Resolved != "" {
		seg += "(" + st.Resolved + ")"
	}
	if st.Server != "" {
		seg += "@" + st.Server
	}
	if len(st.Addrs) > 0 {
		seg += "[" + strings.Join(st.Addrs, ",") + "]"
	}
	return seg
}

// FilterNodesByEffectiveTag 按节点生效标签集合（g 有效时经 g.EffectiveNodeTags 含 Node.Tags ∪ Union(Profiles[i].Tags) ∪ Host.Tags；
// 无完整图回退 Node.Tags ∪ Host.Tags）过滤节点列表；filterTag 为空时原样返回。
func FilterNodesByEffectiveTag(g inventory.Graph, nodes []inventory.Node, hosts []inventory.Host, filterTag string) []inventory.Node {
	if filterTag == "" {
		return nodes
	}
	if g.IsValid() {
		out := make([]inventory.Node, 0, len(nodes))
		for _, n := range nodes {
			if hasExactTag(g.EffectiveNodeTags(n), filterTag) {
				out = append(out, n)
			}
		}
		return out
	}
	hostTagHit := make(map[string]bool, len(hosts))
	for _, h := range hosts {
		if hasExactTag(h.Tags(), filterTag) {
			hostTagHit[h.ID().String()] = true
		}
	}
	out := make([]inventory.Node, 0, len(nodes))
	for _, n := range nodes {
		if hasExactTag(n.Tags(), filterTag) || hostTagHit[n.HostRef().String()] {
			out = append(out, n)
		}
	}
	return out
}

// FilterProfilesByTag 按精确标签过滤复用模板列表；filterTag 为空时原样返回。
func FilterProfilesByTag(profiles []inventory.Profile, filterTag string) []inventory.Profile {
	return filterTaggedSlice(profiles, filterTag, func(p inventory.Profile) []inventory.Tag { return p.Tags() })
}

// FilterHostsByTag 按精确标签过滤主机列表；filterTag 为空时原样返回。
func FilterHostsByTag(hosts []inventory.Host, filterTag string) []inventory.Host {
	return filterTaggedSlice(hosts, filterTag, func(h inventory.Host) []inventory.Tag { return h.Tags() })
}

// FilterIdentitiesByTag 按精确标签过滤身份列表；filterTag 为空时原样返回。
func FilterIdentitiesByTag(idents []inventory.Identity, filterTag string) []inventory.Identity {
	return filterTaggedSlice(idents, filterTag, func(id inventory.Identity) []inventory.Tag { return id.Tags() })
}

func filterTaggedSlice[T any](items []T, filterTag string, tagsOf func(T) []inventory.Tag) []T {
	if filterTag == "" {
		return items
	}
	out := make([]T, 0, len(items))
	for _, item := range items {
		if hasExactTag(tagsOf(item), filterTag) {
			out = append(out, item)
		}
	}
	return out
}

func hasExactTag(tags []inventory.Tag, want string) bool {
	return slices.ContainsFunc(tags, func(t inventory.Tag) bool { return t.String() == want })
}

// RenderFilteredAllAssetsList 输出 `hosts list --kind all [--tag <tag>]` 资产快照（支持按 tag 联动过滤 Host/Identity/Profile/Node）。
func RenderFilteredAllAssetsList(rt *clikit.Runtime, snap engine.InventorySnapshot, filterTag string, jsonOut bool) int {
	if filterTag == "" {
		return RenderAllAssetsList(rt, snap, jsonOut)
	}
	g := snap.Graph()
	allHosts := g.Hosts()
	hosts := FilterHostsByTag(allHosts, filterTag)
	idents := FilterIdentitiesByTag(g.Identities(), filterTag)
	profiles := FilterProfilesByTag(g.Profiles(), filterTag)
	nodes := FilterNodesByEffectiveTag(g, g.Nodes(), allHosts, filterTag)
	return renderAllAssetsView(rt, snap.Revision(), hosts, idents, profiles, nodes, g.DefaultIdentity(), jsonOut)
}

func formatOptionalNodeIdentity(loc *i18n.Localizer, opt algebraic.Option[inventory.IdentityID]) string {
	if id, ok := opt.Get(); ok {
		return id.String()
	}
	return clikit.EnsureLocalizer(loc).T(i18n.KeyCLIHostsIdentityInherited)
}

func formatNodeProfilesSuffix(n inventory.Node) string {
	profs := n.Profiles()
	if len(profs) == 0 {
		return ""
	}
	parts := make([]string, len(profs))
	for i, p := range profs {
		parts[i] = p.String()
	}
	return " profiles=" + strings.Join(parts, ",")
}

func formatDefaultIdentityValue(opt algebraic.Option[inventory.IdentityID]) string {
	if id, ok := opt.Get(); ok {
		return id.String()
	}
	return "none"
}

func writeSyncSourceLine(loc *i18n.Localizer, w io.Writer, opt algebraic.Option[inventory.SyncSource]) {
	ss, ok := opt.Get()
	if !ok || !ss.IsValid() {
		return
	}
	_, _ = fmt.Fprintln(w, clikit.EnsureLocalizer(loc).T(
		i18n.KeyCLIHostsSyncSourceLine,
		i18n.BoundStr("format", ss.Format()),
		i18n.BoundStr("source_key", ss.SourceKey()),
		i18n.BoundStr("external_id", ss.ExternalID()),
	))
}

// ResolveCLIDeleteAssetID 在 `hosts delete-node/delete-host` 中将别名归一为规范资产 ID，保持最小测试桩兼容。
func ResolveCLIDeleteAssetID(ctx context.Context, runner clikit.SessionRunner, kind string, req engine.DeleteAssetRequest) (engine.DeleteAssetRequest, error) {
	assetKind := deleteKindToAssetKind(kind)
	if !assetKind.IsValid() {
		return req, nil
	}
	if urc, ok := runner.(clikit.UnifiedResolverClient); ok {
		resolved, _, err := urc.ResolveAssetRef(ctx, assetKind, req.ID, engine.InventoryQueryRequest{})
		if err != nil {
			return req, err
		}
		if resolved.IsValid() && resolved.CanonicalID() != "" {
			req.ID = resolved.CanonicalID()
		}
		return req, nil
	}
	mgr, ok := runner.(clikit.InventoryNodeManageClient)
	if !ok {
		return req, nil
	}
	return resolveDeleteViaLegacyMgr(ctx, mgr, assetKind, req)
}

func resolveDeleteViaLegacyMgr(ctx context.Context, mgr clikit.InventoryNodeManageClient, assetKind engine.AssetKind, req engine.DeleteAssetRequest) (engine.DeleteAssetRequest, error) {
	switch assetKind {
	case engine.AssetKindNode:
		n, _, err := mgr.LookupNode(ctx, req.ID, engine.InventoryQueryRequest{})
		if err != nil {
			return req, err
		}
		if n.IsValid() {
			req.ID = n.ID().String()
		}
	case engine.AssetKindHost:
		h, _, err := mgr.LookupHost(ctx, req.ID, engine.InventoryQueryRequest{})
		if err != nil {
			return req, err
		}
		if h.IsValid() {
			req.ID = h.ID().String()
		}
	}
	return req, nil
}

func deleteKindToAssetKind(kind string) engine.AssetKind {
	switch kind {
	case "node":
		return engine.AssetKindNode
	case "host":
		return engine.AssetKindHost
	case "identity":
		return engine.AssetKindIdentity
	case "profile":
		return engine.AssetKindProfile
	default:
		return engine.AssetKindInvalid
	}
}

// ResolveHostsProbeTargets 优先通过 UnifiedResolverClient.ResolveSelection 解析 `hosts probe` 批量目标集合
// （支持别名、Host 别名、Node.Tags ∪ Union(Profiles[i].Tags) ∪ Host.Tags 与零 DNS 排除），并保留对最小单测桩的回退路径。
func ResolveHostsProbeTargets(ctx context.Context, runner clikit.SessionRunner, f HostsProbeFlags) ([]string, error) {
	if !f.HasBatchSelector() {
		return []string{f.Pos[0]}, nil
	}
	if urc, ok := runner.(clikit.UnifiedResolverClient); ok {
		return resolveHostsProbeUnified(ctx, urc, f)
	}
	return resolveHostsProbeFallback(ctx, runner, f)
}

func resolveHostsProbeUnified(ctx context.Context, urc clikit.UnifiedResolverClient, f HostsProbeFlags) ([]string, error) {
	selRes, err := urc.ResolveSelection(ctx, engine.SelectionRequest{
		All:             f.AllNodes,
		Nodes:           f.Nodes,
		Tags:            f.Tags,
		ExcludeNodes:    f.ExcludeNodes,
		ExcludeTags:     f.ExcludeTags,
		CLIOptions:      f.CLIOpts,
		AllowDNSResolve: true,
		AllowAdHocRules: true,
	})
	if err != nil {
		return nil, err
	}
	items := selRes.Items()
	if len(items) == 0 {
		return nil, i18n.EF(clikit.ErrUsage, i18n.KeyCLIExecSelectorInvalid)
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		out = append(out, probeSpecFromSelectionItem(item))
	}
	return out, nil
}

func probeSpecFromSelectionItem(item engine.SelectionItem) string {
	raw := strings.TrimSpace(item.Summary.RawInput)
	if item.Summary.OriginKind.IsPersistedInventory() {
		if assetresolve.HasInlineTargetOverride(raw) {
			return raw
		}
		return item.NodeID.String()
	}
	if raw != "" {
		return raw
	}
	if label := strings.TrimSpace(item.Summary.NodeLabel); label != "" {
		return label
	}
	return item.NodeID.String()
}

func resolveHostsProbeFallback(ctx context.Context, runner clikit.SessionRunner, f HostsProbeFlags) ([]string, error) {
	invClient, err := RequireInventoryClient(runner)
	if err != nil {
		return nil, err
	}
	nodeIDs, err := parseProbeFallbackNodeIDs("--nodes", f.Nodes)
	if err != nil {
		return nil, err
	}
	excludeIDs, err := parseProbeFallbackNodeIDs("--exclude-nodes", f.ExcludeNodes)
	if err != nil {
		return nil, err
	}
	sel, err := playbook.NewTargetSelector(playbook.TargetSelectorSpec{
		All:          f.AllNodes,
		Nodes:        nodeIDs,
		Tags:         f.Tags,
		ExcludeNodes: excludeIDs,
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
		if sel.MatchesNode(n) {
			out = append(out, n.ID().String())
		}
	}
	if len(out) == 0 {
		return nil, i18n.EF(clikit.ErrUsage, i18n.KeyCLIExecSelectorInvalid)
	}
	return out, nil
}

func parseProbeFallbackNodeIDs(flag string, raw []string) ([]inventory.NodeID, error) {
	out := make([]inventory.NodeID, 0, len(raw))
	for _, item := range raw {
		id, err := inventory.ParseNodeID(item)
		if err != nil {
			return nil, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", flag), i18n.BoundStr("value", item))
		}
		out = append(out, id)
	}
	return out, nil
}
