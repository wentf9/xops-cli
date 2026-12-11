// Package tuiform 提供 TUI 工作台的资产行投影、筛选、口令掩码弹窗及节点表单状态机。
package tuiform

import (
	"cmp"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine"
)

type HostItem struct {
	NodeID                  string
	TargetSpec              string
	HostID                  string
	DirectIdentityID        algebraic.Option[string]
	EffectiveIdentityID     string
	Endpoint                string
	User                    string
	Origin                  string
	Profiles                []string
	Aliases                 []string
	Tags                    []string
	EffectiveTags           []string
	HostAliases             []string
	HostTags                []string
	SyncSourceLabel         string
	NodeSyncSource          algebraic.Option[inventory.SyncSource]
	HostSyncSource          algebraic.Option[inventory.SyncSource]
	IdentSyncSource         algebraic.Option[inventory.SyncSource]
	Description             string
	AuthMode                string
	KeyPath                 string
	PasswordRef             string
	PrivilegeMethod         string
	PrivilegeNonInteractive bool
	IsManagedNode           bool
	IsStandaloneHost        bool
}

func (h HostItem) IdentityInherited() bool {
	return h.DirectIdentityID.IsNone()
}

func (h HostItem) EffectiveTarget() string {
	if h.TargetSpec != "" {
		return h.TargetSpec
	}
	return h.NodeID
}

func (h HostItem) CanMutate() bool {
	if h.IsStandaloneHost {
		return false
	}
	return h.IsManagedNode || h.Origin == option.OriginManaged.String()
}

func (h HostItem) MatchesFilter(query string) bool {
	trimmed := strings.TrimSpace(query)
	if trimmed == "" {
		return true
	}
	q := strings.ToLower(trimmed)
	if containsAnyFold(q, h.NodeID, h.HostID, h.DirectIdentityID.OrElse(""), h.EffectiveIdentityID,
		h.Endpoint, h.User, h.Origin, h.SyncSourceLabel, h.Description) {
		return true
	}
	if containsFoldInSlice(h.Aliases, q) ||
		containsFoldInSlice(h.Tags, q) ||
		containsFoldInSlice(h.EffectiveTags, q) ||
		containsFoldInSlice(h.Profiles, q) ||
		containsFoldInSlice(h.HostAliases, q) ||
		containsFoldInSlice(h.HostTags, q) {
		return true
	}
	return endpointMatchesFilterQuery(h.Endpoint, trimmed)
}

func endpointMatchesFilterQuery(endpoint, query string) bool {
	ep, ok := parseEndpointOpt(endpoint).Get()
	if !ok {
		return false
	}
	if hp, hpOK := parseHostPortOpt(query).Get(); hpOK {
		return ep.HostPort().Equal(hp)
	}
	if ch, chOK := parseCanonicalHostOpt(query).Get(); chOK {
		return ep.Host().Equal(ch)
	}
	return false
}

func containsAnyFold(q string, fields ...string) bool {
	for _, s := range fields {
		if s != "" && strings.Contains(strings.ToLower(s), q) {
			return true
		}
	}
	return false
}

func containsFoldInSlice(items []string, q string) bool {
	for _, s := range items {
		if strings.Contains(strings.ToLower(s), q) {
			return true
		}
	}
	return false
}

func FormatSyncSource(opt algebraic.Option[inventory.SyncSource]) string {
	s, ok := opt.Get()
	if !ok || !s.IsValid() {
		return ""
	}
	base := s.Format() + ":" + s.SourceKey()
	if s.ExternalID() != "" {
		base += "#" + s.ExternalID()
	}
	if s.OriginFile() != "" && s.OriginFile() != s.SourceKey() {
		base += " (" + s.OriginFile() + ")"
	}
	return base
}

func BuildHostItems(snap engine.InventorySnapshot) []HostItem {
	if !snap.IsValid() {
		return nil
	}
	return BuildHostItemsFromGraph(snap.Graph())
}

func BuildHostItemsFromGraph(g inventory.Graph) []HostItem {
	if !g.IsValid() {
		return nil
	}
	return buildHostItemsCore(algebraic.Some(g), g.Hosts(), g.Identities(), g.Nodes())
}

func BuildHostItemsFromEntities(hosts []inventory.Host, idents []inventory.Identity, nodes []inventory.Node) []HostItem {
	return buildHostItemsCore(algebraic.None[inventory.Graph](), hosts, idents, nodes)
}

func buildHostItemsCore(
	gOpt algebraic.Option[inventory.Graph],
	hosts []inventory.Host,
	idents []inventory.Identity,
	nodes []inventory.Node,
) []HostItem {
	hostMap := make(map[string]inventory.Host, len(hosts))
	for _, h := range hosts {
		hostMap[h.ID().String()] = h
	}
	identMap := make(map[string]inventory.Identity, len(idents))
	for _, id := range idents {
		identMap[id.ID().String()] = id
	}
	items := make([]HostItem, 0, len(nodes)+len(hosts))
	referencedHosts := make(map[string]bool, len(nodes))
	for _, n := range nodes {
		referencedHosts[n.HostRef().String()] = true
		items = append(items, hostItemFromNode(gOpt, n, hostMap, identMap))
	}
	for _, h := range hosts {
		if referencedHosts[h.ID().String()] {
			continue
		}
		items = append(items, hostItemFromStandaloneHost(h))
	}
	slices.SortFunc(items, func(a, b HostItem) int {
		return cmp.Or(
			cmp.Compare(a.NodeID, b.NodeID),
			cmp.Compare(a.HostID, b.HostID),
			cmp.Compare(a.Endpoint, b.Endpoint),
		)
	})
	return items
}

func hostItemFromNode(
	gOpt algebraic.Option[inventory.Graph],
	n inventory.Node,
	hosts map[string]inventory.Host,
	idents map[string]inventory.Identity,
) HostItem {
	nodeID := n.ID().String()
	item := HostItem{
		NodeID:          nodeID,
		TargetSpec:      nodeID,
		HostID:          n.HostRef().String(),
		Origin:          n.OriginKind().String(),
		SyncSourceLabel: FormatSyncSource(n.SyncSource()),
		NodeSyncSource:  n.SyncSource(),
		Description:     n.Description(),
		IsManagedNode:   n.OriginKind().IsPersistedInventory(),
	}
	populateHostItemHostMeta(&item, hosts)
	populateHostItemIdentity(&item, gOpt, n, idents)
	populateHostItemNodeSlices(&item, gOpt, n)
	return item
}

func populateHostItemHostMeta(item *HostItem, hosts map[string]inventory.Host) {
	h, ok := hosts[item.HostID]
	if !ok {
		return
	}
	item.Endpoint = h.Endpoint().String()
	item.HostSyncSource = h.SyncSource()
	for _, a := range h.Aliases() {
		item.HostAliases = append(item.HostAliases, a.String())
	}
	for _, t := range h.Tags() {
		item.HostTags = append(item.HostTags, t.String())
	}
}

func populateHostItemIdentity(
	item *HostItem,
	gOpt algebraic.Option[inventory.Graph],
	n inventory.Node,
	idents map[string]inventory.Identity,
) {
	directID, hasDirect := n.IdentityRef().Get()
	if hasDirect {
		item.DirectIdentityID = algebraic.Some(directID.String())
	}
	effIDStr := item.DirectIdentityID.OrElse("")
	if g, ok := gOpt.Get(); ok && g.IsValid() {
		if effID, found := g.EffectiveNodeIdentity(n); found {
			effIDStr = effID.String()
		}
	}
	item.EffectiveIdentityID = effIDStr
	if id, ok := idents[effIDStr]; ok {
		item.User = id.User().String()
		if hasDirect {
			item.AuthMode, item.KeyPath, item.PasswordRef = extractAuthMeta(id.Auth())
			item.IdentSyncSource = id.SyncSource()
		}
	}
}

func populateHostItemNodeSlices(item *HostItem, gOpt algebraic.Option[inventory.Graph], n inventory.Node) {
	if priv, ok := n.Privilege().Get(); ok && priv.IsValid() {
		item.PrivilegeMethod = priv.Method().String()
		item.PrivilegeNonInteractive = priv.NonInteractive()
	}
	for _, p := range n.Profiles() {
		item.Profiles = append(item.Profiles, p.String())
	}
	for _, a := range n.Aliases() {
		item.Aliases = append(item.Aliases, a.String())
	}
	for _, t := range n.Tags() {
		item.Tags = append(item.Tags, t.String())
	}
	if g, ok := gOpt.Get(); ok && g.IsValid() {
		for _, t := range g.EffectiveNodeTags(n) {
			item.EffectiveTags = append(item.EffectiveTags, t.String())
		}
		return
	}
	item.EffectiveTags = mergeSortedUniqueTags(item.Tags, item.HostTags)
}

func mergeSortedUniqueTags(a, b []string) []string {
	if len(a) == 0 && len(b) == 0 {
		return nil
	}
	out := make([]string, 0, len(a)+len(b))
	out = append(out, a...)
	out = append(out, b...)
	slices.Sort(out)
	return slices.Compact(out)
}

func hostItemFromStandaloneHost(h inventory.Host) HostItem {
	ep := h.Endpoint().String()
	id := h.ID().String()
	target := ep
	if target == "" {
		target = id
	}
	item := HostItem{
		NodeID:           id,
		TargetSpec:       target,
		HostID:           id,
		Endpoint:         ep,
		Origin:           "host",
		SyncSourceLabel:  FormatSyncSource(h.SyncSource()),
		HostSyncSource:   h.SyncSource(),
		Description:      h.Description(),
		IsStandaloneHost: true,
	}
	for _, a := range h.Aliases() {
		item.Aliases = append(item.Aliases, a.String())
	}
	for _, t := range h.Tags() {
		item.Tags = append(item.Tags, t.String())
	}
	item.EffectiveTags = slices.Clone(item.Tags)
	return item
}

func extractAuthMeta(auth inventory.AuthMethod) (mode, keyPath, passRef string) {
	if auth == nil || !auth.IsValid() {
		return AuthModeAgent, "", ""
	}
	switch v := auth.(type) {
	case *inventory.AuthAgent:
		return AuthModeAgent, "", ""
	case *inventory.AuthPrivateKey:
		paths := v.KeyPaths().Slice()
		if len(paths) > 0 {
			return AuthModePrivateKey, paths[0].String(), ""
		}
		return AuthModePrivateKey, "", ""
	case *inventory.AuthPassword:
		if ref, ok := v.PasswordRef().Get(); ok {
			return AuthModePasswordRef, "", ref.String()
		}
		return AuthModePasswordPrompt, "", ""
	case *inventory.AuthKeyboardInteractive:
		return AuthModeAgent, "", ""
	case *inventory.AuthComposite:
		for _, sub := range v.Methods() {
			m, kp, pr := extractAuthMeta(sub)
			if m != "" {
				return m, kp, pr
			}
		}
		return AuthModeAgent, "", ""
	default:
		return AuthModeAgent, "", ""
	}
}
