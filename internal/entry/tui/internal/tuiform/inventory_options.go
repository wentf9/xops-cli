package tuiform

import (
	"cmp"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine"
)

// ProfileItem 承载复用模板的摘要元数据，供 TUI 选择器展示与搜索。
type ProfileItem struct {
	ID             string
	IdentityID     string
	User           string
	ProxyLabel     string
	PrivilegeLabel string
	Tags           []string
	Description    string
}

// InventoryOptions 汇总当前资产快照中可直接勾选的已有选项。
type InventoryOptions struct {
	Profiles   []ProfileItem
	Tags       []string
	NodeTags   []string
	Groups     []string
	Users      []string
	SecretRefs []string
	KeyPaths   []string
}

// Clone 返回 InventoryOptions 的深拷贝，避免弹窗状态与模型共享切片。
func (o InventoryOptions) Clone() InventoryOptions {
	profs := make([]ProfileItem, len(o.Profiles))
	for i, p := range o.Profiles {
		p.Tags = slices.Clone(p.Tags)
		profs[i] = p
	}
	return InventoryOptions{
		Profiles:   profs,
		Tags:       slices.Clone(o.Tags),
		NodeTags:   slices.Clone(o.NodeTags),
		Groups:     slices.Clone(o.Groups),
		Users:      slices.Clone(o.Users),
		SecretRefs: slices.Clone(o.SecretRefs),
		KeyPaths:   slices.Clone(o.KeyPaths),
	}
}

func BuildProfileItems(snap engine.InventorySnapshot) []ProfileItem {
	if !snap.IsValid() {
		return nil
	}
	return BuildProfileItemsFromGraph(snap.Graph())
}

func BuildProfileItemsFromGraph(g inventory.Graph) []ProfileItem {
	if !g.IsValid() {
		return nil
	}
	return BuildProfileItemsFromEntities(g.Identities(), g.Profiles())
}

func BuildProfileItemsFromEntities(idents []inventory.Identity, profiles []inventory.Profile) []ProfileItem {
	if len(profiles) == 0 {
		return nil
	}
	identMap := make(map[string]inventory.Identity, len(idents))
	for _, id := range idents {
		identMap[id.ID().String()] = id
	}
	out := make([]ProfileItem, 0, len(profiles))
	for _, p := range profiles {
		if !p.IsValid() {
			continue
		}
		item := ProfileItem{
			ID:          p.ID().String(),
			ProxyLabel:  formatProxyRouteSummary(p.Proxy()),
			Description: strings.TrimSpace(p.Description()),
		}
		if iid, ok := p.IdentityRef().Get(); ok {
			item.IdentityID = iid.String()
			if ident, found := identMap[item.IdentityID]; found {
				item.User = ident.User().String()
			}
		}
		if priv, ok := p.Privilege().Get(); ok && priv.IsValid() {
			lbl := formatPrivilegeOption(priv.Method().String(), priv.NonInteractive())
			if lbl != "none" {
				item.PrivilegeLabel = lbl
			}
		}
		for _, t := range p.Tags() {
			item.Tags = append(item.Tags, t.String())
		}
		out = append(out, item)
	}
	slices.SortFunc(out, func(a, b ProfileItem) int { return cmp.Compare(a.ID, b.ID) })
	return out
}

func formatProxyRouteSummary(route option.ProxyRoute) string {
	switch v := route.(type) {
	case *option.ProxyJumpChain:
		if !v.IsValid() {
			return ""
		}
		hops := v.Hops().Slice()
		names := make([]string, 0, len(hops))
		for _, h := range hops {
			if host := strings.TrimSpace(h.Host()); host != "" {
				names = append(names, host)
			}
		}
		if len(names) == 0 {
			return ""
		}
		return "jump=" + strings.Join(names, ",")
	case *option.ProxyCommandSpec:
		if v.IsValid() {
			return "proxy_cmd"
		}
		return ""
	case *option.ProxyDisabled, *option.ProxyUnset:
		return ""
	default:
		return ""
	}
}

func BuildInventoryOptions(snap engine.InventorySnapshot) InventoryOptions {
	if !snap.IsValid() {
		return InventoryOptions{}
	}
	return BuildInventoryOptionsFromGraph(snap.Graph())
}

func BuildInventoryOptionsFromGraph(g inventory.Graph) InventoryOptions {
	if !g.IsValid() {
		return InventoryOptions{}
	}
	opts := BuildInventoryOptionsFromEntities(g.Hosts(), g.Identities(), g.Profiles(), g.Nodes())
	refSet := sliceToSet(opts.SecretRefs)
	for _, ref := range g.AllSecretReferences() {
		if r := strings.TrimSpace(ref.Ref.String()); r != "" {
			refSet[r] = true
		}
	}
	opts.SecretRefs = sortedKeys(refSet)
	return opts
}

func BuildInventoryOptionsFromEntities(
	hosts []inventory.Host,
	idents []inventory.Identity,
	profiles []inventory.Profile,
	nodes []inventory.Node,
) InventoryOptions {
	profItems := BuildProfileItemsFromEntities(idents, profiles)
	tagSet := make(map[string]bool)
	userSet := make(map[string]bool)
	keySet := make(map[string]bool)
	refSet := make(map[string]bool)

	for _, h := range hosts {
		addTagsToSet(tagSet, h.Tags())
	}
	for _, n := range nodes {
		addTagsToSet(tagSet, n.Tags())
	}
	for _, p := range profiles {
		addTagsToSet(tagSet, p.Tags())
	}
	for _, id := range idents {
		addTagsToSet(tagSet, id.Tags())
		if u := strings.TrimSpace(id.User().String()); u != "" {
			userSet[u] = true
		}
		_ = collectAuthChoices(id.Auth(), keySet, refSet)
	}
	allTags := sortedKeys(tagSet)
	nodeTags, groups := splitTagsAndGroups(allTags)
	return InventoryOptions{
		Profiles:   profItems,
		Tags:       allTags,
		NodeTags:   nodeTags,
		Groups:     groups,
		Users:      sortedKeys(userSet),
		SecretRefs: sortedKeys(refSet),
		KeyPaths:   sortedKeys(keySet),
	}
}

func MergeInventoryOptions(base InventoryOptions, profiles []ProfileItem, hosts []HostItem) InventoryOptions {
	profMap := make(map[string]ProfileItem, len(base.Profiles)+len(profiles))
	for _, p := range base.Profiles {
		if id := strings.TrimSpace(p.ID); id != "" {
			p.ID = id
			p.Tags = slices.Clone(p.Tags)
			profMap[id] = p
		}
	}
	for _, p := range profiles {
		if id := strings.TrimSpace(p.ID); id != "" {
			p.ID = id
			p.Tags = slices.Clone(p.Tags)
			profMap[id] = p
		}
	}
	tagSet := sliceToSet(base.Tags)
	userSet := sliceToSet(base.Users)
	refSet := sliceToSet(base.SecretRefs)
	keySet := sliceToSet(base.KeyPaths)

	for _, p := range profMap {
		for _, t := range p.Tags {
			if tr := strings.TrimSpace(t); tr != "" {
				tagSet[tr] = true
			}
		}
		if u := strings.TrimSpace(p.User); u != "" {
			userSet[u] = true
		}
	}
	for _, h := range hosts {
		mergeHostItemIntoOptionSets(h, profMap, tagSet, userSet, refSet, keySet)
	}

	mergedProfs := make([]ProfileItem, 0, len(profMap))
	for _, p := range profMap {
		mergedProfs = append(mergedProfs, p)
	}
	slices.SortFunc(mergedProfs, func(a, b ProfileItem) int { return cmp.Compare(a.ID, b.ID) })

	allTags := sortedKeys(tagSet)
	nodeTags, groups := splitTagsAndGroups(allTags)
	return InventoryOptions{
		Profiles:   mergedProfs,
		Tags:       allTags,
		NodeTags:   nodeTags,
		Groups:     groups,
		Users:      sortedKeys(userSet),
		SecretRefs: sortedKeys(refSet),
		KeyPaths:   sortedKeys(keySet),
	}
}

func mergeHostItemIntoOptionSets(
	h HostItem,
	profMap map[string]ProfileItem,
	tagSet, userSet, refSet, keySet map[string]bool,
) {
	for _, pid := range h.Profiles {
		if id := strings.TrimSpace(pid); id != "" {
			if _, exists := profMap[id]; !exists {
				profMap[id] = ProfileItem{ID: id}
			}
		}
	}
	for _, slice := range [][]string{h.Tags, h.EffectiveTags, h.HostTags} {
		for _, t := range slice {
			if tr := strings.TrimSpace(t); tr != "" {
				tagSet[tr] = true
			}
		}
	}
	if u := strings.TrimSpace(h.User); u != "" {
		userSet[u] = true
	}
	if r := strings.TrimSpace(h.PasswordRef); r != "" {
		refSet[r] = true
	}
	if kp := strings.TrimSpace(h.KeyPath); kp != "" {
		keySet[kp] = true
	}
}

func addTagsToSet(dst map[string]bool, tags []inventory.Tag) {
	for _, t := range tags {
		if s := strings.TrimSpace(t.String()); s != "" {
			dst[s] = true
		}
	}
}

func collectAuthChoices(auth inventory.AuthMethod, keySet, refSet map[string]bool) bool {
	if auth == nil || !auth.IsValid() {
		return false
	}
	switch v := auth.(type) {
	case *inventory.AuthAgent, *inventory.AuthKeyboardInteractive:
		return false
	case *inventory.AuthPrivateKey:
		added := false
		for _, kp := range v.KeyPaths().Slice() {
			if s := strings.TrimSpace(kp.String()); s != "" {
				keySet[s] = true
				added = true
			}
		}
		return added
	case *inventory.AuthPassword:
		if ref, ok := v.PasswordRef().Get(); ok {
			if s := strings.TrimSpace(ref.String()); s != "" {
				refSet[s] = true
				return true
			}
		}
		return false
	case *inventory.AuthComposite:
		added := false
		for _, sub := range v.Methods() {
			if collectAuthChoices(sub, keySet, refSet) {
				added = true
			}
		}
		return added
	default:
		return false
	}
}

func splitTagsAndGroups(allTags []string) (nodeTags, groups []string) {
	groupSet := make(map[string]bool)
	for _, t := range allTags {
		if g, ok := strings.CutPrefix(t, "group-"); ok {
			if g != "" {
				groupSet[g] = true
			}
			continue
		}
		nodeTags = append(nodeTags, t)
	}
	return nodeTags, sortedKeys(groupSet)
}

func sliceToSet(in []string) map[string]bool {
	out := make(map[string]bool, len(in))
	for _, s := range in {
		if tr := strings.TrimSpace(s); tr != "" {
			out[tr] = true
		}
	}
	return out
}

func sortedKeys(set map[string]bool) []string {
	if len(set) == 0 {
		return nil
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
