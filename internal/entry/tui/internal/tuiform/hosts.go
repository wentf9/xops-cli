// Package tuiform 提供 TUI 工作台共享的资产行投影、列表筛选、纯 []byte 掩码弹窗、
// 3 实体节点 CRUD 表单、删除确认、批量标签与日志源选择状态机（纯 Go、零副作用）。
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

// HostItem 是从 core/engine InventorySnapshot 投影出的不可变主机/节点行视图，
// 同时携带编辑表单所需的只读认证、模板、同步来源与提权元数据（绝不包含任何明文凭据）。
type HostItem struct {
	NodeID                  string
	TargetSpec              string
	HostID                  string
	IdentityID              string // 节点直接绑定的 IdentityID；空串表示省略直接身份并由 Profiles/DefaultIdentity 继承
	EffectiveIdentityID     string // 经 Graph.EffectiveNodeIdentity 求解后的生效 IdentityID
	IdentityInherited       bool   // true 表示 Node.IdentityRef 为 None（静态继承自 Profiles 或 Graph.DefaultIdentity）
	Endpoint                string
	User                    string // 生效身份对应的 SSH 用户名（经 EffectiveNodeIdentity 解析）
	Origin                  string
	Profiles                []string // 节点绑定的有序去重复用模板 ID 列表（可编辑）
	Aliases                 []string
	Tags                    []string // 仅节点自身可编辑标签（绝不混入 Host.Tags 或 Profile.Tags）
	EffectiveTags           []string // 经 Graph.EffectiveNodeTags 求解的有效标签并集（含 Node/Profile/Host 标签，只读展示与筛选）
	HostAliases             []string // 仅只读展示与筛选（绝不混入 NodeForm.OpenEdit 的可编辑 Node.Aliases）
	HostTags                []string // 仅只读展示与筛选（绝不混入 NodeForm.OpenEdit 的可编辑 Node.Tags）
	SyncSourceLabel         string   // 只读声明式同步来源展示摘要（运行期零触盘）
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

// EffectiveTarget 返回面向 core/engine 目标解析的真实目标规格：
// 受管节点返回 NodeID，独立 Host 返回其可直连 Endpoint（缺失时回退 NodeID）。
func (h HostItem) EffectiveTarget() string {
	if h.TargetSpec != "" {
		return h.TargetSpec
	}
	return h.NodeID
}

// CanMutate 报告该条目是否为可编辑/可删除/可批量打标的持久化受管节点（OriginManaged）。
func (h HostItem) CanMutate() bool {
	if h.IsStandaloneHost {
		return false
	}
	return h.IsManagedNode || h.Origin == option.OriginManaged.String()
}

// MatchesFilter 判定主机条目是否匹配不区分大小写的筛选关键词
// （覆盖节点/主机/有效身份 ID、别名、有效标签含 Profile.Tags、复用模板、同步来源、端点、用户名与描述，
// 并在既有子串未命中时补充 RFC 5952 IPv6 / RFC 1123 规范主机与端点等价匹配）。
func (h HostItem) MatchesFilter(query string) bool {
	trimmed := strings.TrimSpace(query)
	if trimmed == "" {
		return true
	}
	q := strings.ToLower(trimmed)
	if containsAnyFold(q, h.NodeID, h.HostID, h.IdentityID, h.EffectiveIdentityID,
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

// FormatSyncSource 将可选声明式同步来源格式化为只读展示摘要（运行期零触盘）；缺失或无效时返回空串。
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

// BuildHostItems 将核心资产图快照投影为确定性排序的主机/节点视图列表（完整求解 Profiles 与 DefaultIdentity）。
func BuildHostItems(snap engine.InventorySnapshot) []HostItem {
	if !snap.IsValid() {
		return nil
	}
	return BuildHostItemsFromGraph(snap.Graph())
}

// BuildHostItemsFromGraph 将完整不可变资产图投影为确定性排序的主机/节点视图列表，
// 统一经 Graph.EffectiveNodeIdentity 与 Graph.EffectiveNodeTags（含 Profile.Tags）解析生效字段。
func BuildHostItemsFromGraph(g inventory.Graph) []HostItem {
	if !g.IsValid() {
		return nil
	}
	return buildHostItemsCore(algebraic.Some(g), g.Hosts(), g.Identities(), g.Nodes())
}

// BuildHostItemsFromEntities 从资产实体切片构造确定性排序的主机/节点视图列表（无完整 Graph 时的兼容回退路径）。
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
		item.IdentityID = directID.String()
	} else {
		item.IdentityInherited = true
	}
	effIDStr := item.IdentityID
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

// extractAuthMeta 穷尽匹配封闭 AuthMethod 和类型，仅提取非敏感的表单回填元数据。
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
