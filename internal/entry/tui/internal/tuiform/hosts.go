// Package tuiform 提供 TUI 工作台共享的资产行投影、列表筛选、纯 []byte 掩码弹窗、
// 3 实体节点 CRUD 表单、删除确认、批量标签与日志源选择状态机（纯 Go、零副作用）。
package tuiform

import (
	"cmp"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine"
)

// HostItem 是从 core/engine InventorySnapshot 投影出的不可变主机/节点行视图，
// 同时携带编辑表单所需的只读认证与提权元数据（绝不包含任何明文凭据）。
type HostItem struct {
	NodeID                  string
	TargetSpec              string
	HostID                  string
	IdentityID              string
	Endpoint                string
	User                    string
	Origin                  string
	Aliases                 []string
	Tags                    []string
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

// CanMutate 报告该条目是否为可编辑/可删除/可批量打标的受管节点（OriginManaged）。
func (h HostItem) CanMutate() bool {
	if h.IsStandaloneHost {
		return false
	}
	return h.IsManagedNode || h.Origin == option.OriginManaged.String()
}

// MatchesFilter 判定主机条目是否匹配不区分大小写的筛选关键词。
func (h HostItem) MatchesFilter(query string) bool {
	q := strings.ToLower(strings.TrimSpace(query))
	if q == "" {
		return true
	}
	if strings.Contains(strings.ToLower(h.NodeID), q) ||
		strings.Contains(strings.ToLower(h.HostID), q) ||
		strings.Contains(strings.ToLower(h.Endpoint), q) ||
		strings.Contains(strings.ToLower(h.User), q) ||
		strings.Contains(strings.ToLower(h.Description), q) {
		return true
	}
	for _, a := range h.Aliases {
		if strings.Contains(strings.ToLower(a), q) {
			return true
		}
	}
	for _, t := range h.Tags {
		if strings.Contains(strings.ToLower(t), q) {
			return true
		}
	}
	return false
}

// BuildHostItems 将核心资产图快照投影为确定性排序的主机/节点视图列表。
func BuildHostItems(snap engine.InventorySnapshot) []HostItem {
	if !snap.IsValid() {
		return nil
	}
	g := snap.Graph()
	return BuildHostItemsFromEntities(g.Hosts(), g.Identities(), g.Nodes())
}

// BuildHostItemsFromEntities 从资产实体切片构造确定性排序的主机/节点视图列表。
func BuildHostItemsFromEntities(hosts []inventory.Host, idents []inventory.Identity, nodes []inventory.Node) []HostItem {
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
		items = append(items, hostItemFromNode(n, hostMap, identMap))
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

func hostItemFromNode(n inventory.Node, hosts map[string]inventory.Host, idents map[string]inventory.Identity) HostItem {
	nodeID := n.ID().String()
	identID := n.IdentityRef().String()
	item := HostItem{
		NodeID:        nodeID,
		TargetSpec:    nodeID,
		HostID:        n.HostRef().String(),
		IdentityID:    identID,
		Origin:        n.OriginKind().String(),
		Description:   n.Description(),
		IsManagedNode: n.OriginKind() == option.OriginManaged,
	}
	if h, ok := hosts[item.HostID]; ok {
		item.Endpoint = h.Endpoint().String()
	}
	if id, ok := idents[identID]; ok {
		item.User = id.User().String()
		item.AuthMode, item.KeyPath, item.PasswordRef = extractAuthMeta(id.Auth())
	}
	if priv, ok := n.Privilege().Get(); ok && priv.IsValid() {
		item.PrivilegeMethod = priv.Method().String()
		item.PrivilegeNonInteractive = priv.NonInteractive()
	}
	for _, a := range n.Aliases() {
		item.Aliases = append(item.Aliases, a.String())
	}
	for _, t := range n.Tags() {
		item.Tags = append(item.Tags, t.String())
	}
	return item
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
		Description:      h.Description(),
		IsStandaloneHost: true,
	}
	for _, a := range h.Aliases() {
		item.Aliases = append(item.Aliases, a.String())
	}
	for _, t := range h.Tags() {
		item.Tags = append(item.Tags, t.String())
	}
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
