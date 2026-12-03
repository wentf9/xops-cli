package tui

import (
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuiform"
)

// HostItem 是从 core/engine InventorySnapshot 投影出的不可变主机/节点行视图。
type HostItem = tuiform.HostItem

// BuildHostItems 将核心资产图快照投影为确定性排序的主机/节点视图列表（完整求解 Profiles 与 DefaultIdentity）。
func BuildHostItems(snap engine.InventorySnapshot) []HostItem {
	return tuiform.BuildHostItems(snap)
}

// BuildHostItemsFromGraph 将完整不可变资产图投影为确定性排序的主机/节点视图列表。
func BuildHostItemsFromGraph(g inventory.Graph) []HostItem {
	return tuiform.BuildHostItemsFromGraph(g)
}

// BuildHostItemsFromEntities 从资产实体切片构造确定性排序的主机/节点视图列表。
func BuildHostItemsFromEntities(hosts []inventory.Host, idents []inventory.Identity, nodes []inventory.Node) []HostItem {
	return tuiform.BuildHostItemsFromEntities(hosts, idents, nodes)
}
