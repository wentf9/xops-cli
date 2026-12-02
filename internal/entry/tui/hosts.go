package tui

import (
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuiform"
)

// HostItem 是从 core/engine InventorySnapshot 投影出的不可变主机/节点行视图。
type HostItem = tuiform.HostItem

// BuildHostItems 将核心资产图快照投影为确定性排序的主机/节点视图列表。
func BuildHostItems(snap engine.InventorySnapshot) []HostItem {
	return tuiform.BuildHostItems(snap)
}

// BuildHostItemsFromEntities 从资产实体切片构造确定性排序的主机/节点视图列表。
func BuildHostItemsFromEntities(hosts []inventory.Host, idents []inventory.Identity, nodes []inventory.Node) []HostItem {
	return tuiform.BuildHostItemsFromEntities(hosts, idents, nodes)
}

// BuildOpenSSHVirtualHostItems 将只读 OpenSSH 虚拟主机列表投影为非遮蔽只读 HostItem。
func BuildOpenSSHVirtualHostItems(vhs []engine.OpenSSHVirtualHost, existing []HostItem) []HostItem {
	return tuiform.BuildOpenSSHVirtualHostItems(vhs, existing)
}

// MergeHostItems 合并托管主机列表与只读 OpenSSH 虚拟主机列表（托管优先）。
func MergeHostItems(managed, virtual []HostItem) []HostItem {
	return tuiform.MergeHostItems(managed, virtual)
}
