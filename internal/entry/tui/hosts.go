package tui

import (
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuiform"
)

type HostItem = tuiform.HostItem

func BuildHostItems(snap engine.InventorySnapshot) []HostItem {
	return tuiform.BuildHostItems(snap)
}

func BuildHostItemsFromGraph(g inventory.Graph) []HostItem {
	return tuiform.BuildHostItemsFromGraph(g)
}

func BuildHostItemsFromEntities(hosts []inventory.Host, idents []inventory.Identity, nodes []inventory.Node) []HostItem {
	return tuiform.BuildHostItemsFromEntities(hosts, idents, nodes)
}
