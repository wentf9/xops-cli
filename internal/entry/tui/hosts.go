package tui

import (
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuiform"
)

type HostItem = tuiform.HostItem

type ProfileItem = tuiform.ProfileItem

func BuildHostItems(snap engine.InventorySnapshot) []HostItem {
	return tuiform.BuildHostItems(snap)
}

func BuildHostItemsFromGraph(g inventory.Graph) []HostItem {
	return tuiform.BuildHostItemsFromGraph(g)
}

func BuildHostItemsFromEntities(hosts []inventory.Host, idents []inventory.Identity, nodes []inventory.Node) []HostItem {
	return tuiform.BuildHostItemsFromEntities(hosts, idents, nodes)
}

func BuildProfileItems(snap engine.InventorySnapshot) []ProfileItem {
	return tuiform.BuildProfileItems(snap)
}

func BuildProfileItemsFromGraph(g inventory.Graph) []ProfileItem {
	return tuiform.BuildProfileItemsFromGraph(g)
}

func BuildProfileItemsFromEntities(idents []inventory.Identity, profiles []inventory.Profile) []ProfileItem {
	return tuiform.BuildProfileItemsFromEntities(idents, profiles)
}
