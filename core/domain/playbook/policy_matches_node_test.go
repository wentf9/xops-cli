package playbook

import (
	"testing"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
)

func TestTargetSelector_MatchesNodeWithAliasesAndExcludes(t *testing.T) {
	nid, _ := inventory.ParseNodeID("prod-vm39")
	hid, _ := inventory.ParseHostID("h-vm39")
	iid, _ := inventory.ParseIdentityID("id-vm39")
	al, _ := inventory.ParseAlias("vm39")
	alID, _ := inventory.ParseNodeID("vm39")
	tagProd, _ := inventory.ParseTag("prod")
	node, err := inventory.NewNode(inventory.NodeSpec{
		ID: nid, HostRef: hid, IdentityRef: algebraic.Some(iid), Aliases: []inventory.Alias{al}, Tags: []inventory.Tag{tagProd},
		Origin: inventory.NewOriginManaged(),
	})
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	var zeroNode inventory.Node
	if (TargetSelector{}).MatchesNode(node) || (TargetSelector{}).MatchesNode(zeroNode) {
		t.Fatal("zero TargetSelector must fail closed")
	}
	selByAlias, err := NewTargetSelector(TargetSelectorSpec{Nodes: []inventory.NodeID{alID}})
	if err != nil || !selByAlias.MatchesNode(node) {
		t.Fatalf("selector by alias must match node: err=%v", err)
	}
	selExAlias, err := NewTargetSelector(TargetSelectorSpec{All: true, ExcludeNodes: []inventory.NodeID{alID}})
	if err != nil || selExAlias.MatchesNode(node) {
		t.Fatalf("exclude by alias must override --all: err=%v", err)
	}
	selTagExAlias, err := NewTargetSelector(TargetSelectorSpec{Tags: []inventory.Tag{tagProd}, ExcludeNodes: []inventory.NodeID{alID}})
	if err != nil || selTagExAlias.MatchesNode(node) {
		t.Fatalf("exclude by alias must override --tags: err=%v", err)
	}
}
