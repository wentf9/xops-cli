package plan

import (
	"slices"

	"github.com/wentf9/xops-cli/core/domain/inventory"
)

func (p SealedConnectionPlan) HasBatchMode() bool {
	if !p.IsValid() {
		return false
	}
	for _, hop := range p.hops.Slice() {
		if hop.Transport().BatchMode() {
			return true
		}
	}
	return false
}

func (p SealedConnectionPlan) ReferencedSecretStores() []string {
	if !p.IsValid() {
		return nil
	}
	seen := make(map[string]struct{})
	for _, hop := range p.hops.Slice() {
		for _, store := range inventory.CollectAuthSecretStores(hop.Auth()) {
			seen[store] = struct{}{}
		}
	}
	if len(seen) == 0 {
		return nil
	}
	out := make([]string, 0, len(seen))
	for s := range seen {
		out = append(out, s)
	}
	slices.Sort(out)
	return out
}
