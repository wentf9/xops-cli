package tuiform

import (
	"cmp"
	"math"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/engine"
)

func BuildUpsertBundleRequest(bundle NodeBundle, target, expectedRev string) (engine.UpsertManagedNodeBundleRequest, error) {
	expRev, err := engine.ParseOptionalRevision(expectedRev)
	if err != nil {
		return engine.UpsertManagedNodeBundleRequest{}, err
	}
	var renameFrom algebraic.Option[inventory.NodeID]
	if origID, ok := bundle.OrigNodeID.Get(); ok && !origID.Equal(bundle.Node.ID()) {
		renameFrom = algebraic.Some(origID)
	}
	isEdit := bundle.Mode == BundleModeEdit
	sharedPolicy := engine.SharedRefPolicyReject
	if isEdit {
		sharedPolicy = engine.SharedRefPolicyForkDedicated
	}
	return engine.UpsertManagedNodeBundleRequest{
		Host:                     bundle.Host,
		Identity:                 bundle.Identity,
		Node:                     bundle.Node,
		CreateOnly:               !isEdit,
		AllowBindExistingHost:    bundle.Mode == BundleModeBindExistingHost,
		SharedRefPolicy:          sharedPolicy,
		RenameFrom:               renameFrom,
		CascadeReferences:        true,
		PruneOrphanedEntities:    isEdit,
		GCUnreferencedOldSecrets: true,
		ExpectedRevision:         expRev,
		ScopeSummary:             "tui upsert managed node " + target,
	}, nil
}

func MergeNodeBundle(bundle NodeBundle, g inventory.Graph) (NodeBundle, error) {
	switch bundle.Mode {
	case BundleModeBindExistingHost:
		return MergeBoundHostBundle(bundle, g)
	case BundleModeEdit:
		return MergeEditedNodeBundle(bundle, g)
	default:
		return MergeCreatedNodeBundle(bundle, g)
	}
}

func SelectNextInventoryRev(cur, next string, preferCurrentOnOpaque bool) string {
	if next == "" {
		return cur
	}
	if cur == "" {
		return next
	}
	if famCur, seqCur, okCur := parseInventoryRevSeq(cur); okCur {
		if famNext, seqNext, okNext := parseInventoryRevSeq(next); okNext && famCur == famNext {
			if cmp.Compare(seqNext, seqCur) < 0 {
				return cur
			}
			return next
		}
	}
	if preferCurrentOnOpaque {
		return cur
	}
	return next
}

func parseInventoryRevSeq(raw string) (family string, seq uint64, ok bool) {
	if raw == "v2-empty" {
		return "v2", 0, true
	}
	if rest, hasV2 := strings.CutPrefix(raw, "v2-"); hasV2 {
		numPart, _, hasDash := strings.Cut(rest, "-")
		if !hasDash {
			return "", 0, false
		}
		n, valid := parseUnsignedDecimal(numPart)
		return "v2", n, valid
	}
	if rest, hasRev := strings.CutPrefix(raw, "rev-"); hasRev {
		n, valid := parseUnsignedDecimal(rest)
		return "rev", n, valid
	}
	return "", 0, false
}

func parseUnsignedDecimal(s string) (uint64, bool) {
	if s == "" {
		return 0, false
	}
	var n uint64
	for i := range len(s) {
		ch := s[i]
		if ch < '0' || ch > '9' {
			return 0, false
		}
		d := uint64(ch - '0')
		if n > (math.MaxUint64-d)/10 {
			return 0, false
		}
		n = n*10 + d
	}
	return n, true
}
