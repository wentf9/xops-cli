package invmutate

import (
	"cmp"
	"slices"
	"strconv"

	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/credential"
)

const DefaultMaxImportBoundNodeIDs = 256

type rankedNodeID struct {
	id   string
	rank uint8
}

func SelectImportBoundNodeIDs(
	bundle inventory.ImportBundle,
	pol gate.GuardrailPolicy,
	effRisk security.RiskLevel,
	maxCount int,
) ([]string, int, bool) {
	return SelectNodeIDsForGate(collectUniqueBundleNodeIDs(bundle), pol, effRisk, maxCount)
}

func SelectNodeIDsForGate(
	rawIDs []string,
	pol gate.GuardrailPolicy,
	effRisk security.RiskLevel,
	maxCount int,
) ([]string, int, bool) {
	ids := dedupSortedStrings(rawIDs)
	total := len(ids)
	if total == 0 {
		return nil, 0, false
	}
	if maxCount <= 0 {
		maxCount = DefaultMaxImportBoundNodeIDs
	}
	if total <= maxCount {
		return ids, total, false
	}
	ranked := rankBundleNodeIDs(ids, pol, effRisk)
	slices.SortFunc(ranked, func(a, b rankedNodeID) int {
		return cmp.Or(cmp.Compare(b.rank, a.rank), cmp.Compare(a.id, b.id))
	})
	out := make([]string, maxCount)
	for i := range maxCount {
		out[i] = ranked[i].id
	}
	slices.Sort(out)
	return out, total, true
}

func dedupSortedStrings(raw []string) []string {
	var ids []string
	for _, s := range raw {
		if s != "" {
			ids = append(ids, s)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	slices.Sort(ids)
	return slices.Compact(ids)
}

func BuildImportGateBinding(
	prep PreparedImportSource,
	pol gate.GuardrailPolicy,
	effRisk security.RiskLevel,
	dryRun bool,
) (params map[string]string, target credential.GateTargetBinding, err error) {
	params, err = ImportGateParams(prep.Bundle, ImportGateParamsSpec{
		Format: prep.Format, SourceName: prep.SourceName, FilePath: prep.FilePath,
		SyncMode: prep.SyncMode, SyncScope: prep.SyncScope, MergePolicy: prep.MergePolicy,
		FollowIncludes: prep.FollowIncludes, SymlinkPolicy: prep.SymlinkPolicy,
		IgnoreUnknownColumns: prep.IgnoreUnknownColumns, ColumnMap: prep.ColumnMap,
		DefaultProfiles: prep.DefaultProfiles, DefaultIdentity: prep.DefaultIdentity,
		DefaultAuthKind: prep.DefaultAuthKind, DefaultUser: prep.DefaultUser, Sheet: prep.Sheet,
		DryRun: dryRun,
	})
	if err != nil {
		return nil, target, err
	}
	boundIDs, total, truncated := SelectImportBoundNodeIDs(prep.Bundle, pol, effRisk, DefaultMaxImportBoundNodeIDs)
	if truncated {
		params["bundle_node_count"] = strconv.Itoa(total)
		params["node_ids_truncated"] = "true"
	}
	if len(boundIDs) == 0 {
		return params, credential.GlobalGateTarget(), nil
	}
	return params, credential.MultiNodeGateTarget(boundIDs...), nil
}

func CollectRenameEndpointIDs(records []NodeRenameRecord) []inventory.NodeID {
	if len(records) == 0 {
		return nil
	}
	out := make([]inventory.NodeID, 0, len(records)*2)
	for _, r := range records {
		if r.OldID.IsValid() {
			out = append(out, r.OldID)
		}
		if r.NewID.IsValid() {
			out = append(out, r.NewID)
		}
	}
	return sortDedupNodeIDs(out)
}

func collectUniqueBundleNodeIDs(bundle inventory.ImportBundle) []string {
	nodes := bundle.Nodes()
	if len(nodes) == 0 {
		return nil
	}
	ids := make([]string, 0, len(nodes))
	for _, n := range nodes {
		if n.ID().IsValid() {
			ids = append(ids, n.ID().String())
		}
	}
	slices.Sort(ids)
	return slices.Compact(ids)
}

func rankBundleNodeIDs(ids []string, pol gate.GuardrailPolicy, effRisk security.RiskLevel) []rankedNodeID {
	ranked := make([]rankedNodeID, len(ids))
	canEval := pol.IsValid() && effRisk.IsValid()
	overrides := pol.NodeOverrides()
	threshold := pol.ApprovalThreshold()
	for i, id := range ids {
		r := uint8(3)
		if canEval {
			r = decisionStrictnessRank(overrides.EvaluateNode(threshold, effRisk, id))
		}
		ranked[i] = rankedNodeID{id: id, rank: r}
	}
	return ranked
}
