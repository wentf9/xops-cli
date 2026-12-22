package credenrollbatch

import (
	"cmp"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/credential/internal/credutil"
)

const defaultMaxEnrollBoundNodeIDs = 256

type rankedEnrollNodeID struct {
	id   string
	rank uint8
}

func buildEnrollGateParamsAndTarget(
	bundle inventory.ImportBundle,
	format, targetStore string,
	req EnrollBatchRequest,
	pol gate.GuardrailPolicy,
	effRisk security.RiskLevel,
) (map[string]string, credutil.GateTargetBinding) {
	params := buildGateParams(format, targetStore, req)
	boundIDs, total, truncated := selectEnrollBoundNodeIDs(bundle, pol, effRisk, defaultMaxEnrollBoundNodeIDs)
	if truncated {
		params["bundle_node_count"] = strconv.Itoa(total)
		params["node_ids_truncated"] = "true"
	}
	if len(boundIDs) == 0 {
		return params, credutil.GlobalGateTarget()
	}
	if len(boundIDs) == 1 {
		return params, credutil.SingleNodeGateTarget(boundIDs[0])
	}
	return params, credutil.MultiNodeGateTarget(boundIDs...)
}

func buildGateParams(format, targetStore string, req EnrollBatchRequest) map[string]string {
	params := map[string]string{
		"format":                 format,
		"target_store":           targetStore,
		"sync_mode":              req.SyncMode.String(),
		"plan_only":              strconv.FormatBool(req.PlanOnly),
		"dry_run":                strconv.FormatBool(req.DryRun),
		"symlink_policy":         req.SymlinkPolicy.String(),
		"ignore_unknown_columns": strconv.FormatBool(req.IgnoreUnknownColumns),
	}
	if req.SourceName != "" {
		params["source_name"] = req.SourceName
	}
	if fp, ok := req.FilePath.Get(); ok {
		params["file_path"] = fp.String()
	}
	if sc, ok := req.SyncScope.Get(); ok && sc.IsValid() {
		params["sync_source"] = sc.SourceKey()
	}
	if mp, ok := req.MergePolicy.Get(); ok && mp.IsValid() {
		params["merge_policy"] = mp.String()
	}
	if len(req.ColumnMap) > 0 {
		pairs := make([]string, 0, len(req.ColumnMap))
		for _, k := range slices.Sorted(maps.Keys(req.ColumnMap)) {
			pairs = append(pairs, strconv.Quote(k)+"="+strconv.Quote(req.ColumnMap[k]))
		}
		params["column_map"] = strings.Join(pairs, ",")
	}
	if len(req.DefaultProfiles) > 0 {
		ids := make([]string, len(req.DefaultProfiles))
		for i, pid := range req.DefaultProfiles {
			ids[i] = pid.String()
		}
		params["default_profiles"] = strings.Join(ids, ",")
	}
	if id, ok := req.DefaultIdentity.Get(); ok && id.IsValid() {
		params["default_identity"] = id.String()
	}
	if ak := strings.TrimSpace(req.DefaultAuthKind); ak != "" {
		params["default_auth_kind"] = ak
	}
	if u, ok := req.DefaultUser.Get(); ok && u.IsValid() {
		params["default_user"] = u.String()
	}
	if sh := strings.TrimSpace(req.Sheet); sh != "" {
		params["sheet"] = sh
	}
	return params
}

func selectEnrollBoundNodeIDs(
	bundle inventory.ImportBundle,
	pol gate.GuardrailPolicy,
	effRisk security.RiskLevel,
	maxCount int,
) ([]string, int, bool) {
	nodes := bundle.Nodes()
	if len(nodes) == 0 {
		return nil, 0, false
	}
	ids := make([]string, 0, len(nodes))
	for _, n := range nodes {
		if n.ID().IsValid() {
			ids = append(ids, n.ID().String())
		}
	}
	slices.Sort(ids)
	ids = slices.Compact(ids)
	total := len(ids)
	if total == 0 {
		return nil, 0, false
	}
	if maxCount <= 0 {
		maxCount = defaultMaxEnrollBoundNodeIDs
	}
	if total <= maxCount {
		return ids, total, false
	}
	canEval := pol.IsValid() && effRisk.IsValid()
	overrides := pol.NodeOverrides()
	threshold := pol.ApprovalThreshold()
	ranked := make([]rankedEnrollNodeID, len(ids))
	for i, id := range ids {
		r := uint8(3)
		if canEval {
			if dec := overrides.EvaluateNode(threshold, effRisk, id); dec != nil && dec.IsValid() {
				r = dec.Kind().StrictnessRank()
			}
		}
		ranked[i] = rankedEnrollNodeID{id: id, rank: r}
	}
	slices.SortFunc(ranked, func(a, b rankedEnrollNodeID) int {
		return cmp.Or(cmp.Compare(b.rank, a.rank), cmp.Compare(a.id, b.id))
	})
	out := make([]string, maxCount)
	for i := range maxCount {
		out[i] = ranked[i].id
	}
	slices.Sort(out)
	return out, total, true
}
