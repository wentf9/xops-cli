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

// DefaultMaxImportBoundNodeIDs 为 ApplyImport 写入 OperationBinding.NodeIDs 的默认代表集上限（定理 3）。
const DefaultMaxImportBoundNodeIDs = 256

type rankedNodeID struct {
	id   string
	rank uint8
}

// SelectImportBoundNodeIDs 实现大规模 ApplyImport「严苛优先代表集投影（定理 3）」：
//   - 提取导入包中去重排序后的全部有效节点 ID，返回 (selected, totalCount, truncated)；
//   - 当 totalCount <= maxCount（maxCount <= 0 默认取 DefaultMaxImportBoundNodeIDs）时完整返回，truncated=false；
//   - 当 totalCount > maxCount 时按 (EvaluateNode 严苛度秩 DESC, id ASC) 选取前 maxCount 个最严苛代表节点
//     （输出仍按字典序规范排序），truncated=true；在有限全序格上与全集 EvaluateBatch 数学恒等；
//   - 若 pol 或 effRisk 无效，则全部节点按最高严苛度 rank=3 失败关闭排序截取。
func SelectImportBoundNodeIDs(
	bundle inventory.ImportBundle,
	pol gate.GuardrailPolicy,
	effRisk security.RiskLevel,
	maxCount int,
) ([]string, int, bool) {
	ids := collectUniqueBundleNodeIDs(bundle)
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

// BuildImportGateBinding 统一生成 ApplyImport 的门控绑定参数与目标绑定模式：
//   - 空节点包使用 GlobalGateTarget；
//   - 非空节点包（含仅 1 节点）统一使用 MultiNodeGateTarget，绝不削弱批量审批阈值；
//   - 节点数超过 DefaultMaxImportBoundNodeIDs 时写入 bundle_node_count 与 node_ids_truncated="true"（全量载荷仍由 payload_digest 锁定）。
func BuildImportGateBinding(
	prep PreparedImportSource,
	pol gate.GuardrailPolicy,
	effRisk security.RiskLevel,
	dryRun bool,
) (params map[string]string, target credential.GateTargetBinding, err error) {
	params, err = ImportGateParams(prep.Bundle, ImportGateParamsSpec{
		Format: prep.Format, SourceName: prep.SourceName, FilePath: prep.FilePath,
		SyncMode: prep.SyncMode, SyncScope: prep.SyncScope, MergePolicy: prep.MergePolicy,
		FollowIncludes: prep.FollowIncludes, SymlinkPolicy: prep.SymlinkPolicy, DryRun: dryRun,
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

// CollectRenameEndpointIDs 从重命名记录切片中收集全部有效旧/新节点 ID，供 CommitCAS 前全图差分基线守恒兜底。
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
