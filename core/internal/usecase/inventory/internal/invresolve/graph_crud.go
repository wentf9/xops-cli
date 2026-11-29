package invresolve

import (
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
)

// VirtualHostsToJumpNodes 将有效 OpenSSH 虚拟主机条目投影为用于 DAG 校验的 OpenSSHJumpNode 列表。
func VirtualHostsToJumpNodes(vhs []ports.OpenSSHVirtualHost) ([]inventory.OpenSSHJumpNode, error) {
	out := make([]inventory.OpenSSHJumpNode, 0, len(vhs))
	for _, vh := range vhs {
		if vh.IsValid() {
			jn, err := vh.JumpNode()
			if err != nil {
				return nil, err
			}
			out = append(out, jn)
		}
	}
	return out, nil
}

// FilterReachableOpenSSHNodes 提取从托管节点 ProxyJump 边按跨命名空间规则可达的 OpenSSH 节点闭包：
// 既完整阻断跨命名空间 Tarjan 环路、悬空跳板与间接引用删除，又避免外部未引用 ~/.ssh/config 条目死锁创建。
func FilterReachableOpenSSHNodes(nodes []inventory.Node, all []inventory.OpenSSHJumpNode) []inventory.OpenSSHJumpNode {
	if len(nodes) == 0 || len(all) == 0 {
		return nil
	}
	managed, byAlias := IndexManagedNames(nodes), make(map[string]inventory.OpenSSHJumpNode, len(all))
	for _, on := range all {
		byAlias[on.Alias()] = on
	}
	seen, queue := make(map[string]bool), make([]string, 0)
	enqueue := func(route option.ProxyRoute, skipManaged bool) {
		for _, h := range ProxyJumpHopHosts(route) {
			if _, ok := byAlias[h]; ok && (!skipManaged || !managed[h]) && !seen[h] {
				seen[h], queue = true, append(queue, h)
			}
		}
	}
	for _, n := range nodes {
		enqueue(n.EffectiveProxy(), true)
	}
	for len(queue) > 0 {
		cur := byAlias[queue[0]]
		queue = queue[1:]
		enqueue(cur.Proxy(), false)
	}
	return slices.DeleteFunc(slices.Clone(all), func(on inventory.OpenSSHJumpNode) bool { return !seen[on.Alias()] })
}

// IndexManagedNames 构建受管节点 ID 与全部别名的只读集合。
func IndexManagedNames(nodes []inventory.Node) map[string]bool {
	managed := make(map[string]bool, len(nodes)*2)
	for _, n := range nodes {
		managed[n.ID().String()] = true
		for _, a := range n.Aliases() {
			managed[a.String()] = true
		}
	}
	return managed
}

// ProxyJumpHopHosts 提取有效 ProxyJumpChain 中的全部跳板主机名；非 ProxyJumpChain 返回 nil。
func ProxyJumpHopHosts(route option.ProxyRoute) []string {
	chain, ok := route.(*option.ProxyJumpChain)
	if !ok || !chain.IsValid() {
		return nil
	}
	hops := chain.Hops().Slice()
	out := make([]string, len(hops))
	for i, h := range hops {
		out[i] = h.Host()
	}
	return out
}

// BuildImporterRegistry 校验并构建按小写格式名索引的外部 FormatImporter 注册表。
func BuildImporterRegistry(raw []ports.FormatImporter) (map[string]ports.FormatImporter, error) {
	reg := make(map[string]ports.FormatImporter, len(raw))
	for i, imp := range raw {
		if imp == nil || strings.TrimSpace(imp.Format()) == "" {
			return nil, domi18n.EF(ErrInvalidConfig, domi18n.KeyCommonIndexInvalid, domi18n.Str("field", "Importers"), domi18n.Int("index", i))
		}
		name := strings.ToLower(strings.TrimSpace(imp.Format()))
		if _, dup := reg[name]; dup {
			return nil, domi18n.EF(ErrInvalidConfig, domi18n.KeyUCInvDupImportFormat, domi18n.BoundStr("format", name))
		}
		reg[name] = imp
	}
	return reg, nil
}

// UpsertAsset 在资产切片上执行严格区分创建与更新语义的插入/替换，返回新切片与被替换旧实体。
func UpsertAsset[T any](items []T, item T, upd bool, kind, id string, match func(T) bool) ([]T, T, error) {
	idx := slices.IndexFunc(items, match)
	switch {
	case !upd && idx >= 0:
		return nil, ZeroVal[T](), domi18n.EF(ErrAssetAlreadyExists, domi18n.KeyCommonDuplicateItem, domi18n.Str("kind", kind), domi18n.BoundStr("value", id))
	case upd && idx < 0:
		return nil, ZeroVal[T](), domi18n.WrapSentinelDetail(ErrAssetNotFound, nil, kind+" "+id)
	case upd:
		prev := items[idx]
		items[idx] = item
		return items, prev, nil
	default:
		return append(items, item), ZeroVal[T](), nil
	}
}

// RemoveProtectedAsset 在确认无反向引用后从资产切片中删除目标实体，否则返回结构化 AssetReferencedError。
func RemoveProtectedAsset[T any](items []T, kind, id string, match func(T) bool, canDel func() (bool, []inventory.AssetReference)) ([]T, T, error) {
	idx := slices.IndexFunc(items, match)
	if idx < 0 {
		return nil, ZeroVal[T](), domi18n.WrapSentinelDetail(ErrAssetNotFound, nil, kind+" "+id)
	}
	if ok, refs := canDel(); !ok {
		return nil, ZeroVal[T](), NewAssetReferencedError(kind, id, refs)
	}
	rem := items[idx]
	return slices.Delete(items, idx, idx+1), rem, nil
}

// MergeStagedAsset 将首连登记暂存的可选实体合并至现有资产切片（已存在且完全相等时幂等复用，不等时冲突失败）。
func MergeStagedAsset[T any](items []T, staged algebraic.Option[T], kind string, sameID, equal func(T, T) bool, idStr func(T) string) ([]T, error) {
	val, ok := staged.Get()
	if !ok {
		return items, nil
	}
	if idx := slices.IndexFunc(items, func(x T) bool { return sameID(x, val) }); idx < 0 {
		return append(items, val), nil
	} else if !equal(items[idx], val) {
		return nil, domi18n.EF(ErrAssetAlreadyExists, domi18n.KeyCommonDuplicateItem, domi18n.Str("kind", kind), domi18n.BoundStr("value", idStr(val)))
	}
	return items, nil
}

// SecretRefsIf 仅在条件成立时惰性求值凭据引用列表。
func SecretRefsIf(ok bool, fn func() []secret.Ref) []secret.Ref {
	if !ok {
		return nil
	}
	return fn()
}

// NodePrivSecretRefs 返回节点可选提权口令凭据引用切片。
func NodePrivSecretRefs(n inventory.Node) []secret.Ref {
	if ref, ok := n.PrivilegePasswordRef().Get(); ok {
		return []secret.Ref{ref}
	}
	return nil
}

// SecretRefsForIdentity 提取全图中归属于指定 IdentityID 的全部去重排序凭据引用。
func SecretRefsForIdentity(g inventory.Graph, id inventory.IdentityID) []secret.Ref {
	owner := id.String()
	var out []secret.Ref
	for _, sr := range g.AllSecretReferences() {
		if sr.Location >= inventory.SecretLocAuthPassword && sr.Location <= inventory.SecretLocChallengeSecret && sr.OwnerID == owner {
			out = append(out, sr.Ref)
		}
	}
	slices.SortFunc(out, secret.Ref.Compare)
	return slices.CompactFunc(out, secret.Ref.Equal)
}

// EnsureRefsUnreferenced 核验候选凭据列表在目标资产图及活跃 Pending 集合中均已无任何引用，否则返回 SecretReferencedError。
func EnsureRefsUnreferenced(next inventory.Graph, refs []secret.Ref, pending []inventory.PendingSecretRef) error {
	sorted := slices.Clone(refs)
	slices.SortFunc(sorted, secret.Ref.Compare)
	for _, ref := range slices.CompactFunc(sorted, secret.Ref.Equal) {
		if canGC, blocking := next.CanGCSecret(ref, pending...); !canGC {
			return NewSecretReferencedError(ref.String(), blocking)
		}
	}
	return nil
}

// ValidateImportSource 校验导入源（Bundle 与 Format/Reader 二选一互斥）与可选 ExpectedRevision 合法性。
func ValidateImportSource(bundleOpt algebraic.Option[inventory.ImportBundle], format string, hasReader bool, expRev algebraic.Option[ports.Revision]) error {
	hasBundle, hasFormat := bundleOpt.IsSome(), strings.TrimSpace(format) != ""
	b, _ := bundleOpt.Get()
	switch {
	case expRev.IsSome() && !expRev.OrElse(ZeroVal[ports.Revision]()).IsValid():
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "ExpectedRevision"))
	case hasBundle && (hasFormat || hasReader):
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonMutuallyExclusive, domi18n.Str("first", "Bundle"), domi18n.Str("second", "Format/Reader"))
	case hasBundle && !b.IsValid():
		return domi18n.WrapSentinel(ErrInvalidRequest, inventory.ErrInvalidImportBundle)
	case !hasBundle && (!hasFormat || !hasReader):
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonOneOfRequired, domi18n.Str("options", "Bundle, (Format, Reader)"))
	}
	return nil
}

// ReconcileImportDAGReport 基于合并后候选节点集 (existing ∪ bundleAdded) 重新计算跨命名空间可达 OpenSSH 闭包，
// 并按 maxJumpDepth 执行权威 Tarjan DAG 校验以刷新 ImportReport 中的 proxy_dag 冲突项。
func ReconcileImportDAGReport(report *inventory.ImportReport, existingNodes, bundleNodes []inventory.Node, allOpenSSH []inventory.OpenSSHJumpNode, maxJumpDepth int) {
	addNodes, cleaned := make(map[string]bool), make([]inventory.ImportEntry, 0, len(report.Entries))
	for _, e := range report.Entries {
		if e.AssetKind == "graph" && e.AssetID == "proxy_dag" {
			if e.Action == inventory.ImportActionConflict {
				report.ConflictCount--
			}
			continue
		}
		if e.AssetKind == "node" && e.Action == inventory.ImportActionAdd {
			addNodes[e.AssetID] = true
		}
		cleaned = append(cleaned, e)
	}
	merged := slices.Clone(existingNodes)
	for _, n := range bundleNodes {
		if addNodes[n.ID().String()] {
			merged = append(merged, n)
		}
	}
	if _, dagErr := inventory.ValidateProxyDAG(merged, FilterReachableOpenSSHNodes(merged, allOpenSSH), maxJumpDepth); dagErr != nil {
		cleaned = append(cleaned, inventory.ImportEntry{AssetKind: "graph", AssetID: "proxy_dag", Action: inventory.ImportActionConflict, Reason: dagErr.Error()})
		report.ConflictCount++
	}
	report.Entries = cleaned
}

// MergeImportAssets 按 ImportReport 中核准的 ImportActionAdd 集合将导入包资产合并到现有资产切片中。
func MergeImportAssets(existing inventory.Graph, bundle inventory.ImportBundle, report inventory.ImportReport) ([]inventory.Host, []inventory.Identity, []inventory.Node) {
	add := make(map[string]bool, report.AddCount)
	for _, e := range report.Entries {
		if e.Action == inventory.ImportActionAdd {
			add[e.AssetKind+":"+e.AssetID] = true
		}
	}
	hosts := append(existing.Hosts(), slices.DeleteFunc(bundle.Hosts(), func(h inventory.Host) bool { return !add["host:"+h.ID().String()] })...)
	idents := append(existing.Identities(), slices.DeleteFunc(bundle.Identities(), func(i inventory.Identity) bool { return !add["identity:"+i.ID().String()] })...)
	nodes := append(existing.Nodes(), slices.DeleteFunc(bundle.Nodes(), func(n inventory.Node) bool { return !add["node:"+n.ID().String()] })...)
	return hosts, idents, nodes
}
