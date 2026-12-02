package invresolve

import (
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/ports"
)

// UpsertManagedNodeBundleRequest 描述单次 CAS 原子 Upsert 资产包（Host + 可选 Identity + Node）的写请求（ADR-020 / ADR-021 R-B7）；
// 当 Node.IdentityRef().IsSome() 时 Identity 必填且标识须匹配；当节点经 Profiles 或 DefaultIdentity 继承身份时 Identity 允许为 None。
type UpsertManagedNodeBundleRequest struct {
	Host                     inventory.Host
	Identity                 algebraic.Option[inventory.Identity]
	Node                     inventory.Node
	RenameFrom               algebraic.Option[inventory.NodeID]
	SyncDerivedID            bool
	KeepOldIDAsAlias         bool
	CascadeReferences        bool
	StrictPolicyDrift        bool
	PruneOrphanedEntities    bool
	ExpectedRevision         algebraic.Option[ports.Revision]
	GCUnreferencedOldSecrets bool
	ScopeSummary             string
	Risk                     algebraic.Option[security.RiskLevel]
	Approval                 algebraic.Option[gate.ApprovalSubmission]
	OperationStream          *events.OperationStream
}

// ApplyManagedNodeBundle 在单次 CAS 图变换中校验并原子 Upsert Host + 可选 Identity + Node，
// 返回更新后的三实体切片与可能被替换的旧凭据引用集合（供可选安全 GC 使用）。
func ApplyManagedNodeBundle(
	g inventory.Graph,
	h inventory.Host,
	idOpt algebraic.Option[inventory.Identity],
	n inventory.Node,
) ([]inventory.Host, []inventory.Identity, []inventory.Node, []secret.Ref, error) {
	if err := ValidateManagedNodeBundle(h, idOpt, n); err != nil {
		return nil, nil, nil, nil, err
	}
	hosts := upsertSliceItem(g.Hosts(), h, func(x inventory.Host) bool { return x.ID().Equal(h.ID()) })
	idents := g.Identities()
	var oldRefs []secret.Ref
	if id, hasID := idOpt.Get(); hasID {
		var replacedIdent bool
		idents, replacedIdent = upsertSliceItemTracked(idents, id, func(x inventory.Identity) bool { return x.ID().Equal(id.ID()) })
		if replacedIdent {
			oldRefs = append(oldRefs, SecretRefsForIdentity(g, id.ID())...)
		}
	}
	nodes, replacedNode, prevNode := upsertSliceItemWithPrev(g.Nodes(), n, func(x inventory.Node) bool { return x.ID().Equal(n.ID()) })
	if replacedNode {
		oldRefs = append(oldRefs, NodePrivSecretRefs(prevNode)...)
	}
	return hosts, idents, nodes, DedupSortedRefs(oldRefs), nil
}

// ValidateManagedNodeBundle 校验 Host/Node 与可选 Identity 均有效、节点正确引用包内 Host/Identity（Node.IdentityRef().IsSome() 时 Identity 必填），
// 且来源为受管持久化资产（OriginManaged）。
func ValidateManagedNodeBundle(h inventory.Host, idOpt algebraic.Option[inventory.Identity], n inventory.Node) error {
	id, hasID := idOpt.Get()
	if !h.IsValid() || !n.IsValid() || (hasID && !id.IsValid()) {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "ManagedNodeBundle"))
	}
	nIdentRef, hasNIdent := n.IdentityRef().Get()
	if !n.HostRef().Equal(h.ID()) || hasNIdent != hasID || (hasID && !nIdentRef.Equal(id.ID())) {
		identLabel := "none"
		if hasID {
			identLabel = id.ID().String()
		}
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyUCInvBundleRefMismatch,
			domi18n.BoundStr("node", n.ID().String()),
			domi18n.BoundStr("host", h.ID().String()),
			domi18n.BoundStr("identity", identLabel))
	}
	if !n.Origin().Kind().IsPersistedInventory() {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyUCInvOriginUnsupported, domi18n.Str("origin", n.Origin().Kind().String()))
	}
	return nil
}

func upsertSliceItem[T any](items []T, item T, match func(T) bool) []T {
	if idx := slices.IndexFunc(items, match); idx >= 0 {
		items[idx] = item
		return items
	}
	return append(items, item)
}

func upsertSliceItemTracked[T any](items []T, item T, match func(T) bool) ([]T, bool) {
	if idx := slices.IndexFunc(items, match); idx >= 0 {
		items[idx] = item
		return items, true
	}
	return append(items, item), false
}

func upsertSliceItemWithPrev[T any](items []T, item T, match func(T) bool) ([]T, bool, T) {
	if idx := slices.IndexFunc(items, match); idx >= 0 {
		prev := items[idx]
		items[idx] = item
		return items, true, prev
	}
	return append(items, item), false, ZeroVal[T]()
}

// DedupSortedRefs 对凭据引用切片执行确定性排序与去重。
func DedupSortedRefs(refs []secret.Ref) []secret.Ref {
	if len(refs) <= 1 {
		return refs
	}
	slices.SortFunc(refs, secret.Ref.Compare)
	return slices.CompactFunc(refs, secret.Ref.Equal)
}
