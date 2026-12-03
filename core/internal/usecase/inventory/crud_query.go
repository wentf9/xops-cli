package inventory

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/inventory/internal/invresolve"
	"github.com/wentf9/xops-cli/core/internal/usecase/resolver"
	"github.com/wentf9/xops-cli/core/ports"
)

// QueryRequest 与 SecretRefCheckRequest 描述只读资产查询、DAG 校验与凭据引用检查请求。
type (
	// QueryRequest 描述只读资产查询与 DAG 校验的通用门控参数。
	QueryRequest struct {
		Risk            algebraic.Option[security.RiskLevel]
		Approval        algebraic.Option[gate.ApprovalSubmission]
		OperationStream *events.OperationStream
	}
	// SecretRefCheckRequest 描述全图 6 位置与 Pending 凭据引用检查请求（Ref 与 StoreID 二选一）。
	SecretRefCheckRequest struct {
		Ref             secret.Ref
		StoreID         string
		ExtraPending    []inventory.PendingSecretRef
		Risk            algebraic.Option[security.RiskLevel]
		Approval        algebraic.Option[gate.ApprovalSubmission]
		OperationStream *events.OperationStream
	}
)

// GetSnapshot、List* 与 Get* 提供经 CapInspect 鉴权的只读快照、全量列表与按 ID 单实体查询。
func (s *Service) GetSnapshot(ctx context.Context, req QueryRequest) (ports.InventorySnapshot, error) {
	return runInspect(ctx, s, "get_snapshot", "load inventory snapshot", req.Risk, req.Approval, req.OperationStream, func(c context.Context) (ports.InventorySnapshot, error) { return s.store.Load(c) })
}

func (s *Service) ListHosts(ctx context.Context, req QueryRequest) ([]inventory.Host, ports.Revision, error) {
	return listAssets(ctx, s, req, inventory.Graph.Hosts)
}

func (s *Service) ListIdentities(ctx context.Context, req QueryRequest) ([]inventory.Identity, ports.Revision, error) {
	return listAssets(ctx, s, req, inventory.Graph.Identities)
}

func (s *Service) ListProfiles(ctx context.Context, req QueryRequest) ([]inventory.Profile, ports.Revision, error) {
	return listAssets(ctx, s, req, inventory.Graph.Profiles)
}

func (s *Service) ListNodes(ctx context.Context, req QueryRequest) ([]inventory.Node, ports.Revision, error) {
	return listAssets(ctx, s, req, inventory.Graph.Nodes)
}

func listAssets[T any](ctx context.Context, s *Service, req QueryRequest, extract func(inventory.Graph) []T) ([]T, ports.Revision, error) {
	snap, err := s.GetSnapshot(ctx, req)
	if err != nil {
		return nil, invresolve.ZeroVal[ports.Revision](), err
	}
	return extract(snap.Graph()), snap.Revision(), nil
}

func (s *Service) GetHost(ctx context.Context, id inventory.HostID, req QueryRequest) (inventory.Host, ports.Revision, error) {
	return getAssetByID(ctx, s, req, "host", id, id.IsValid(), inventory.Graph.Hosts, func(h inventory.Host) bool { return h.ID().Equal(id) })
}

// GetProfile 经 CapInspect 鉴权按 ProfileID 查询复用模板，不存在时返回 ErrAssetNotFound（KeyUCInvProfileNotFound）。
func (s *Service) GetProfile(ctx context.Context, id inventory.ProfileID, req QueryRequest) (z inventory.Profile, rev ports.Revision, err error) {
	if !id.IsValid() {
		closeIfNonNil(req.OperationStream)
		return z, rev, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "profile_id"))
	}
	items, rev, err := listAssets(ctx, s, req, inventory.Graph.Profiles)
	if err != nil {
		return z, rev, err
	}
	if idx := slices.IndexFunc(items, func(p inventory.Profile) bool { return p.ID().Equal(id) }); idx >= 0 {
		return items[idx], rev, nil
	}
	return z, invresolve.ZeroVal[ports.Revision](), domi18n.EF(ErrAssetNotFound, domi18n.KeyUCInvProfileNotFound, domi18n.BoundStr("profile", id.String()))
}

// ResolveAssetCanonicalID 在已通过外层停机校验后执行无副作用只读快照别名归约，供 MCP 写路径在进门控前锁定规范 ID（零幽灵审计，严拒首尾空白）。
func (s *Service) ResolveAssetCanonicalID(ctx context.Context, kind resolver.AssetKind, idOrAlias string) (string, bool, error) {
	if s == nil || !s.valid || s.store == nil || !kind.IsValid() || idOrAlias == "" || strings.TrimSpace(idOrAlias) != idOrAlias {
		return "", false, nil
	}
	snap, err := s.store.Load(ctx)
	if err != nil {
		return "", false, err
	}
	ref, err := resolver.ResolveAssetRef(snap.Graph(), kind, idOrAlias)
	if err != nil {
		return "", false, nil
	}
	return ref.CanonicalID(), true, nil
}

func (s *Service) lookupAssetOffline(ctx context.Context, kind resolver.AssetKind, idOrAlias string) (z resolver.ResolvedAsset, rev ports.Revision, err error) {
	if err = s.checkCtxReady(ctx); err != nil {
		return z, rev, err
	}
	if s.store == nil {
		return z, rev, ErrStoreUnavailable
	}
	if idOrAlias == "" || strings.TrimSpace(idOrAlias) != idOrAlias {
		return z, rev, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "asset_ref"))
	}
	snap, err := s.store.Load(ctx)
	if err == nil {
		z, err = resolver.ResolveAssetRef(snap.Graph(), kind, idOrAlias)
	}
	if err != nil {
		return invresolve.ZeroVal[resolver.ResolvedAsset](), rev, err
	}
	return z, snap.Revision(), nil
}

// LookupNodeOffline 在调用方已通过外层门控鉴权后，单次加载快照并按节点 ID 或别名只读查询托管节点（零嵌套门控与零双重审计）。
func (s *Service) LookupNodeOffline(ctx context.Context, idOrAlias string) (z inventory.Node, rev ports.Revision, err error) {
	ref, rev, err := s.lookupAssetOffline(ctx, resolver.AssetKindNode, idOrAlias)
	if err != nil {
		return z, rev, err
	}
	n, _ := ref.Node().Get()
	return n, rev, nil
}

// LookupHostOffline 在调用方已通过外层门控鉴权后，单次加载快照并按主机 ID 或别名只读查询主机资产（零嵌套门控与零双重审计，供 MCP update/upsert 保留 SyncSource）。
func (s *Service) LookupHostOffline(ctx context.Context, idOrAlias string) (z inventory.Host, rev ports.Revision, err error) {
	ref, rev, err := s.lookupAssetOffline(ctx, resolver.AssetKindHost, idOrAlias)
	if err != nil {
		return z, rev, err
	}
	h, _ := ref.Host().Get()
	return h, rev, nil
}

// LookupIdentityOffline 在调用方已通过外层门控鉴权后，单次加载快照并按身份 ID 只读查询身份资产（零嵌套门控与零双重审计，供 MCP update/upsert 保留 SyncSource）。
func (s *Service) LookupIdentityOffline(ctx context.Context, idOrAlias string) (z inventory.Identity, rev ports.Revision, err error) {
	ref, rev, err := s.lookupAssetOffline(ctx, resolver.AssetKindIdentity, idOrAlias)
	if err != nil {
		return z, rev, err
	}
	ident, _ := ref.Identity().Get()
	return ident, rev, nil
}

// ResolveAssetRef 经 CapInspect 鉴权在指定命名空间（Node / Host / Identity / Profile）内将 ID 或别名归约为规范实体（严拒首尾空白）。
func (s *Service) ResolveAssetRef(ctx context.Context, kind resolver.AssetKind, idOrAlias string, req QueryRequest) (z resolver.ResolvedAsset, rev ports.Revision, err error) {
	if !kind.IsValid() || idOrAlias == "" || strings.TrimSpace(idOrAlias) != idOrAlias {
		closeIfNonNil(req.OperationStream)
		return z, rev, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "asset_ref"))
	}
	snap, err := s.GetSnapshot(ctx, req)
	if err == nil {
		z, err = resolver.ResolveAssetRef(snap.Graph(), kind, idOrAlias)
	}
	if err != nil {
		return invresolve.ZeroVal[resolver.ResolvedAsset](), rev, err
	}
	return z, snap.Revision(), nil
}

// ResolveTargetAuthSubjectsOffline 在外层停机校验后单次只读加载资产快照并委托 resolver.ResolveTargetAuthSubjects 反查目标策略主体；
// 未初始化、无存储或读盘失败时自动退化为空图纯语法提取（零嵌套门控与零存在性泄露）。
func (s *Service) ResolveTargetAuthSubjectsOffline(ctx context.Context, rawTarget string) resolver.TargetAuthResolution {
	var g inventory.Graph
	if s != nil && s.valid && s.store != nil && ctx != nil && ctx.Err() == nil {
		if snap, err := s.store.Load(ctx); err == nil {
			g = snap.Graph()
		}
	}
	return resolver.ResolveTargetAuthSubjects(g, rawTarget)
}

// ResolveSelection 执行全仓唯一多目标选择、并集归约、标签聚合（Node.Tags ∪ Union(Profiles.Tags) ∪ Host.Tags）与零 DNS 集合排除求值；
// 单次快照仅执行一次 store.Load 与索引构建并复用于全部候选解析，彻底消除 N+1 读盘与快照 TOCTOU。
func (s *Service) ResolveSelection(ctx context.Context, req resolver.SelectionRequest) (resolver.SelectionResult, error) {
	if err := s.checkCtxReady(ctx); err != nil {
		return invresolve.ZeroVal[resolver.SelectionResult](), err
	}
	var g inventory.Graph
	var managedIdx *invresolve.ManagedGraphIndex
	if s.store != nil {
		snap, err := s.store.Load(ctx)
		if err != nil {
			return invresolve.ZeroVal[resolver.SelectionResult](), err
		}
		g = snap.Graph()
		managedIdx = invresolve.BuildManagedGraphIndex(g)
	}
	return resolver.ResolveSelection(ctx, g, req, func(c context.Context, targetSpec string, cliOpts option.OptionLayer, allowDNS, allowAdHoc bool) (resolver.ResolvedTargetSummary, error) {
		rt, err := s.resolveTargetWithIndex(c, managedIdx, ResolveTargetRequest{
			Target: targetSpec, CLIOptions: cliOpts, AllowDNSResolve: allowDNS, AllowAdHocRules: allowAdHoc,
		})
		if err != nil {
			return resolver.ResolvedTargetSummary{}, err
		}
		return rt.ToSelectionSummary(targetSpec), nil
	})
}

// LookupHost 经 CapInspect 鉴权按主机 ID 或 Host.Aliases 唯一索引查询主机资产（ADR-018 Host 命名空间）。
func (s *Service) LookupHost(ctx context.Context, idOrAlias string, req QueryRequest) (inventory.Host, ports.Revision, error) {
	ref, rev, err := s.ResolveAssetRef(ctx, resolver.AssetKindHost, idOrAlias, req)
	if err != nil {
		return invresolve.ZeroVal[inventory.Host](), invresolve.ZeroVal[ports.Revision](), err
	}
	h, _ := ref.Host().Get()
	return h, rev, nil
}

func (s *Service) GetIdentity(ctx context.Context, id inventory.IdentityID, req QueryRequest) (inventory.Identity, ports.Revision, error) {
	return getAssetByID(ctx, s, req, "identity", id, id.IsValid(), inventory.Graph.Identities, func(i inventory.Identity) bool { return i.ID().Equal(id) })
}

func (s *Service) GetNode(ctx context.Context, id inventory.NodeID, req QueryRequest) (inventory.Node, ports.Revision, error) {
	return getAssetByID(ctx, s, req, "node", id, id.IsValid(), inventory.Graph.Nodes, func(n inventory.Node) bool { return n.ID().Equal(id) })
}

// LookupNode 经 CapInspect 鉴权按节点 ID 或 Node.Aliases 唯一索引查询托管节点资产。
func (s *Service) LookupNode(ctx context.Context, idOrAlias string, req QueryRequest) (inventory.Node, ports.Revision, error) {
	ref, rev, err := s.ResolveAssetRef(ctx, resolver.AssetKindNode, idOrAlias, req)
	if err != nil {
		return invresolve.ZeroVal[inventory.Node](), invresolve.ZeroVal[ports.Revision](), err
	}
	n, _ := ref.Node().Get()
	return n, rev, nil
}

func getAssetByID[T any, ID fmt.Stringer](ctx context.Context, s *Service, req QueryRequest, kind string, id ID, idValid bool, extract func(inventory.Graph) []T, match func(T) bool) (z T, rev ports.Revision, err error) {
	if !idValid {
		closeIfNonNil(req.OperationStream)
		return z, rev, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", kind+"_id"))
	}
	items, rev, err := listAssets(ctx, s, req, extract)
	if err != nil {
		return z, rev, err
	}
	if idx := slices.IndexFunc(items, match); idx >= 0 {
		return items[idx], rev, nil
	}
	return z, invresolve.ZeroVal[ports.Revision](), domi18n.WrapSentinelDetail(ErrAssetNotFound, nil, kind+" "+id.String())
}

// ValidateDAG 经 CapInspect 鉴权对托管资产图全部节点及复用模板 Profile（含孤立 Profile 虚拟顶点）执行 Tarjan SCC ProxyJump 校验；
// 检测到环路返回 ErrProxyJumpCycle 时保留 DAGReport.Cycles 供调用方诊断。
func (s *Service) ValidateDAG(ctx context.Context, req QueryRequest) (inventory.DAGReport, error) {
	return runInspect(ctx, s, "validate_dag", "validate proxy jump DAG", req.Risk, req.Approval, req.OperationStream, func(c context.Context) (inventory.DAGReport, error) {
		snap, err := s.store.Load(c)
		if err != nil {
			return inventory.DAGReport{}, err
		}
		g := snap.Graph()
		return inventory.ValidateProxyDAG(g.Nodes(), g.Profiles(), s.maxJumpDepth)
	})
}

// CheckSecretReferences 经 CapInspect 鉴权在受权回调内同步快照 6 位置与活跃 Pending 租约，返回指定 Ref 或 StoreID 的全部引用清单。
func (s *Service) CheckSecretReferences(ctx context.Context, req SecretRefCheckRequest) ([]inventory.SecretReference, error) {
	hasRef := req.Ref.IsValid()
	if hasRef == (req.StoreID != "") {
		closeIfNonNil(req.OperationStream)
		return nil, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonOneOfRequired, domi18n.Str("options", "Ref, StoreID"))
	}
	if err := invresolve.ValidateExtraPending(req.ExtraPending); err != nil {
		closeIfNonNil(req.OperationStream)
		return nil, err
	}
	return runInspect(ctx, s, "check_secret_references", "check 6-location secret references", req.Risk, req.Approval, req.OperationStream, func(c context.Context) ([]inventory.SecretReference, error) {
		snap, err := s.store.Load(c)
		if err != nil {
			return nil, err
		}
		pending, err := s.mergePendingRefsExcluding(invresolve.ZeroVal[security.OperationID](), req.ExtraPending)
		if err != nil {
			return nil, err
		}
		if hasRef {
			return snap.Graph().FindSecretReferences(req.Ref, pending...), nil
		}
		return snap.Graph().FindStoreReferences(req.StoreID, pending...), nil
	})
}
