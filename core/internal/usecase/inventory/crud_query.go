package inventory

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/inventory/internal/invresolve"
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
	// SecretRefCheckRequest 描述全图 5 位置与 Pending 凭据引用检查请求（Ref 与 StoreID 二选一）。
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

// LookupHost 经 CapInspect 鉴权按主机 ID 或 Host.Aliases 唯一索引查询主机资产（ADR-018 Host 命名空间）。
func (s *Service) LookupHost(ctx context.Context, idOrAlias string, req QueryRequest) (inventory.Host, ports.Revision, error) {
	key := strings.TrimSpace(idOrAlias)
	if key == "" {
		closeIfNonNil(req.OperationStream)
		return invresolve.ZeroVal[inventory.Host](), invresolve.ZeroVal[ports.Revision](), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "host"))
	}
	snap, err := s.GetSnapshot(ctx, req)
	if err != nil {
		return invresolve.ZeroVal[inventory.Host](), invresolve.ZeroVal[ports.Revision](), err
	}
	if h, ok := snap.Graph().LookupHost(key); ok {
		return h, snap.Revision(), nil
	}
	return invresolve.ZeroVal[inventory.Host](), invresolve.ZeroVal[ports.Revision](), domi18n.WrapSentinelDetail(ErrAssetNotFound, nil, "host "+key)
}

func (s *Service) GetIdentity(ctx context.Context, id inventory.IdentityID, req QueryRequest) (inventory.Identity, ports.Revision, error) {
	return getAssetByID(ctx, s, req, "identity", id, id.IsValid(), inventory.Graph.Identities, func(i inventory.Identity) bool { return i.ID().Equal(id) })
}

func (s *Service) GetNode(ctx context.Context, id inventory.NodeID, req QueryRequest) (inventory.Node, ports.Revision, error) {
	return getAssetByID(ctx, s, req, "node", id, id.IsValid(), inventory.Graph.Nodes, func(n inventory.Node) bool { return n.ID().Equal(id) })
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

// ValidateDAG 经 CapInspect 鉴权对托管资产图与全部 OpenSSH 虚拟主机执行跨命名空间 Tarjan SCC ProxyJump 校验；
// 检测到环路返回 ErrProxyJumpCycle 时保留 DAGReport.Cycles 供调用方诊断。
func (s *Service) ValidateDAG(ctx context.Context, req QueryRequest) (inventory.DAGReport, error) {
	return runInspect(ctx, s, "validate_dag", "validate cross-namespace proxy DAG", req.Risk, req.Approval, req.OperationStream, func(c context.Context) (inventory.DAGReport, error) {
		snap, err := s.store.Load(c)
		if err != nil {
			return inventory.DAGReport{}, err
		}
		openSSH, err := s.collectOpenSSHJumpNodes(c)
		if err != nil {
			return inventory.DAGReport{}, err
		}
		return inventory.ValidateProxyDAG(snap.Graph().Nodes(), openSSH, s.maxJumpDepth)
	})
}

// CheckSecretReferences 经 CapInspect 鉴权在受权回调内同步快照 5 位置与活跃 Pending 租约，返回指定 Ref 或 StoreID 的全部引用清单。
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
	return runInspect(ctx, s, "check_secret_references", "check 5-location secret references", req.Risk, req.Approval, req.OperationStream, func(c context.Context) ([]inventory.SecretReference, error) {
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
