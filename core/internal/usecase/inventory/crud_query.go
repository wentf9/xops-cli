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
	"github.com/wentf9/xops-cli/core/internal/usecase/inventory/internal/invresolve"
	"github.com/wentf9/xops-cli/core/internal/usecase/resolver"
	"github.com/wentf9/xops-cli/core/ports"
)

type (
	QueryRequest struct {
		Risk            algebraic.Option[security.RiskLevel]
		Approver        ports.ApprovalPort
		OperationStream *events.OperationStream
	}
	SecretRefCheckRequest struct {
		Ref             secret.Ref
		StoreID         string
		ExtraPending    []inventory.PendingSecretRef
		Risk            algebraic.Option[security.RiskLevel]
		Approver        ports.ApprovalPort
		OperationStream *events.OperationStream
	}
)

func (s *Service) GetSnapshot(ctx context.Context, req QueryRequest) (ports.InventorySnapshot, error) {
	return runInspect(ctx, s, "get_snapshot", "load inventory snapshot", req.Risk, req.Approver, req.OperationStream, func(c context.Context) (ports.InventorySnapshot, error) {
		return s.store.Load(c)
	})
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
		return nil, algebraic.Zero[ports.Revision](), err
	}
	return extract(snap.Graph()), snap.Revision(), nil
}

func (s *Service) GetHost(ctx context.Context, id inventory.HostID, req QueryRequest) (inventory.Host, ports.Revision, error) {
	return getAssetByID(ctx, s, req, "host", id, id.IsValid(), inventory.Graph.Hosts, func(h inventory.Host) bool { return h.ID().Equal(id) })
}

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
	return z, algebraic.Zero[ports.Revision](), domi18n.EF(ErrAssetNotFound, domi18n.KeyUCInvProfileNotFound, domi18n.BoundStr("profile", id.String()))
}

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
		return algebraic.Zero[resolver.ResolvedAsset](), rev, err
	}
	return z, snap.Revision(), nil
}

func (s *Service) LookupNodeOffline(ctx context.Context, idOrAlias string) (z inventory.Node, rev ports.Revision, err error) {
	ref, rev, err := s.lookupAssetOffline(ctx, resolver.AssetKindNode, idOrAlias)
	if err != nil {
		return z, rev, err
	}
	n, _ := ref.Node().Get()
	return n, rev, nil
}

func (s *Service) LookupHostOffline(ctx context.Context, idOrAlias string) (z inventory.Host, rev ports.Revision, err error) {
	ref, rev, err := s.lookupAssetOffline(ctx, resolver.AssetKindHost, idOrAlias)
	if err != nil {
		return z, rev, err
	}
	h, _ := ref.Host().Get()
	return h, rev, nil
}

func (s *Service) LookupIdentityOffline(ctx context.Context, idOrAlias string) (z inventory.Identity, rev ports.Revision, err error) {
	ref, rev, err := s.lookupAssetOffline(ctx, resolver.AssetKindIdentity, idOrAlias)
	if err != nil {
		return z, rev, err
	}
	ident, _ := ref.Identity().Get()
	return ident, rev, nil
}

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
		return algebraic.Zero[resolver.ResolvedAsset](), rev, err
	}
	return z, snap.Revision(), nil
}

func (s *Service) ResolveTargetAuthSubjectsOffline(ctx context.Context, rawTarget string) resolver.TargetAuthResolution {
	var g inventory.Graph
	if s != nil && s.valid && s.store != nil && ctx != nil && ctx.Err() == nil {
		if snap, err := s.store.Load(ctx); err == nil {
			g = snap.Graph()
		}
	}
	return resolver.ResolveTargetAuthSubjects(g, rawTarget)
}

func (s *Service) ResolveSelection(ctx context.Context, req resolver.SelectionRequest) (resolver.SelectionResult, error) {
	if err := s.checkCtxReady(ctx); err != nil {
		return algebraic.Zero[resolver.SelectionResult](), err
	}
	var g inventory.Graph
	var managedIdx *invresolve.ManagedGraphIndex
	if s.store != nil {
		snap, err := s.store.Load(ctx)
		if err != nil {
			return algebraic.Zero[resolver.SelectionResult](), err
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

func (s *Service) LookupHost(ctx context.Context, idOrAlias string, req QueryRequest) (inventory.Host, ports.Revision, error) {
	ref, rev, err := s.ResolveAssetRef(ctx, resolver.AssetKindHost, idOrAlias, req)
	if err != nil {
		return algebraic.Zero[inventory.Host](), algebraic.Zero[ports.Revision](), err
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

func (s *Service) LookupNode(ctx context.Context, idOrAlias string, req QueryRequest) (inventory.Node, ports.Revision, error) {
	ref, rev, err := s.ResolveAssetRef(ctx, resolver.AssetKindNode, idOrAlias, req)
	if err != nil {
		return algebraic.Zero[inventory.Node](), algebraic.Zero[ports.Revision](), err
	}
	n, _ := ref.Node().Get()
	return n, rev, nil
}

func getAssetByID[T any, ID fmt.Stringer](
	ctx context.Context,
	s *Service,
	req QueryRequest,
	kind string,
	id ID,
	idValid bool,
	extract func(inventory.Graph) []T,
	match func(T) bool,
) (z T, rev ports.Revision, err error) {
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
	return z, algebraic.Zero[ports.Revision](), domi18n.WrapSentinelDetail(ErrAssetNotFound, nil, kind+" "+id.String())
}

func (s *Service) ValidateDAG(ctx context.Context, req QueryRequest) (inventory.DAGReport, error) {
	return runInspect(ctx, s, "validate_dag", "validate proxy jump DAG", req.Risk, req.Approver, req.OperationStream, func(c context.Context) (inventory.DAGReport, error) {
		snap, err := s.store.Load(c)
		if err != nil {
			return inventory.DAGReport{}, err
		}
		g := snap.Graph()
		return inventory.ValidateProxyDAG(g.Nodes(), g.Profiles(), s.maxJumpDepth)
	})
}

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
	return runInspect(ctx,
		s,
		"check_secret_references",
		"check 6-location secret references",
		req.Risk,
		req.Approver,
		req.OperationStream,
		func(c context.Context) ([]inventory.SecretReference, error) {
			snap, err := s.store.Load(c)
			if err != nil {
				return nil, err
			}
			pending, err := s.mergePendingRefsExcluding(algebraic.Zero[security.OperationID](), req.ExtraPending)
			if err != nil {
				return nil, err
			}
			if hasRef {
				return snap.Graph().FindSecretReferences(req.Ref, pending...), nil
			}
			return snap.Graph().FindStoreReferences(req.StoreID, pending...), nil
		})
}
