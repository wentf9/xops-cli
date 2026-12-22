package engine

import (
	"bytes"
	"context"
	"encoding/binary"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/foundation/textcodec"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
)

func callInv[A, R any](e *Engine, ctx context.Context, stream *events.OperationStream, fn func(*ucinv.Service, context.Context, A) (R, error), arg A) (R, error) {
	return runOpStream(e, ctx, stream, func(c context.Context) (R, error) { return fn(e.inventory, c, arg) })
}

func callInvItemRev[A, R any](e *Engine, ctx context.Context, stream *events.OperationStream, fn func(*ucinv.Service, context.Context, A) (R, Revision, error), arg A) (R, Revision, error) {
	type res struct {
		item R
		rev  Revision
	}
	out, err := runOpStream(e, ctx, stream, func(c context.Context) (res, error) {
		item, rev, fErr := fn(e.inventory, c, arg)
		return res{item, rev}, fErr
	})
	return out.item, out.rev, err
}

func callInvByID[ID, R any](
	e *Engine,
	ctx context.Context,
	fn func(*ucinv.Service, context.Context, ID, InventoryQueryRequest) (R, Revision, error),
	id ID,
	req InventoryQueryRequest,
) (R, Revision, error) {
	return callInvItemRev(e, ctx, req.OperationStream, func(s *ucinv.Service, c context.Context, q InventoryQueryRequest) (R, Revision, error) {
		return fn(s, c, id, q)
	}, req)
}

//xops:syncclosure
func runDeleteAsset[ID any](e *Engine, ctx context.Context, req DeleteAssetRequest, parse func(string) (ID, error), del func(context.Context, ID) (MutationResult, error)) (MutationResult, error) {
	return runOpStream(e, ctx, req.OperationStream, func(c context.Context) (MutationResult, error) {
		id, err := parse(req.ID)
		if err != nil {
			return algebraic.Zero[MutationResult](), domi18n.WrapSentinel(ErrInvalidRequest, err)
		}
		return del(c, id)
	})
}

func (f *InventoryFacade) GetInventorySnapshot(ctx context.Context, req InventoryQueryRequest) (InventorySnapshot, error) {
	return callInv(f.engine(), ctx, req.OperationStream, (*ucinv.Service).GetSnapshot, req)
}

func (f *InventoryFacade) GetHost(ctx context.Context, id inventory.HostID, req InventoryQueryRequest) (inventory.Host, Revision, error) {
	return callInvByID(f.engine(), ctx, (*ucinv.Service).GetHost, id, req)
}

func (f *InventoryFacade) LookupHost(ctx context.Context, idOrAlias string, req InventoryQueryRequest) (inventory.Host, Revision, error) {
	return callInvByID(f.engine(), ctx, (*ucinv.Service).LookupHost, idOrAlias, req)
}

func (f *InventoryFacade) GetIdentity(ctx context.Context, id inventory.IdentityID, req InventoryQueryRequest) (inventory.Identity, Revision, error) {
	return callInvByID(f.engine(), ctx, (*ucinv.Service).GetIdentity, id, req)
}

func (f *InventoryFacade) GetProfile(ctx context.Context, id inventory.ProfileID, req InventoryQueryRequest) (inventory.Profile, Revision, error) {
	return callInvByID(f.engine(), ctx, (*ucinv.Service).GetProfile, id, req)
}

func (f *InventoryFacade) GetNode(ctx context.Context, id inventory.NodeID, req InventoryQueryRequest) (inventory.Node, Revision, error) {
	return callInvByID(f.engine(), ctx, (*ucinv.Service).GetNode, id, req)
}

func (f *InventoryFacade) LookupNode(ctx context.Context, idOrAlias string, req InventoryQueryRequest) (inventory.Node, Revision, error) {
	return callInvByID(f.engine(), ctx, (*ucinv.Service).LookupNode, idOrAlias, req)
}

func (f *InventoryFacade) ResolveAssetRef(ctx context.Context, kind AssetKind, idOrAlias string, req InventoryQueryRequest) (ResolvedAsset, Revision, error) {
	return callInvItemRev(f.engine(), ctx, req.OperationStream, func(s *ucinv.Service, c context.Context, q InventoryQueryRequest) (ResolvedAsset, Revision, error) {
		return s.ResolveAssetRef(c, kind, idOrAlias, q)
	}, req)
}

func (f *InventoryFacade) ResolveSelection(ctx context.Context, req SelectionRequest) (SelectionResult, error) {
	return callInv(f.engine(), ctx, nil, (*ucinv.Service).ResolveSelection, req)
}

func (f *InventoryFacade) ListHosts(ctx context.Context, req InventoryQueryRequest) ([]inventory.Host, Revision, error) {
	return callInvItemRev(f.engine(), ctx, req.OperationStream, (*ucinv.Service).ListHosts, req)
}

func (f *InventoryFacade) ListIdentities(ctx context.Context, req InventoryQueryRequest) ([]inventory.Identity, Revision, error) {
	return callInvItemRev(f.engine(), ctx, req.OperationStream, (*ucinv.Service).ListIdentities, req)
}

func (f *InventoryFacade) ListProfiles(ctx context.Context, req InventoryQueryRequest) ([]inventory.Profile, Revision, error) {
	return callInvItemRev(f.engine(), ctx, req.OperationStream, (*ucinv.Service).ListProfiles, req)
}

func (f *InventoryFacade) ListNodes(ctx context.Context, req InventoryQueryRequest) ([]inventory.Node, Revision, error) {
	return callInvItemRev(f.engine(), ctx, req.OperationStream, (*ucinv.Service).ListNodes, req)
}

func (f *InventoryFacade) CreateHost(ctx context.Context, req HostMutationRequest) (MutationResult, error) {
	return callInv(f.engine(), ctx, req.OperationStream, (*ucinv.Service).CreateHost, req)
}

func (f *InventoryFacade) UpdateHost(ctx context.Context, req HostMutationRequest) (MutationResult, error) {
	return callInv(f.engine(), ctx, req.OperationStream, (*ucinv.Service).UpdateHost, req)
}

func (f *InventoryFacade) DeleteHost(ctx context.Context, req DeleteAssetRequest) (MutationResult, error) {
	e := f.engine()
	return runDeleteAsset(e, ctx, req, inventory.ParseHostID, func(c context.Context, id inventory.HostID) (MutationResult, error) {
		return e.inventory.DeleteHost(c, ucinv.DeleteHostRequest{
			ID:               id,
			ExpectedRevision: req.ExpectedRevision,
			ScopeSummary:     req.ScopeSummary,
			Risk:             req.Risk,
			Approver:         req.Approver,
			OperationStream:  req.OperationStream,
		})
	})
}

func (f *InventoryFacade) CreateIdentity(ctx context.Context, req IdentityMutationRequest) (MutationResult, error) {
	return callInv(f.engine(), ctx, req.OperationStream, (*ucinv.Service).CreateIdentity, req)
}

func (f *InventoryFacade) UpdateIdentity(ctx context.Context, req IdentityMutationRequest) (MutationResult, error) {
	return callInv(f.engine(), ctx, req.OperationStream, (*ucinv.Service).UpdateIdentity, req)
}

func (f *InventoryFacade) DeleteIdentity(ctx context.Context, req DeleteAssetRequest) (MutationResult, error) {
	e := f.engine()
	return runDeleteAsset(e, ctx, req, inventory.ParseIdentityID, func(c context.Context, id inventory.IdentityID) (MutationResult, error) {
		return e.inventory.DeleteIdentity(c, ucinv.DeleteIdentityRequest{
			ID:                         id,
			ExpectedRevision:           req.ExpectedRevision,
			DeleteUnusedSecrets:        req.DeleteUnusedSecrets,
			RequireSecretsUnreferenced: req.RequireSecretsUnreferenced,
			ExtraPending:               req.ExtraPending,
			ScopeSummary:               req.ScopeSummary,
			Risk:                       req.Risk,
			Approver:                   req.Approver,
			OperationStream:            req.OperationStream,
		})
	})
}

func (f *InventoryFacade) CreateProfile(ctx context.Context, req ProfileMutationRequest) (MutationResult, error) {
	return callInv(f.engine(), ctx, req.OperationStream, (*ucinv.Service).CreateProfile, req)
}

func (f *InventoryFacade) UpdateProfile(ctx context.Context, req ProfileMutationRequest) (MutationResult, error) {
	return callInv(f.engine(), ctx, req.OperationStream, (*ucinv.Service).UpdateProfile, req)
}

func (f *InventoryFacade) UpsertProfile(ctx context.Context, req ProfileMutationRequest) (MutationResult, error) {
	return callInv(f.engine(), ctx, req.OperationStream, (*ucinv.Service).UpsertProfile, req)
}

func (f *InventoryFacade) DeleteProfile(ctx context.Context, req DeleteAssetRequest) (MutationResult, error) {
	e := f.engine()
	return runDeleteAsset(e, ctx, req, inventory.ParseProfileID, func(c context.Context, id inventory.ProfileID) (MutationResult, error) {
		return e.inventory.DeleteProfile(c, ucinv.DeleteProfileRequest{
			ID:                         id,
			ExpectedRevision:           req.ExpectedRevision,
			DeleteUnusedSecrets:        req.DeleteUnusedSecrets,
			RequireSecretsUnreferenced: req.RequireSecretsUnreferenced,
			ExtraPending:               req.ExtraPending,
			ScopeSummary:               req.ScopeSummary,
			Risk:                       req.Risk,
			Approver:                   req.Approver,
			OperationStream:            req.OperationStream,
		})
	})
}

func (f *InventoryFacade) BatchAttachProfile(ctx context.Context, req BatchProfileRequest) (BatchProfileResult, error) {
	return callInv(f.engine(), ctx, req.OperationStream, (*ucinv.Service).BatchAttachProfile, req)
}

func (f *InventoryFacade) BatchDetachProfile(ctx context.Context, req BatchProfileRequest) (BatchProfileResult, error) {
	return callInv(f.engine(), ctx, req.OperationStream, (*ucinv.Service).BatchDetachProfile, req)
}

func (f *InventoryFacade) SetDefaultIdentity(ctx context.Context, req SetDefaultIdentityRequest) (MutationResult, error) {
	return callInv(f.engine(), ctx, req.OperationStream, (*ucinv.Service).SetDefaultIdentity, req)
}

func (f *InventoryFacade) CreateNode(ctx context.Context, req NodeMutationRequest) (MutationResult, error) {
	return callInv(f.engine(), ctx, req.OperationStream, (*ucinv.Service).CreateNode, req)
}

func (f *InventoryFacade) UpdateNode(ctx context.Context, req NodeMutationRequest) (MutationResult, error) {
	return callInv(f.engine(), ctx, req.OperationStream, (*ucinv.Service).UpdateNode, req)
}

func (f *InventoryFacade) RenameNode(ctx context.Context, req RenameNodeRequest) (RenameNodeResult, error) {
	return callInv(f.engine(), ctx, req.OperationStream, (*ucinv.Service).RenameNode, req)
}

func (f *InventoryFacade) DeleteNode(ctx context.Context, req DeleteAssetRequest) (MutationResult, error) {
	e := f.engine()
	return runDeleteAsset(e, ctx, req, inventory.ParseNodeID, func(c context.Context, id inventory.NodeID) (MutationResult, error) {
		return e.inventory.DeleteNode(c, ucinv.DeleteNodeRequest{
			ID:                         id,
			ExpectedRevision:           req.ExpectedRevision,
			DeleteUnusedSecrets:        req.DeleteUnusedSecrets,
			RequireSecretsUnreferenced: req.RequireSecretsUnreferenced,
			PruneOrphanedEntities:      req.PruneOrphanedEntities,
			ExtraPending:               req.ExtraPending,
			ScopeSummary:               req.ScopeSummary,
			Risk:                       req.Risk,
			Approver:                   req.Approver,
			OperationStream:            req.OperationStream,
		})
	})
}

func (f *InventoryFacade) BatchDeleteNodes(ctx context.Context, req BatchDeleteNodesRequest) (MutationResult, error) {
	e := f.engine()
	return runOpStream(e, ctx, req.OperationStream, func(c context.Context) (MutationResult, error) {
		if len(req.IDs) == 0 {
			return algebraic.Zero[MutationResult](), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "IDs"))
		}
		ids := make([]inventory.NodeID, 0, len(req.IDs))
		for _, raw := range req.IDs {
			id, err := inventory.ParseNodeID(raw)
			if err != nil {
				return algebraic.Zero[MutationResult](), domi18n.WrapSentinel(ErrInvalidRequest, err)
			}
			ids = append(ids, id)
		}
		return e.inventory.BatchDeleteNodes(c, ucinv.BatchDeleteNodesRequest{
			IDs:                        ids,
			ExpectedRevision:           req.ExpectedRevision,
			DeleteUnusedSecrets:        req.DeleteUnusedSecrets,
			RequireSecretsUnreferenced: req.RequireSecretsUnreferenced,
			PruneOrphanedEntities:      req.PruneOrphanedEntities,
			ExtraPending:               req.ExtraPending,
			ScopeSummary:               req.ScopeSummary,
			Risk:                       req.Risk,
			Approver:                   req.Approver,
			OperationStream:            req.OperationStream,
		})
	})
}

func (f *InventoryFacade) ValidateDAG(ctx context.Context, req InventoryQueryRequest) (inventory.DAGReport, error) {
	return callInv(f.engine(), ctx, req.OperationStream, (*ucinv.Service).ValidateDAG, req)
}

func (f *InventoryFacade) CheckSecretReferences(ctx context.Context, req SecretRefCheckRequest) ([]inventory.SecretReference, error) {
	return callInv(f.engine(), ctx, req.OperationStream, (*ucinv.Service).CheckSecretReferences, req)
}

func (f *InventoryFacade) InventoryDoctor(ctx context.Context, req InventoryDoctorRequest) (InventoryDoctorRep, error) {
	return callInv(f.engine(), ctx, req.OperationStream, (*ucinv.Service).Doctor, req)
}

func (f *InventoryFacade) SupportedImportFormats() []string {
	e := f.engine()
	if e == nil || !e.initialized {
		return nil
	}
	return e.inventory.SupportedImportFormats()
}

func (f *InventoryFacade) PlanImport(ctx context.Context, req ImportRequest) (ImportPreview, error) {
	return callInv(f.engine(), ctx, req.OperationStream, (*ucinv.Service).PlanImport, toImportSourceReq(req))
}

func (f *InventoryFacade) ApplyImport(ctx context.Context, req ImportRequest) (ImportResult, error) {
	return callInv(f.engine(), ctx, req.OperationStream, (*ucinv.Service).ApplyImport, ucinv.ApplyImportRequest{
		Source:           toImportSourceReq(req),
		ExpectedRevision: req.ExpectedRevision,
		DryRun:           req.DryRun,
		ScopeSummary:     req.ScopeSummary,
	})
}

func toImportSourceReq(req ImportRequest) ucinv.ImportSourceRequest {
	return ucinv.ImportSourceRequest{
		Format: req.Format, SourceName: req.SourceName, Reader: req.Reader,
		FilePath: req.FilePath, FollowIncludes: req.FollowIncludes, SymlinkPolicy: req.SymlinkPolicy,
		SyncMode: req.SyncMode, SyncScope: req.SyncScope, MergePolicy: req.MergePolicy,
		Bundle: req.Bundle, IgnoreUnknownColumns: req.IgnoreUnknownColumns, ColumnMap: req.ColumnMap,
		DefaultProfiles: req.DefaultProfiles, DefaultIdentity: req.DefaultIdentity,
		DefaultAuthKind: req.DefaultAuthKind, DefaultUser: req.DefaultUser, Sheet: req.Sheet,
		Risk: req.Risk, Approver: req.Approver, OperationStream: req.OperationStream,
	}
}

// DecodeImportSample decodes a bounded import sniff sample from UTF-8, UTF-8-BOM,
// UTF-16LE/BE-BOM, or strict GB18030/GBK (tolerating a truncated trailing multibyte sequence).
func DecodeImportSample(raw []byte) (string, bool) {
	if len(raw) == 0 {
		return "", true
	}
	if bytes.HasPrefix(raw, []byte{0xEF, 0xBB, 0xBF}) {
		return decodeSampleUTF8Only(raw[3:])
	}
	if bytes.HasPrefix(raw, []byte{0xFF, 0xFE}) {
		return decodeSampleUTF16(raw[2:], binary.LittleEndian)
	}
	if bytes.HasPrefix(raw, []byte{0xFE, 0xFF}) {
		return decodeSampleUTF16(raw[2:], binary.BigEndian)
	}
	return decodeSampleUTF8OrGB(raw)
}

func decodeSampleUTF8Only(raw []byte) (string, bool) {
	if bytes.IndexByte(raw, 0) >= 0 {
		return "", false
	}
	if utf8.Valid(raw) {
		return string(raw), true
	}
	maxDrop := min(utf8.UTFMax-1, len(raw)-1)
	for drop := 1; drop <= maxDrop; drop++ {
		cut := len(raw) - drop
		if utf8.RuneStart(raw[cut]) && !utf8.FullRune(raw[cut:]) && utf8.Valid(raw[:cut]) {
			return string(raw[:cut]), true
		}
	}
	return "", false
}

func decodeSampleUTF8OrGB(raw []byte) (string, bool) {
	if bytes.IndexByte(raw, 0) >= 0 {
		return "", false
	}
	if utf8.Valid(raw) {
		return string(raw), true
	}
	res := textcodec.DecodeWirePrefix(raw)
	if res.Lossy {
		return "", false
	}
	return res.Text, true
}

func decodeSampleUTF16(payload []byte, bo binary.ByteOrder) (string, bool) {
	if len(payload)%2 != 0 {
		if len(payload) < 2 {
			return "", false
		}
		payload = payload[:len(payload)-1]
	}
	var out []byte
	for i := 0; i < len(payload); i += 2 {
		u := bo.Uint16(payload[i:])
		if u == 0 {
			return "", false
		}
		r := rune(u)
		if utf16.IsSurrogate(r) {
			if i+2 >= len(payload) {
				break
			}
			dec := utf16.DecodeRune(r, rune(bo.Uint16(payload[i+2:])))
			if dec == utf8.RuneError {
				return "", false
			}
			r = dec
			i += 2
		}
		out = utf8.AppendRune(out, r)
	}
	return string(out), true
}

func (f *InventoryFacade) EnrollEncryptedPrivateKeyIdentity(ctx context.Context, req EnrollEncryptedPrivateKeyRequest) (EnrollEncryptedPrivateKeyResult, error) {
	return callInv(f.engine(), ctx, req.OperationStream, (*ucinv.Service).EnrollEncryptedPrivateKeyIdentity, req)
}

func (f *InventoryFacade) EnrollEncryptedPrivateKeyIdentityFromBytes(ctx context.Context, req EnrollEncryptedPrivateKeyRequest, rawPassphrase []byte) (EnrollEncryptedPrivateKeyResult, error) {
	e := f.engine()
	return runOpStream(e, ctx, req.OperationStream, func(c context.Context) (EnrollEncryptedPrivateKeyResult, error) {
		return e.inventory.EnrollEncryptedPrivateKeyIdentityFromBytes(c, req, rawPassphrase)
	})
}

func (f *InventoryFacade) EnrollEncryptedPrivateKeyIdentityWithSecret(ctx context.Context, req EnrollEncryptedPrivateKeyRequest,
	//xops:borrowed
	passphrase *secret.SecretBox,
) (EnrollEncryptedPrivateKeyResult, error) {
	e := f.engine()
	return runOpStream(e, ctx, req.OperationStream, func(c context.Context) (EnrollEncryptedPrivateKeyResult, error) {
		return e.inventory.EnrollEncryptedPrivateKeyIdentityWithSecret(c, req, passphrase)
	})
}

func (f *InventoryFacade) UpsertManagedNodeBundle(ctx context.Context, req UpsertManagedNodeBundleRequest) (MutationResult, error) {
	return callInv(f.engine(), ctx, req.OperationStream, (*ucinv.Service).UpsertManagedNodeBundle, req)
}

func (f *InventoryFacade) RememberTarget(ctx context.Context, req RememberTargetRequest) (RememberTargetResult, error) {
	return callInv(f.engine(), ctx, req.OperationStream, (*ucinv.Service).RememberTarget, req)
}
