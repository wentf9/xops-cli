package invmutate

import (
	"context"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/inventory/internal/invresolve"
	"github.com/wentf9/xops-cli/core/ports"
)

type PreparedImportSource struct {
	Bundle         inventory.ImportBundle
	SyncMode       inventory.ImportSyncMode
	SyncScope      algebraic.Option[inventory.SyncScope]
	MergePolicy    algebraic.Option[inventory.ImportMergePolicy]
	FollowIncludes bool
	SymlinkPolicy  pathalg.SymlinkPolicy
	Format         string
	SourceName     string
	FilePath       string
}

func ValidateImportRequest(req ImportSourceRequest, expRev algebraic.Option[ports.Revision], strictAgentOrMCP bool) (inventory.ImportSyncMode, error) {
	mode, err := invresolve.NormalizeImportSyncMode(req.SyncMode)
	if err != nil {
		return inventory.ImportSyncInvalid, err
	}
	if strictAgentOrMCP {
		if req.FilePath.IsSome() || req.FollowIncludes || req.SymlinkPolicy != pathalg.SymlinkReject {
			return inventory.ImportSyncInvalid, domi18n.EF(gate.ErrAuthorizationDenied, domi18n.KeyUCInvImportFileForbidden)
		}
		if mode == inventory.ImportSyncPrune {
			return inventory.ImportSyncInvalid, domi18n.EF(gate.ErrAuthorizationDenied, domi18n.KeyUCInvSyncPruneForbidden)
		}
	}
	return invresolve.ValidateImportSource(invresolve.ImportSourceSpec{
		Format: req.Format, HasReader: req.Reader != nil, FilePath: req.FilePath,
		FollowIncludes: req.FollowIncludes, SymlinkPolicy: req.SymlinkPolicy, SyncMode: mode, SyncScope: req.SyncScope,
		MergePolicy: req.MergePolicy, Bundle: req.Bundle, ExpectedRevision: expRev,
	})
}

func ResolveImportBundle(
	ctx context.Context,
	importers map[string]ports.FormatImporter,
	req ImportSourceRequest,
	mode inventory.ImportSyncMode,
) (PreparedImportSource, error) {
	prep := PreparedImportSource{
		SyncMode: mode, SyncScope: req.SyncScope, MergePolicy: req.MergePolicy,
		FollowIncludes: req.FollowIncludes, SymlinkPolicy: req.SymlinkPolicy,
		Format: strings.ToLower(strings.TrimSpace(req.Format)), SourceName: req.SourceName,
	}
	if b, ok := req.Bundle.Get(); ok {
		prep.Bundle = b
		return prep, nil
	}
	imp, ok := importers[prep.Format]
	if !ok {
		return PreparedImportSource{}, domi18n.EF(invresolve.ErrUnknownImportFormat, domi18n.KeyUCInvUnknownImportFmtVal, domi18n.BoundStr("format", prep.Format))
	}
	bundle, err := loadBundleFromImporter(ctx, imp, req, &prep)
	if err != nil {
		return PreparedImportSource{}, err
	}
	if !bundle.IsValid() {
		return PreparedImportSource{}, domi18n.EF(inventory.ErrInvalidImportBundle, domi18n.KeyUCInvImportBundleInvalid, domi18n.BoundStr("format", prep.Format))
	}
	prep.Bundle = bundle
	return prep, nil
}

func loadBundleFromImporter(ctx context.Context, imp ports.FormatImporter, req ImportSourceRequest, prep *PreparedImportSource) (inventory.ImportBundle, error) {
	fp, hasFile := req.FilePath.Get()
	if !hasFile {
		streamSource := ""
		if sc, ok := prep.SyncScope.Get(); ok {
			streamSource = sc.SourceKey()
		}
		return imp.Import(ctx, streamSource, req.Reader)
	}
	prep.FilePath = fp.String()
	syncKey := ""
	if sc, hasSC := req.SyncScope.Get(); hasSC {
		syncKey = sc.SourceKey()
	} else if prep.SyncMode != inventory.ImportSyncAddOnly {
		sc, err := inventory.NewSyncScope(prep.Format, fp.String())
		if err != nil {
			return algebraic.Zero[inventory.ImportBundle](), domi18n.WrapSentinel(invresolve.ErrInvalidRequest, err)
		}
		prep.SyncScope = algebraic.Some(sc)
		syncKey = sc.SourceKey()
	}
	fileOpts, err := ports.NewFileImportOptions(ports.FileImportOptionsSpec{
		FollowIncludes: req.FollowIncludes, SyncSourceKey: syncKey, SymlinkPolicy: req.SymlinkPolicy,
	})
	if err != nil {
		return algebraic.Zero[inventory.ImportBundle](), domi18n.WrapSentinel(invresolve.ErrInvalidRequest, err)
	}
	return ports.ImportFromFile(ctx, imp, fp, fileOpts)
}
