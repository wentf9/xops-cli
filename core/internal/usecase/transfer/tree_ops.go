package transfer

import (
	"cmp"
	"context"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/internal/xfrcore"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/internal/xfrtree"
	"github.com/wentf9/xops-cli/core/ports"
)

func (s *Service) RemoveTree(ctx context.Context, req RemoveTreeRequest) (RemoveTreeResult, error) {
	defer closeStream(req.OperationStream)
	hop, e1 := s.validateBaseCall(ctx, req.CallBase)
	e2 := xfrtree.ValidateRemoveTarget(req.Path)
	maxEntries, e3 := xfrtree.ResolveMaxRemoveEntries(req.MaxEntries)
	if err := cmp.Or(e1, e2, e3); err != nil {
		return RemoveTreeResult{}, err
	}
	spec := authOpSpec{
		base: req.CallBase, targetHop: hop, tool: "sftp", action: "remove_tree",
		recursivePaths: []pathalg.RemotePath{req.Path}, defaultRisk: security.RiskDangerous,
		summary: "sftp remove_tree " + req.Path.String(), canonicalize: true,
	}
	return runAuthorizedRemoteFS[security.CapFileMut](ctx, s, spec, func(
		opCtx context.Context,
		auth gate.Authorized[security.CapFileMut],
		rfs ports.RemoteFSPort,
		_ *xfrcore.Emitter,
	) (RemoveTreeResult, error) {
		return xfrtree.RemoveRemoteTree(opCtx, s.strictPaths(), auth.Binding(), rfs, req.Path, maxEntries)
	})
}

func (s *Service) CopyTree(ctx context.Context, req CopyRemoteTreeRequest) (CopyRemoteTreeResult, error) {
	defer closeStream(req.OperationStream)
	hop, e1 := s.validateBaseCall(ctx, req.CallBase)
	var pathErr error
	if !req.SrcPath.IsValid() || !req.DstPath.IsValid() {
		pathErr = domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "SrcPath/DstPath"))
	}
	cs, e2 := xfrcore.ResolveRelayChunkSize(req.ChunkSize)
	maxFiles, maxBytes, e3 := xfrcore.ResolveRecursiveLimits(req.MaxFiles, req.MaxTotalBytes)
	ovPol, e4 := s.resolveWriteOverwritePolicy(hop, req.OverwritePolicy, req.NoClobber, req.ExpectedAnchor.IsSome())
	effNoClobber := xfrcore.EffectiveNoClobber(ovPol, req.NoClobber)
	renameSpec, e5 := ports.NewRemoteRenameSpec(ports.RemoteRenameSpecInput{ExpectedAnchor: req.ExpectedAnchor, NoClobber: effNoClobber})
	symPol, e6 := xfrtree.ResolveCopyTreeSymlinkPolicy(req.SymlinkPolicy, req.SrcPath)
	if err := cmp.Or(e1, pathErr, e2, e3, e4, e5, e6); err != nil {
		return CopyRemoteTreeResult{}, err
	}
	expandBase := ""
	if req.ExpandIntoDir {
		if b, ok := req.SrcPath.Base(); ok {
			expandBase = b.String()
		}
	}
	spec := authOpSpec{
		base: req.CallBase, targetHop: hop, tool: "sftp", action: "copy_tree",
		recursivePaths: []pathalg.RemotePath{req.SrcPath, req.DstPath},
		expandTarget:   algebraic.OrZero(expandBase != "", req.DstPath),
		expandBase:     expandBase,
		defaultRisk:    security.RiskModerate,
		summary:        "sftp copy_tree " + req.SrcPath.String() + " -> " + req.DstPath.String(),
		canonicalize:   true,
	}
	return runAuthorizedRemoteFS[security.CapFileMut](ctx, s, spec, func(
		opCtx context.Context,
		auth gate.Authorized[security.CapFileMut],
		rfs ports.RemoteFSPort,
		emitter *xfrcore.Emitter,
	) (CopyRemoteTreeResult, error) {
		buildStage := func(dst pathalg.RemotePath) (pathalg.RemotePath, error) { return s.buildUploadStagePath(dst, false) }
		return xfrtree.CopyRemoteTree(opCtx, rfs, emitter, xfrtree.CopyRemoteTreeParams{
			SrcPath: req.SrcPath, DstPath: req.DstPath, ExpandIntoDir: req.ExpandIntoDir,
			NoClobber: effNoClobber, OverwritePolicy: ovPol, Interaction: s.interaction, OverwritePrompt: req.OverwritePrompt,
			PreserveMode: req.PreserveMode, PreserveTimes: req.PreserveTimes,
			SymlinkPolicy: symPol, ChunkSize: cs, MaxFiles: maxFiles, MaxBytes: maxBytes,
			RenameSpec: renameSpec, ExpectedAnchor: req.ExpectedAnchor,
			OpID: auth.OperationID(), StartedAt: s.clock.Now().UTC().Round(0),
			StrictPaths: s.strictPaths(), Binding: auth.Binding(), BuildStagePath: buildStage,
		})
	})
}
