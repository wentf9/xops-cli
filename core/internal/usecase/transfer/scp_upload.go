package transfer

import (
	"cmp"
	"context"
	"errors"
	"io/fs"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/remotecanon"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/internal/xfrcore"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/internal/xfrtree"
	"github.com/wentf9/xops-cli/core/ports"
)

type uploadExecParams struct {
	req                   SCPUploadRequest
	finalDest, stagePath  pathalg.RemotePath
	renameSpec            ports.RemoteRenameSpec
	overwritePolicy       OverwritePolicy
	perm                  fs.FileMode
	applyPerm             bool
	chunkSize             int64
	concurrency, maxFiles int
	maxBytes              uint64
	transferID            security.OperationID
	startedAt             time.Time
}

func (s *Service) SCPUpload(ctx context.Context, req SCPUploadRequest) (SCPUploadResult, error) {
	defer closeStream(req.OperationStream)
	hop, params, err := s.validateSCPUploadRequest(ctx, req)
	if err != nil {
		return SCPUploadResult{}, err
	}
	var paths, recPaths []pathalg.RemotePath
	if req.Recursive {
		recPaths = []pathalg.RemotePath{req.RemoteDest}
	} else {
		paths = []pathalg.RemotePath{req.RemoteDest}
	}
	expandBase := ""
	if req.ExpandIntoDir {
		expandBase = req.Source.BaseName()
	}
	spec := authOpSpec{
		base: req.CallBase, targetHop: hop, tool: "scp", action: "upload",
		paths: paths, recursivePaths: recPaths,
		expandBase: expandBase, defaultRisk: security.RiskModerate,
		summary: "scp upload -> " + req.RemoteDest.String(), canonicalize: true,
	}
	return runAuthorizedRemoteFS[security.CapTransfer](ctx, s, spec, func(
		opCtx context.Context,
		auth gate.Authorized[security.CapTransfer],
		rfs ports.RemoteFSPort,
		emitter *xfrcore.Emitter,
	) (SCPUploadResult, error) {
		params.transferID, params.startedAt = auth.OperationID(), s.clock.Now().UTC().Round(0)
		if req.Recursive {
			return s.executeRecursiveSCPUpload(opCtx, auth.Binding(), rfs, emitter, params)
		}
		return s.executeSingleSCPUpload(opCtx, auth.Binding(), rfs, emitter, params)
	})
}

func (s *Service) executeSingleSCPUpload(ctx context.Context, binding security.OperationBinding, rfs ports.RemoteFSPort, emitter *xfrcore.Emitter, params uploadExecParams) (SCPUploadResult, error) {
	req := params.req
	finalDest, err := remotecanon.ResolveUploadTarget(ctx, rfs, req.RemoteDest, req.Source.BaseName(), req.ExpandIntoDir, false, false, ErrInvalidRequest)
	if err == nil {
		err = remotecanon.VerifyPathAuthorized(ctx, s.strictPaths(), rfs, binding, finalDest, canonSentinels())
	}
	if err == nil && params.overwritePolicy.NeedsOverwriteCheck() {
		if skipped, handled, pErr := s.precheckSingleUploadBeforeOverwrite(ctx, rfs, finalDest, params); pErr != nil {
			return SCPUploadResult{}, pErr
		} else if handled {
			return skipped, nil
		}
	}
	if err == nil {
		params.stagePath, err = s.buildUploadStagePath(finalDest, req.Resume)
	}
	if err != nil {
		return SCPUploadResult{}, err
	}
	params.finalDest = finalDest
	return s.openSourceAndUpload(ctx, rfs, emitter, params)
}

func (s *Service) precheckSingleUploadBeforeOverwrite(
	ctx context.Context,
	rfs ports.RemoteFSPort,
	finalDest pathalg.RemotePath,
	params uploadExecParams,
) (SCPUploadResult, bool, error) {
	exists, _, iErr := remotecanon.InspectUploadTarget(ctx, rfs, finalDest)
	if iErr != nil || !exists {
		return SCPUploadResult{}, false, iErr
	}
	if skipSym, pErr := s.precheckSingleLocalSource(ctx, params.req); pErr != nil {
		return SCPUploadResult{}, false, pErr
	} else if skipSym {
		return SCPUploadResult{RemotePath: finalDest, SymlinksSkipped: 1}, true, nil
	}
	ok, dErr := xfrcore.NewOverwriteDecider(params.overwritePolicy, s.interaction, params.req.OverwritePrompt, false).Decide(ctx, finalDest.String())
	if dErr != nil {
		return SCPUploadResult{}, false, dErr
	}
	if !ok {
		return SCPUploadResult{RemotePath: finalDest, FilesSkipped: 1}, true, nil
	}
	return SCPUploadResult{}, false, nil
}

func (s *Service) precheckSingleLocalSource(ctx context.Context, req SCPUploadRequest) (bool, error) {
	src := req.Source
	if src.kind == LocalUploadSourceOperator {
		opErr := s.operatorReadFS.WithOperatorRead(ctx, src.operatorPath, src.symlinkPolicy, func(_ ports.BoundedReadHandle, _ int64) error {
			return nil
		})
		if opErr != nil && req.SymlinkPolicy == pathalg.SymlinkSkip && errors.Is(opErr, ports.ErrSymlinkRejected) {
			return true, nil
		}
		return false, opErr
	}
	var skipSym bool
	err := s.scopedFS.WithRoot(src.scopedRoot, func(root ports.RootHandle) error {
		lstat, lErr := root.Lstat(src.scopedPath)
		if lErr != nil {
			return lErr
		}
		if lstat.IsSymlink() {
			if req.SymlinkPolicy == pathalg.SymlinkSkip {
				skipSym = true
				return nil
			}
			return domi18n.WrapS(
				ErrSymlinkPolicyDenied,
				ports.ErrSymlinkRejected,
				domi18n.KeyUCTransferSymlinkPol,
				domi18n.Str("policy", req.SymlinkPolicy.String()),
				domi18n.BoundStr("path", src.scopedPath.String()),
			)
		}
		if !lstat.IsRegular() {
			return domi18n.EF(
				ports.ErrNotRegularFile,
				domi18n.KeyCommonPathForbidden,
				domi18n.BoundStr("path", src.scopedPath.String()),
				domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyUCTransferReasonNotRegular)),
			)
		}
		return nil
	})
	return skipSym, err
}

func (s *Service) buildUploadStagePath(finalDest pathalg.RemotePath, resume bool) (pathalg.RemotePath, error) {
	token, err := xfrcore.StageToken(s.entropy, "xops.scp.upload.v1", finalDest.String(), resume)
	if err != nil {
		return algebraic.Zero[pathalg.RemotePath](), err
	}
	return remotecanon.JoinRemoteBase(finalDest.Dir(), ".xops-stage-"+token+".part", ErrInvalidRequest)
}

func (s *Service) validateSCPUploadRequest(ctx context.Context, req SCPUploadRequest) (hop plan.HopSpec, params uploadExecParams, err error) {
	if hop, err = s.validateRemotePathOp(ctx, req.CallBase, req.RemoteDest); err != nil {
		return hop, params, err
	}
	if !req.Source.IsValid() || (req.Source.Kind() == LocalUploadSourceOperator && s.operatorReadFS == nil) || (req.Source.Kind() == LocalUploadSourceScoped && s.scopedFS == nil) {
		if !req.Source.IsValid() {
			return hop, params, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "LocalUploadSource"))
		}
		if req.Source.Kind() == LocalUploadSourceOperator {
			return hop, params, ErrOperatorReadUnavailable
		}
		return hop, params, ErrScopedFSUnavailable
	}
	maxFiles, maxBytes, e0 := validateUploadSymlinkAndLimits(req, s.mcpSandbox)
	e1 := xfrcore.ValidateOptionalUploadAttrs(req.ModTime, req.ExpectedDigest)
	cs, conc, e2 := s.resolveChunkAndConcurrency(req.ChunkSize, req.Concurrency)
	perm, e3 := resolvePerm(req.Perm, defaultRemoteFilePerm)
	ovPol, e4 := s.resolveWriteOverwritePolicy(hop, req.OverwritePolicy, req.NoClobber, false)
	renameSpec, e5 := ports.NewRemoteRenameSpec(ports.RemoteRenameSpecInput{NoClobber: xfrcore.EffectiveNoClobber(ovPol, req.NoClobber)})
	return hop, uploadExecParams{
		req:             req,
		renameSpec:      renameSpec,
		overwritePolicy: ovPol,
		perm:            perm,
		applyPerm:       req.PreserveMode || req.Perm.IsSome(),
		chunkSize:       cs,
		concurrency:     conc,
		maxFiles:        maxFiles,
		maxBytes:        maxBytes,
	}, cmp.Or(e0, e1, e2, e3, e4, e5)
}

func validateUploadSymlinkAndLimits(req SCPUploadRequest, mcpSandbox bool) (int, uint64, error) {
	if !req.SymlinkPolicy.IsValid() || (mcpSandbox && req.SymlinkPolicy != pathalg.SymlinkReject) || req.SymlinkPolicy == pathalg.SymlinkFollow {
		return 0, 0, domi18n.WrapSentinel(
			ErrSymlinkPolicyDenied,
			domi18n.Wrap(ports.ErrSymlinkRejected, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "SymlinkPolicy"), domi18n.Str("value", req.SymlinkPolicy.String())),
			ports.ErrSymlinkRejected,
		)
	}
	if !req.Recursive {
		return defaultMaxRecursiveFiles, fsm.MaxTransferBytes, nil
	}
	if req.Source.Kind() != LocalUploadSourceScoped {
		return 0, 0, domi18n.WrapS(ErrInvalidRequest, ports.ErrUnsupported, domi18n.KeyUCTransferRecursiveUploadUnsup)
	}
	if req.SymlinkPolicy != pathalg.SymlinkReject && req.SymlinkPolicy != pathalg.SymlinkSkip {
		return 0, 0, domi18n.WrapSentinel(
			ErrSymlinkPolicyDenied,
			domi18n.Wrap(ports.ErrSymlinkRejected, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "SymlinkPolicy"), domi18n.Str("value", req.SymlinkPolicy.String())),
			ports.ErrSymlinkRejected,
		)
	}
	return xfrcore.ResolveRecursiveLimits(req.MaxFiles, req.MaxTotalBytes)
}

func (s *Service) openSourceAndUpload(ctx context.Context, rfs ports.RemoteFSPort, emitter *xfrcore.Emitter, params uploadExecParams) (res SCPUploadResult, err error) {
	src := params.req.Source
	if src.kind == LocalUploadSourceOperator {
		opErr := s.operatorReadFS.WithOperatorRead(ctx, src.operatorPath, src.symlinkPolicy, func(r ports.BoundedReadHandle, size int64) error {
			res, err = uploadFromBoundedReader(ctx, rfs, emitter, r, size, params)
			return err
		})
		if opErr != nil && params.req.SymlinkPolicy == pathalg.SymlinkSkip && errors.Is(opErr, ports.ErrSymlinkRejected) {
			return SCPUploadResult{RemotePath: params.finalDest, SymlinksSkipped: 1}, nil
		}
		return res, opErr
	}
	limits, err := ports.NewReadLimits(int64(fsm.MaxTransferBytes))
	if err != nil {
		return res, err
	}
	return res, s.scopedFS.WithRoot(src.scopedRoot, func(root ports.RootHandle) error {
		if lstat, lErr := root.Lstat(src.scopedPath); lErr == nil && lstat.IsSymlink() && params.req.SymlinkPolicy == pathalg.SymlinkSkip {
			res = SCPUploadResult{RemotePath: params.finalDest, SymlinksSkipped: 1}
			return nil
		}
		if info, sErr := root.Stat(src.scopedPath); sErr == nil && info.IsValid() {
			applyScopedFileAttrs(&params, info.Perm(), info.ModTime())
		}
		return root.WithReadRegular(src.scopedPath, limits, func(r ports.BoundedReadHandle, size int64) error {
			res, err = uploadFromBoundedReader(ctx, rfs, emitter, r, size, params)
			return err
		})
	})
}

func uploadFromBoundedReader(ctx context.Context, rfs ports.RemoteFSPort, emitter *xfrcore.Emitter, r ports.BoundedReadHandle, size int64, params uploadExecParams) (SCPUploadResult, error) {
	sum, err := xfrtree.UploadFromBoundedReader(ctx, rfs, emitter, r, size, xfrtree.SingleUploadParams{
		FinalDest: params.finalDest, StagePath: params.stagePath, RenameSpec: params.renameSpec,
		Perm: params.perm, ApplyPerm: params.applyPerm, Resume: params.req.Resume,
		PreserveTimes: params.req.PreserveTimes, ModTime: params.req.ModTime,
		ExpectedDigest: params.req.ExpectedDigest, ChunkSize: params.chunkSize,
		Concurrency: params.concurrency, TransferID: params.transferID, StartedAt: params.startedAt,
	})
	return toSCPUploadResult(sum), err
}

func (s *Service) executeRecursiveSCPUpload(
	ctx context.Context,
	binding security.OperationBinding,
	rfs ports.RemoteFSPort,
	emitter *xfrcore.Emitter,
	params uploadExecParams,
) (SCPUploadResult, error) {
	req := params.req
	dirParams := xfrtree.DirUploadParams{
		ScopedRoot: req.Source.scopedRoot, ScopedPath: req.Source.scopedPath, SourceBase: req.Source.BaseName(),
		RemoteDest: req.RemoteDest, ExpandIntoDir: req.ExpandIntoDir, NoClobber: xfrcore.EffectiveNoClobber(params.overwritePolicy, req.NoClobber),
		OverwritePolicy: params.overwritePolicy, Interaction: s.interaction, OverwritePrompt: req.OverwritePrompt,
		Resume: req.Resume, PreserveMode: req.PreserveMode, PreserveTimes: req.PreserveTimes,
		SymlinkPolicy: req.SymlinkPolicy, Perm: params.perm, HasExplicitPerm: req.Perm.IsSome(),
		ApplyPerm: params.applyPerm, ChunkSize: params.chunkSize, Concurrency: params.concurrency,
		MaxFiles: params.maxFiles, MaxBytes: params.maxBytes, RenameSpec: params.renameSpec,
		TransferID: params.transferID, StartedAt: params.startedAt, StrictPaths: s.strictPaths(),
		Binding: binding, LocalFlavor: s.localFlavor, BuildStagePath: s.buildUploadStagePath,
	}
	planned, err := xfrtree.PlanScopedRecursiveUpload(ctx, s.scopedFS, rfs, dirParams)
	if err != nil {
		return SCPUploadResult{}, err
	}
	if planned.SkippedRootSymlink {
		return SCPUploadResult{RemotePath: req.RemoteDest, SymlinksSkipped: 1}, nil
	}
	if planned.IsRegular {
		if uint64(planned.RegularSize) > params.maxBytes {
			return SCPUploadResult{}, domi18n.EF(
				fsm.ErrTransferSizeExceeded,
				domi18n.KeyCommonSizeLimit,
				domi18n.Str("kind", "local_file"),
				domi18n.Int64("size", planned.RegularSize),
				domi18n.Uint64("limit", params.maxBytes),
			)
		}
		return s.executeSingleSCPUpload(ctx, binding, rfs, emitter, params)
	}
	sum, err := xfrtree.ExecuteUploadDirectoryTree(ctx, s.scopedFS, rfs, emitter, planned.RootRemote, planned.Plan, dirParams)
	return toSCPUploadResult(sum), err
}

func applyScopedFileAttrs(params *uploadExecParams, perm fs.FileMode, modTime time.Time) {
	if params.req.PreserveTimes && params.req.ModTime.IsNone() && xfrcore.ValidRFC3339(modTime) {
		params.req.ModTime = algebraic.Some(modTime)
	}
	if params.req.PreserveMode && params.req.Perm.IsNone() && perm != 0 {
		params.perm = perm
	}
}

func toSCPUploadResult(sum xfrtree.UploadSummary) SCPUploadResult {
	return SCPUploadResult{
		RemotePath: sum.RemotePath, FilesUploaded: sum.FilesUploaded, DirsCreated: sum.DirsCreated,
		SymlinksSkipped: sum.SymlinksSkipped, FilesSkipped: sum.FilesSkipped,
		BytesTransferred: sum.BytesTransferred, ResumedBytes: sum.ResumedBytes,
		ChunksTransferred: sum.ChunksTransferred, Digest: sum.Digest, ModTimePreserved: sum.ModTimePreserved,
	}
}
