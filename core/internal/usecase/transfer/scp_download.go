package transfer

import (
	"cmp"
	"context"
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

type downloadFileSpec struct {
	req                   SCPDownloadRequest
	authBinding           security.OperationBinding
	remoteStat            ports.RemoteFileStat
	overwritePolicy       OverwritePolicy
	chunkSize             int64
	concurrency, maxFiles int
	maxBytes              uint64
	transferID            security.OperationID
	startedAt             time.Time
}

func (s *Service) SCPDownload(ctx context.Context, req SCPDownloadRequest) (SCPDownloadResult, error) {
	defer closeStream(req.OperationStream)
	hop, baseSpec, err := s.validateSCPDownloadRequest(ctx, req)
	if err != nil {
		return SCPDownloadResult{}, err
	}
	var paths, recPaths []pathalg.RemotePath
	if req.Recursive {
		recPaths = []pathalg.RemotePath{req.RemoteSource}
	} else {
		paths = []pathalg.RemotePath{req.RemoteSource}
	}
	spec := authOpSpec{
		base:           req.CallBase,
		targetHop:      hop,
		tool:           "scp",
		action:         "download",
		paths:          paths,
		recursivePaths: recPaths,
		defaultRisk:    security.RiskSafe,
		summary:        "scp download " + req.RemoteSource.String(),
		canonicalize:   true,
	}
	return runAuthorizedRemoteFS[security.CapTransfer](ctx, s, spec, func(
		opCtx context.Context,
		auth gate.Authorized[security.CapTransfer],
		rfs ports.RemoteFSPort,
		emitter *xfrcore.Emitter,
	) (SCPDownloadResult, error) {
		baseSpec.authBinding, baseSpec.transferID, baseSpec.startedAt = auth.Binding(), auth.OperationID(), s.clock.Now().UTC().Round(0)
		return s.executeSCPDownload(opCtx, rfs, emitter, baseSpec)
	})
}

func (s *Service) validateSCPDownloadRequest(ctx context.Context, req SCPDownloadRequest) (hop plan.HopSpec, spec downloadFileSpec, err error) {
	if hop, err = s.validateRemotePathOp(ctx, req.CallBase, req.RemoteSource); err != nil || s.scopedFS == nil {
		return hop, spec, cmp.Or(err, ErrScopedFSUnavailable)
	}
	if dig, hasDig := req.ExpectedDigest.Get(); !req.LocalRoot.IsValid() || !req.LocalDest.IsValid() || (hasDig && !dig.IsValid()) {
		return hop, spec, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "LocalRoot/LocalDest/ExpectedDigest"))
	}
	if !req.SymlinkPolicy.IsValid() || req.SymlinkPolicy == pathalg.SymlinkFollowOperatorSource || (s.mcpSandbox && req.SymlinkPolicy != pathalg.SymlinkReject) {
		return hop, spec, domi18n.WrapSentinel(
			ErrSymlinkPolicyDenied,
			domi18n.E(domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "SymlinkPolicy"), domi18n.Str("value", req.SymlinkPolicy.String())),
		)
	}
	maxFiles, maxBytes, e1 := xfrcore.ResolveRecursiveLimits(req.MaxFiles, req.MaxTotalBytes)
	cs, conc, e2 := s.resolveChunkAndConcurrency(req.ChunkSize, req.Concurrency)
	ovPol, e3 := s.resolveWriteOverwritePolicy(hop, req.OverwritePolicy, req.NoClobber, false)
	return hop, downloadFileSpec{req: req, overwritePolicy: ovPol, chunkSize: cs, concurrency: conc, maxFiles: maxFiles, maxBytes: maxBytes}, cmp.Or(e1, e2, e3)
}

func (s *Service) executeSCPDownload(ctx context.Context, rfs ports.RemoteFSPort, emitter *xfrcore.Emitter, spec downloadFileSpec) (out SCPDownloadResult, err error) {
	req := spec.req
	lstat, err := rfs.Lstat(ctx, req.RemoteSource)
	if err != nil {
		return out, err
	}
	switch lstat.FileType() {
	case ports.RemoteFileRegular:
		return s.downloadRegularFile(ctx, rfs, emitter, spec, req.RemoteSource, lstat)
	case ports.RemoteFileSymlink:
		return s.downloadRemoteSymlink(ctx, rfs, emitter, spec)
	case ports.RemoteFileDir:
		return s.downloadRemoteDir(ctx, rfs, emitter, spec, req.RemoteSource, lstat)
	default:
		return out, domi18n.EF(ErrRemoteObjectUnsupported, domi18n.KeyUCTransferRemoteType, domi18n.BoundStr("path", req.RemoteSource.String()), domi18n.Str("kind", lstat.FileType().String()))
	}
}

func (s *Service) downloadRegularFile(
	ctx context.Context,
	rfs ports.RemoteFSPort,
	emitter *xfrcore.Emitter,
	spec downloadFileSpec,
	remoteSrc pathalg.RemotePath,
	st ports.RemoteFileStat,
) (out SCPDownloadResult, err error) {
	req := spec.req
	if uint64(st.Size()) > spec.maxBytes {
		return out, domi18n.EF(fsm.ErrTransferSizeExceeded, domi18n.KeyCommonSizeLimit, domi18n.Str("kind", "remote_file"), domi18n.Int64("size", st.Size()), domi18n.Uint64("limit", spec.maxBytes))
	}
	proceed, oErr := s.checkLocalSingleOverwrite(ctx, req.LocalRoot, req.LocalDest, spec.overwritePolicy, req.OverwritePrompt, true)
	if oErr != nil {
		return out, oErr
	}
	if !proceed {
		return SCPDownloadResult{LocalDest: req.LocalDest, FilesSkipped: 1}, nil
	}
	spec.remoteStat = st
	effNoClobber := xfrcore.EffectiveNoClobber(spec.overwritePolicy, req.NoClobber)
	return out, s.scopedFS.WithRoot(req.LocalRoot, func(root ports.RootHandle) error {
		if e := xfrcore.EnsureParentLocalDir(root, req.LocalDest); e != nil {
			return e
		}
		b, res, ch, dig, mod, dErr := xfrtree.DownloadFileIntoRoot(ctx, rfs, root, emitter, xfrtree.SingleDownloadParams{
			RemoteSource: remoteSrc, RemoteStat: st, LocalDest: req.LocalDest,
			NoClobber: effNoClobber, Resume: req.Resume, PreserveTimes: req.PreserveTimes,
			ExpectedDigest: req.ExpectedDigest, ChunkSize: spec.chunkSize, Concurrency: spec.concurrency,
			TransferID: spec.transferID, StartedAt: spec.startedAt, StrictPaths: s.strictPaths(),
			AuthBinding: spec.authBinding, Entropy: s.entropy,
		})
		if dErr == nil {
			out = SCPDownloadResult{LocalDest: req.LocalDest, FilesDownloaded: 1, BytesTransferred: b, ResumedBytes: res, ChunksTransferred: ch, Digest: algebraic.Some(dig), ModTimePreserved: mod}
		}
		return dErr
	})
}

func (s *Service) checkLocalSingleOverwrite(
	ctx context.Context,
	localRoot pathalg.LocalDir,
	localDest pathalg.LocalRootedDest,
	ovPol OverwritePolicy,
	prompt OverwritePromptFunc,
	requireRegular bool,
) (bool, error) {
	var exists bool
	if err := s.scopedFS.WithRoot(localRoot, func(root ports.RootHandle) error {
		ex, pErr := xfrtree.ProbeLocalSingleDownloadTarget(root, localDest, requireRegular)
		exists = ex
		return pErr
	}); err != nil {
		return false, err
	}
	if !exists || !ovPol.NeedsOverwriteCheck() {
		return true, nil
	}
	return xfrcore.NewOverwriteDecider(ovPol, s.interaction, prompt, false).Decide(ctx, localDest.String())
}

func (s *Service) downloadRemoteDir(
	ctx context.Context,
	rfs ports.RemoteFSPort,
	emitter *xfrcore.Emitter,
	spec downloadFileSpec,
	remoteSrc pathalg.RemotePath,
	dirStat ports.RemoteFileStat,
) (SCPDownloadResult, error) {
	req := spec.req
	if !req.Recursive {
		return SCPDownloadResult{}, domi18n.EF(
			ports.ErrRemoteIsDir,
			domi18n.KeyCommonPathForbidden,
			domi18n.BoundStr("path", req.RemoteSource.String()),
			domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyUCTransferReasonRecursiveReq)),
		)
	}
	sum, dErr := xfrtree.DownloadDirectoryTree(ctx, s.scopedFS, rfs, emitter, dirStat, xfrtree.DirDownloadParams{
		RemoteSource: remoteSrc, LocalRoot: req.LocalRoot, LocalDest: req.LocalDest,
		NoClobber:       xfrcore.EffectiveNoClobber(spec.overwritePolicy, req.NoClobber),
		OverwritePolicy: spec.overwritePolicy, Interaction: s.interaction, OverwritePrompt: req.OverwritePrompt,
		PreserveTimes: req.PreserveTimes, SymlinkPolicy: req.SymlinkPolicy,
		ChunkSize: spec.chunkSize, Concurrency: spec.concurrency, MaxFiles: spec.maxFiles, MaxBytes: spec.maxBytes,
		TransferID: spec.transferID, StartedAt: spec.startedAt, StrictPaths: s.strictPaths(),
		AuthBinding: spec.authBinding, LocalFlavor: s.localFlavor, Entropy: s.entropy,
	})
	return SCPDownloadResult{
		LocalDest: sum.LocalDest, FilesDownloaded: sum.FilesDownloaded, DirsCreated: sum.DirsCreated,
		SymlinksCreated: sum.SymlinksCreated, SymlinksSkipped: sum.SymlinksSkipped, FilesSkipped: sum.FilesSkipped,
		BytesTransferred: sum.BytesTransferred, ResumedBytes: sum.ResumedBytes,
		ChunksTransferred: sum.ChunksTransferred, Digest: sum.Digest, ModTimePreserved: sum.ModTimePreserved,
	}, dErr
}

func (s *Service) downloadRemoteSymlink(ctx context.Context, rfs ports.RemoteFSPort, emitter *xfrcore.Emitter, spec downloadFileSpec) (SCPDownloadResult, error) {
	req := spec.req
	switch req.SymlinkPolicy {
	case pathalg.SymlinkSkip:
		return SCPDownloadResult{LocalDest: req.LocalDest, SymlinksSkipped: 1}, nil
	case pathalg.SymlinkFollow:
		return s.downloadFollowedSymlink(ctx, rfs, emitter, spec)
	case pathalg.SymlinkContainedRelative:
		target, vErr := xfrtree.ReadAndValidateContainedSymlink(ctx, rfs, req.RemoteSource, req.LocalDest)
		if vErr != nil {
			return SCPDownloadResult{}, vErr
		}
		proceed, oErr := s.checkLocalSingleOverwrite(ctx, req.LocalRoot, req.LocalDest, spec.overwritePolicy, req.OverwritePrompt, false)
		if oErr != nil {
			return SCPDownloadResult{}, oErr
		}
		if !proceed {
			return SCPDownloadResult{LocalDest: req.LocalDest, FilesSkipped: 1}, nil
		}
		effNoClobber := xfrcore.EffectiveNoClobber(spec.overwritePolicy, req.NoClobber)
		err := xfrtree.WriteValidatedSingleSymlink(s.scopedFS, req.LocalRoot, req.LocalDest, target, effNoClobber)
		if err != nil {
			return SCPDownloadResult{}, err
		}
		return SCPDownloadResult{LocalDest: req.LocalDest, SymlinksCreated: 1}, nil
	default:
		err := xfrtree.DownloadSingleSymlink(ctx, s.scopedFS, rfs, req.RemoteSource, req.LocalRoot, req.LocalDest, req.SymlinkPolicy, xfrcore.EffectiveNoClobber(spec.overwritePolicy, req.NoClobber))
		return SCPDownloadResult{}, err
	}
}

func (s *Service) downloadFollowedSymlink(ctx context.Context, rfs ports.RemoteFSPort, emitter *xfrcore.Emitter, spec downloadFileSpec) (SCPDownloadResult, error) {
	req := spec.req
	sent := canonSentinels()
	ns, err := remotecanon.ProbeNamespace(ctx, rfs, sent.Invalid)
	if err != nil {
		return SCPDownloadResult{}, err
	}
	resolved, targetStat, err := remotecanon.DereferenceRemoteSymlink(ctx, rfs, ns, req.RemoteSource, sent)
	if err != nil {
		return SCPDownloadResult{}, err
	}
	if err := remotecanon.VerifyPathAuthorizedWithNS(ctx, s.strictPaths(), rfs, ns, spec.authBinding, resolved, sent); err != nil {
		return SCPDownloadResult{}, err
	}
	switch targetStat.FileType() {
	case ports.RemoteFileRegular:
		return s.downloadRegularFile(ctx, rfs, emitter, spec, resolved, targetStat)
	case ports.RemoteFileDir:
		return s.downloadRemoteDir(ctx, rfs, emitter, spec, resolved, targetStat)
	default:
		return SCPDownloadResult{}, domi18n.EF(
			ErrRemoteObjectUnsupported,
			domi18n.KeyUCTransferRemoteType,
			domi18n.BoundStr("path", resolved.String()),
			domi18n.Str("kind", targetStat.FileType().String()),
		)
	}
}
