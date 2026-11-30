package transfer

import (
	"cmp"
	"context"
	"io/fs"
	"strings"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/internal/xfrcore"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/remotecanon"
	"github.com/wentf9/xops-cli/core/ports"
)

type uploadExecParams struct {
	req                   SCPUploadRequest
	finalDest, stagePath  pathalg.RemotePath
	renameSpec            ports.RemoteRenameSpec
	perm                  fs.FileMode
	applyPerm             bool
	chunkSize             int64
	concurrency, maxFiles int
	maxBytes              uint64
	transferID            security.OperationID
	startedAt             time.Time
}

// SCPUpload 执行受 core/conc.Nursery 有界并发监督的并行分片 SCP 上传（单文件或基于 ScopedRootFS 的递归目录上传）：
// 显式区分 OperatorReadFS（缺席 Fail-Closed）与 ScopedRootFS，收口于单次 gate.WithAuthorized[CapTransfer] 与单次 pool.WithLease，
// 严守 INV-B4 单次目录展开、SymlinkPolicy、MaxFiles/MaxTotalBytes、Lstat 悬空软链检查及续传逐片内容核验。
func (s *Service) SCPUpload(ctx context.Context, req SCPUploadRequest) (SCPUploadResult, error) {
	defer closeStream(req.OperationStream)
	hop, params, err := s.validateSCPUploadRequest(ctx, req)
	if err != nil {
		return SCPUploadResult{}, err
	}
	spec := authOpSpec{
		base: req.CallBase, targetHop: hop, tool: "scp", action: "upload",
		paths: xfrcore.PickIf(req.Recursive, nil, []pathalg.RemotePath{req.RemoteDest}), recursivePaths: xfrcore.PickIf(req.Recursive, []pathalg.RemotePath{req.RemoteDest}, nil),
		expandBase: xfrcore.PickIf(req.ExpandIntoDir, req.Source.BaseName(), ""), defaultRisk: security.RiskModerate,
		summary: "scp upload -> " + req.RemoteDest.String(), canonicalize: true,
	}
	return runAuthorizedRemoteFS[security.CapTransfer](ctx, s, spec, func(opCtx context.Context, auth gate.Authorized[security.CapTransfer], rfs ports.RemoteFSPort, emitter *xfrcore.Emitter) (SCPUploadResult, error) {
		params.transferID, params.startedAt = auth.OperationID(), s.clock.Now().UTC().Round(0)
		if req.Recursive {
			return s.executeRecursiveSCPUpload(opCtx, auth.Binding(), rfs, emitter, params)
		}
		return s.executeSingleSCPUpload(opCtx, auth.Binding(), rfs, emitter, params)
	})
}
func (s *Service) executeSingleSCPUpload(ctx context.Context, binding security.OperationBinding, rfs ports.RemoteFSPort, emitter *xfrcore.Emitter, params uploadExecParams) (SCPUploadResult, error) {
	req := params.req
	finalDest, err := remotecanon.ResolveUploadTarget(ctx, rfs, req.RemoteDest, req.Source.BaseName(), req.ExpandIntoDir, req.NoClobber, false, ErrInvalidRequest)
	if err == nil {
		err = remotecanon.VerifyPathAuthorized(ctx, s.strictPaths(), rfs, binding, finalDest, canonSentinels())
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
func (s *Service) buildUploadStagePath(finalDest pathalg.RemotePath, resume bool) (pathalg.RemotePath, error) {
	token, err := xfrcore.StageToken(s.entropy, "xops.scp.upload.v1", finalDest.String(), resume)
	if err != nil {
		return xfrcore.ZeroVal[pathalg.RemotePath](), err
	}
	return remotecanon.JoinRemoteBase(finalDest.Dir(), ".xops-stage-"+token+".part", ErrInvalidRequest)
}
func (s *Service) validateSCPUploadRequest(ctx context.Context, req SCPUploadRequest) (hop plan.HopSpec, params uploadExecParams, err error) {
	if hop, err = s.validateRemotePathOp(ctx, req.CallBase, req.RemoteDest); err != nil {
		return hop, params, err
	}
	if !req.Source.IsValid() || (req.Source.Kind() == LocalUploadSourceOperator && s.operatorReadFS == nil) || (req.Source.Kind() == LocalUploadSourceScoped && s.scopedFS == nil) {
		return hop, params, xfrcore.PickIf[error](!req.Source.IsValid(), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "LocalUploadSource")), xfrcore.PickIf[error](req.Source.Kind() == LocalUploadSourceOperator, ErrOperatorReadUnavailable, ErrScopedFSUnavailable))
	}
	maxFiles, maxBytes, e0 := validateRecursiveUploadParams(req)
	e1 := xfrcore.ValidateOptionalUploadAttrs(req.ModTime, req.ExpectedDigest)
	cs, conc, e2 := s.resolveChunkAndConcurrency(req.ChunkSize, req.Concurrency)
	perm, e3 := resolvePerm(req.Perm, defaultRemoteFilePerm)
	renameSpec, e4 := ports.NewRemoteRenameSpec(ports.RemoteRenameSpecInput{NoClobber: req.NoClobber})
	return hop, uploadExecParams{req: req, renameSpec: renameSpec, perm: perm, applyPerm: req.PreserveMode || req.Perm.IsSome(), chunkSize: cs, concurrency: conc, maxFiles: maxFiles, maxBytes: maxBytes}, xfrcore.FirstErr(e0, e1, e2, e3, e4)
}
func validateRecursiveUploadParams(req SCPUploadRequest) (int, uint64, error) {
	if !req.Recursive {
		return defaultMaxRecursiveFiles, fsm.MaxTransferBytes, nil
	}
	if req.Source.Kind() != LocalUploadSourceScoped {
		return 0, 0, domi18n.WrapS(ErrInvalidRequest, ports.ErrUnsupported, domi18n.KeyUCTransferRecursiveUploadUnsup)
	}
	if !req.SymlinkPolicy.IsValid() || req.SymlinkPolicy != pathalg.SymlinkReject {
		return 0, 0, domi18n.WrapSentinel(ErrSymlinkPolicyDenied, domi18n.Wrap(ports.ErrSymlinkRejected, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "SymlinkPolicy"), domi18n.Str("value", req.SymlinkPolicy.String())), ports.ErrSymlinkRejected)
	}
	return xfrcore.ResolveRecursiveLimits(req.MaxFiles, req.MaxTotalBytes)
}
func (s *Service) openSourceAndUpload(ctx context.Context, rfs ports.RemoteFSPort, emitter *xfrcore.Emitter, params uploadExecParams) (res SCPUploadResult, err error) {
	src := params.req.Source
	if src.kind == LocalUploadSourceOperator {
		return res, s.operatorReadFS.WithOperatorRead(ctx, src.operatorPath, src.symlinkPolicy, func(r ports.BoundedReadHandle, size int64) error {
			res, err = uploadFromBoundedReader(ctx, rfs, emitter, r, size, params)
			return err
		})
	}
	limits, err := ports.NewReadLimits(int64(fsm.MaxTransferBytes))
	if err != nil {
		return res, err
	}
	return res, s.scopedFS.WithRoot(src.scopedRoot, func(root ports.RootHandle) error {
		if info, sErr := root.Stat(src.scopedPath); sErr == nil && info.IsValid() {
			applyScopedFileAttrs(&params, info.Perm(), info.ModTime())
		}
		return root.WithReadRegular(src.scopedPath, limits, func(r ports.BoundedReadHandle, size int64) error {
			res, err = uploadFromBoundedReader(ctx, rfs, emitter, r, size, params)
			return err
		})
	})
}

// uploadFromBoundedReader 同步消费借用句柄 r 并经 conc.RunWait 扇出并发 WriteChunk（r 绝不逃逸至 n.Go）。
func uploadFromBoundedReader(ctx context.Context, rfs ports.RemoteFSPort, emitter *xfrcore.Emitter, r ports.BoundedReadHandle, size int64, params uploadExecParams) (SCPUploadResult, error) {
	if size < 0 || uint64(size) > fsm.MaxTransferBytes {
		return SCPUploadResult{}, domi18n.EF(fsm.ErrTransferSizeExceeded, domi18n.KeyCommonSizeLimit, domi18n.Str("kind", "local_file"), domi18n.Int64("size", size), domi18n.Uint64("limit", fsm.MaxTransferBytes))
	}
	resumeOffset, err := xfrcore.CalcResumeOffset(size, params.chunkSize, params.req.Resume, func() (int64, bool, error) {
		st, sErr := rfs.Lstat(ctx, params.stagePath)
		return st.Size(), st.IsRegular(), sErr
	}, func() error { return rfs.Remove(ctx, params.stagePath) })
	if err != nil {
		return SCPUploadResult{}, err
	}
	committed, dropStage := false, false
	defer func() {
		if (!committed && !params.req.Resume) || dropStage {
			_ = rfs.Remove(context.WithoutCancel(ctx), params.stagePath)
		}
	}()
	digest, verifiedResumed, chunksUploaded, err := xfrcore.StreamUploadChunks(ctx, rfs, emitter, r, size, resumeOffset, xfrcore.UploadChunkParams{
		StagePath: params.stagePath, ChunkSize: params.chunkSize, Concurrency: params.concurrency, TransferID: params.transferID, StartedAt: params.startedAt,
	})
	if err != nil {
		return SCPUploadResult{}, err
	}
	if expDig, ok := params.req.ExpectedDigest.Get(); ok && !expDig.Equal(digest) {
		dropStage = true
		return SCPUploadResult{}, domi18n.EF(ErrDigestMismatch, domi18n.KeyCommonMismatch, domi18n.Str("field", "sha256"), domi18n.Str("expected", expDig.String()), domi18n.Str("actual", digest.String()))
	}
	preserved, err := commitUploadedStage(ctx, rfs, params)
	committed = err == nil
	return xfrcore.PickIf(err == nil, SCPUploadResult{RemotePath: params.finalDest, FilesUploaded: 1, BytesTransferred: size, ResumedBytes: verifiedResumed, ChunksTransferred: chunksUploaded, Digest: digest, ModTimePreserved: preserved}, SCPUploadResult{}), err
}
func commitUploadedStage(ctx context.Context, rfs ports.RemoteFSPort, params uploadExecParams) (bool, error) {
	var err error
	if params.applyPerm {
		err = rfs.Chmod(ctx, params.stagePath, params.perm)
	}
	if err == nil {
		err = rfs.RenameAtomic(ctx, params.stagePath, params.finalDest, params.renameSpec)
	}
	if err != nil {
		return false, err
	}
	if mt, ok := params.req.ModTime.Get(); params.req.PreserveTimes && ok {
		err = rfs.Chtimes(ctx, params.finalDest, mt, mt)
		return err == nil, err
	}
	return false, nil
}

// executeRecursiveSCPUpload 在单一 WithRoot 与单一已授权 RemoteFSPort 租约内执行沙箱源递归目录（或单文件）上传：
// 写前完整遍历并校验 SymlinkPolicy、MaxFiles、MaxTotalBytes 与跨平台路径碰撞，严守 INV-B4 单次容器目录展开与自底向上 mtime 保留。
func (s *Service) executeRecursiveSCPUpload(ctx context.Context, binding security.OperationBinding, rfs ports.RemoteFSPort, emitter *xfrcore.Emitter, params uploadExecParams) (out SCPUploadResult, err error) {
	src, isRegular, regSize := params.req.Source, false, int64(0)
	err = s.scopedFS.WithRoot(src.scopedRoot, func(root ports.RootHandle) error {
		lstat, sErr := root.Lstat(src.scopedPath)
		if sErr != nil {
			return sErr
		}
		switch {
		case lstat.IsSymlink():
			return domi18n.WrapS(ErrSymlinkPolicyDenied, ports.ErrSymlinkRejected, domi18n.KeyUCTransferSymlinkPol, domi18n.Str("policy", params.req.SymlinkPolicy.String()), domi18n.BoundStr("path", src.scopedPath.String()))
		case lstat.IsRegular():
			isRegular, regSize = true, lstat.Size()
			return nil
		case lstat.IsDir():
			out, sErr = s.uploadScopedDirectoryTree(ctx, binding, rfs, root, emitter, lstat, params)
			return sErr
		default:
			return domi18n.EF(ports.ErrNotRegularFile, domi18n.KeyCommonPathForbidden, domi18n.BoundStr("path", src.scopedPath.String()), domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyUCTransferReasonNotRegular)))
		}
	})
	if err != nil || !isRegular {
		return out, err
	}
	if uint64(regSize) > params.maxBytes {
		return out, domi18n.EF(fsm.ErrTransferSizeExceeded, domi18n.KeyCommonSizeLimit, domi18n.Str("kind", "local_file"), domi18n.Int64("size", regSize), domi18n.Uint64("limit", params.maxBytes))
	}
	return s.executeSingleSCPUpload(ctx, binding, rfs, emitter, params)
}
func applyScopedFileAttrs(params *uploadExecParams, perm fs.FileMode, modTime time.Time) {
	if params.req.PreserveTimes && params.req.ModTime.IsNone() && xfrcore.ValidRFC3339(modTime) {
		params.req.ModTime = algebraic.Some(modTime)
	}
	if params.req.PreserveMode && params.req.Perm.IsNone() && perm != 0 {
		params.perm = perm
	}
}
func (s *Service) uploadScopedDirectoryTree(ctx context.Context, binding security.OperationBinding, rfs ports.RemoteFSPort, root ports.RootHandle, emitter *xfrcore.Emitter, rootStat ports.LocalFileInfo, params uploadExecParams) (SCPUploadResult, error) {
	req, pl := params.req, &xfrcore.RecursiveUploadPlan{MaxFiles: params.maxFiles, MaxBytes: params.maxBytes}
	rootRemote, err := remotecanon.ResolveUploadTarget(ctx, rfs, req.RemoteDest, req.Source.BaseName(), req.ExpandIntoDir, req.NoClobber, true, ErrInvalidRequest)
	if err == nil {
		err = remotecanon.VerifyPathAuthorized(ctx, s.strictPaths(), rfs, binding, rootRemote, canonSentinels())
	}
	if err == nil {
		err = xfrcore.WalkLocalUploadTree(ctx, root, req.Source.scopedPath, rootStat, rootRemote, req.PreserveMode, pl)
	}
	if err != nil {
		return SCPUploadResult{}, err
	}
	if cErr := pathalg.CheckPathCollisions(pl.AllLocal); cErr != nil {
		return SCPUploadResult{}, domi18n.WrapSentinel(ErrSymlinkPolicyDenied, cErr)
	}
	out := SCPUploadResult{RemotePath: rootRemote}
	if err = s.createRemoteUploadDirs(ctx, binding, rfs, pl.Dirs, &out); err != nil {
		return out, err
	}
	limits, err := ports.NewReadLimits(int64(fsm.MaxTransferBytes))
	for i := 0; err == nil && i < len(pl.Files); i++ {
		err = s.uploadOnePlannedFile(ctx, binding, rfs, root, emitter, pl.Files[i], limits, params, &out)
	}
	if err == nil && req.PreserveTimes {
		err = xfrcore.ApplyDirTimesOrdered(pl.Dirs, func(a, b xfrcore.PlannedUploadDir) int {
			return cmp.Or(cmp.Compare(strings.Count(b.Remote.String(), "/"), strings.Count(a.Remote.String(), "/")), a.Remote.Compare(b.Remote))
		}, func(d xfrcore.PlannedUploadDir) time.Time { return d.ModTime }, func(d xfrcore.PlannedUploadDir, mt time.Time) error { return rfs.Chtimes(ctx, d.Remote, mt, mt) }, &out.ModTimePreserved)
	}
	return out, err
}
func (s *Service) createRemoteUploadDirs(ctx context.Context, binding security.OperationBinding, rfs ports.RemoteFSPort, dirs []xfrcore.PlannedUploadDir, out *SCPUploadResult) error {
	for _, d := range dirs {
		if err := remotecanon.VerifyPathAuthorized(ctx, s.strictPaths(), rfs, binding, d.Remote, canonSentinels()); err != nil {
			return err
		}
		if exists, isDir, err := remotecanon.InspectUploadTarget(ctx, rfs, d.Remote); err != nil || (exists && !isDir) {
			return xfrcore.PickIf[error](err != nil, err, domi18n.EF(ports.ErrAlreadyExists, domi18n.KeyCommonPathForbidden, domi18n.BoundStr("path", d.Remote.String()), domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyUCTransferReasonExistsNonDir))))
		}
		if err := rfs.MkdirAll(ctx, d.Remote, d.Perm); err != nil {
			return err
		}
		out.DirsCreated++
	}
	return nil
}
func (s *Service) uploadOnePlannedFile(ctx context.Context, binding security.OperationBinding, rfs ports.RemoteFSPort, root ports.RootHandle, emitter *xfrcore.Emitter, f xfrcore.PlannedUploadFile, limits ports.ReadLimits, base uploadExecParams, out *SCPUploadResult) error {
	if exists, isDir, err := remotecanon.InspectUploadTarget(ctx, rfs, f.Remote); err != nil || (exists && (isDir || base.req.NoClobber)) {
		return xfrcore.PickIf[error](err != nil, err, xfrcore.PickIf(isDir, domi18n.EF(ports.ErrRemoteIsDir, domi18n.KeyCommonPathForbidden, domi18n.BoundStr("path", f.Remote.String()), domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyUCTransferReasonTargetIsDir))), domi18n.EF(ports.ErrAlreadyExists, domi18n.KeyCommonPathForbidden, domi18n.BoundStr("path", f.Remote.String()), domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyUCTransferReasonAlreadyExist)))))
	}
	if err := remotecanon.VerifyPathAuthorized(ctx, s.strictPaths(), rfs, binding, f.Remote, canonSentinels()); err != nil {
		return err
	}
	stagePath, err := s.buildUploadStagePath(f.Remote, base.req.Resume)
	if err != nil {
		return err
	}
	fp := base
	fp.finalDest, fp.stagePath, fp.req.ExpectedDigest, fp.req.ModTime = f.Remote, stagePath, algebraic.None[security.Digest](), algebraic.None[time.Time]()
	applyScopedFileAttrs(&fp, f.Perm, f.ModTime)
	return root.WithReadRegular(f.Local, limits, func(r ports.BoundedReadHandle, size int64) error {
		res, uErr := uploadFromBoundedReader(ctx, rfs, emitter, r, size, fp)
		if uErr == nil {
			out.FilesUploaded, out.BytesTransferred, out.ResumedBytes, out.ChunksTransferred, out.ModTimePreserved = out.FilesUploaded+1, out.BytesTransferred+res.BytesTransferred, out.ResumedBytes+res.ResumedBytes, out.ChunksTransferred+res.ChunksTransferred, out.ModTimePreserved || res.ModTimePreserved
		}
		return uErr
	})
}
