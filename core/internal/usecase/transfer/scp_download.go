package transfer

import (
	"cmp"
	"context"
	"fmt"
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

type downloadFileSpec struct {
	req                   SCPDownloadRequest
	authBinding           security.OperationBinding
	remoteStat            ports.RemoteFileStat
	chunkSize             int64
	concurrency, maxFiles int
	maxBytes              uint64
	transferID            security.OperationID
	startedAt             time.Time
}

// SCPDownload 执行受 core/conc.Nursery 监督的并行分片 SCP 下载（单文件或递归目录），
// 全程仅依赖 ScopedRootFS（零 OperatorReadFS 依赖），采用有界滑动窗口按序落盘杜绝 Resume 稀疏空洞，
// 严守 INV-B1..B3 并支持 Chtimes mtime 保留。
func (s *Service) SCPDownload(ctx context.Context, req SCPDownloadRequest) (SCPDownloadResult, error) {
	defer closeStream(req.OperationStream)
	hop, baseSpec, err := s.validateSCPDownloadRequest(ctx, req)
	if err != nil {
		return SCPDownloadResult{}, err
	}
	spec := authOpSpec{base: req.CallBase, targetHop: hop, tool: "scp", action: "download", paths: xfrcore.PickIf(req.Recursive, nil, []pathalg.RemotePath{req.RemoteSource}), recursivePaths: xfrcore.PickIf(req.Recursive, []pathalg.RemotePath{req.RemoteSource}, nil), defaultRisk: security.RiskSafe, summary: "scp download " + req.RemoteSource.String(), canonicalize: true}
	return runAuthorizedRemoteFS[security.CapTransfer](ctx, s, spec, func(opCtx context.Context, auth gate.Authorized[security.CapTransfer], rfs ports.RemoteFSPort, emitter *xfrcore.Emitter) (SCPDownloadResult, error) {
		baseSpec.authBinding, baseSpec.transferID, baseSpec.startedAt = auth.Binding(), auth.OperationID(), s.clock.Now().UTC().Round(0)
		return s.executeSCPDownload(opCtx, rfs, emitter, baseSpec)
	})
}
func (s *Service) validateSCPDownloadRequest(ctx context.Context, req SCPDownloadRequest) (hop plan.HopSpec, spec downloadFileSpec, err error) {
	if hop, err = s.validateRemotePathOp(ctx, req.CallBase, req.RemoteSource); err != nil || s.scopedFS == nil {
		return hop, spec, xfrcore.PickIf[error](err != nil, err, ErrScopedFSUnavailable)
	}
	if dig, hasDig := req.ExpectedDigest.Get(); !req.LocalRoot.IsValid() || !req.LocalDest.IsValid() || (hasDig && !dig.IsValid()) {
		return hop, spec, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "LocalRoot/LocalDest/ExpectedDigest"))
	}
	if !req.SymlinkPolicy.IsValid() || req.SymlinkPolicy == pathalg.SymlinkFollowOperatorSource {
		return hop, spec, domi18n.WrapSentinel(ErrSymlinkPolicyDenied, domi18n.E(domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "SymlinkPolicy"), domi18n.Str("value", req.SymlinkPolicy.String())))
	}
	maxFiles, maxBytes, e1 := xfrcore.ResolveRecursiveLimits(req.MaxFiles, req.MaxTotalBytes)
	cs, conc, e2 := s.resolveChunkAndConcurrency(req.ChunkSize, req.Concurrency)
	return hop, downloadFileSpec{req: req, chunkSize: cs, concurrency: conc, maxFiles: maxFiles, maxBytes: maxBytes}, xfrcore.FirstErr(e1, e2)
}
func (s *Service) executeSCPDownload(ctx context.Context, rfs ports.RemoteFSPort, emitter *xfrcore.Emitter, spec downloadFileSpec) (out SCPDownloadResult, err error) {
	req := spec.req
	lstat, err := rfs.Lstat(ctx, req.RemoteSource)
	if err != nil {
		return out, err
	}
	switch lstat.FileType() {
	case ports.RemoteFileRegular:
		if uint64(lstat.Size()) > spec.maxBytes {
			return out, domi18n.EF(fsm.ErrTransferSizeExceeded, domi18n.KeyCommonSizeLimit, domi18n.Str("kind", "remote_file"), domi18n.Int64("size", lstat.Size()), domi18n.Uint64("limit", spec.maxBytes))
		}
		spec.remoteStat = lstat
		return out, s.scopedFS.WithRoot(req.LocalRoot, func(root ports.RootHandle) error {
			if e := xfrcore.EnsureParentLocalDir(root, req.LocalDest); e != nil {
				return e
			}
			b, res, ch, dig, mod, dErr := s.downloadFileIntoRoot(ctx, rfs, root, emitter, spec)
			if dErr == nil {
				out = SCPDownloadResult{LocalDest: req.LocalDest, FilesDownloaded: 1, BytesTransferred: b, ResumedBytes: res, ChunksTransferred: ch, Digest: algebraic.Some(dig), ModTimePreserved: mod}
			}
			return dErr
		})
	case ports.RemoteFileSymlink:
		return s.downloadSingleSymlink(ctx, rfs, req)
	case ports.RemoteFileDir:
		if !req.Recursive {
			return out, domi18n.EF(ports.ErrRemoteIsDir, domi18n.KeyCommonPathForbidden, domi18n.BoundStr("path", req.RemoteSource.String()), domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyUCTransferReasonRecursiveReq)))
		}
		spec.req.ExpectedDigest = algebraic.None[security.Digest]()
		return s.downloadDirectoryTree(ctx, rfs, emitter, lstat, spec)
	default:
		return out, domi18n.EF(ErrRemoteObjectUnsupported, domi18n.KeyUCTransferRemoteType, domi18n.BoundStr("path", req.RemoteSource.String()), domi18n.Str("kind", lstat.FileType().String()))
	}
}
func (s *Service) downloadSingleSymlink(ctx context.Context, rfs ports.RemoteFSPort, req SCPDownloadRequest) (SCPDownloadResult, error) {
	if req.SymlinkPolicy != pathalg.SymlinkContainedRelative {
		return SCPDownloadResult{}, domi18n.WrapS(ErrSymlinkPolicyDenied, ports.ErrSymlinkRejected, domi18n.KeyUCTransferSymlinkPol, domi18n.Str("policy", req.SymlinkPolicy.String()), domi18n.BoundStr("path", req.RemoteSource.String()))
	}
	target, err := rfs.ReadLink(ctx, req.RemoteSource)
	if err != nil {
		return SCPDownloadResult{}, err
	}
	if vErr := pathalg.ValidateContainedSymlink(target, req.LocalDest.Depth()-1); vErr != nil {
		return SCPDownloadResult{}, domi18n.WrapSentinel(ErrSymlinkPolicyDenied, vErr)
	}
	err = s.scopedFS.WithRoot(req.LocalRoot, func(root ports.RootHandle) error {
		if e := xfrcore.EnsureParentLocalDir(root, req.LocalDest); e != nil {
			return e
		}
		return xfrcore.CreateLocalSymlink(root, req.LocalDest, target, req.NoClobber)
	})
	return xfrcore.PickIf(err == nil, SCPDownloadResult{LocalDest: req.LocalDest, SymlinksCreated: 1}, SCPDownloadResult{}), err
}

// downloadFileIntoRoot 经 conc.RunWait 并行拉取分片并在主同步回调按严格连续偏移写盘（0 borrowed 逃逸、0 稀疏空洞）。
func (s *Service) downloadFileIntoRoot(ctx context.Context, rfs ports.RemoteFSPort, root ports.RootHandle, emitter *xfrcore.Emitter, spec downloadFileSpec) (bytesN, resumedN, chunksN int64, dig security.Digest, modPres bool, err error) {
	req, st := spec.req, spec.remoteStat
	fileSize := st.Size()
	if err = xfrcore.CheckLocalNoClobber(root, req.LocalDest, req.NoClobber); err != nil {
		return 0, 0, 0, dig, false, err
	}
	key := fmt.Sprintf("%s|%s|%d|%d|%d|%d", req.LocalDest, req.RemoteSource, fileSize, st.ModTime().UTC().UnixNano(), st.Anchor().Dev(), st.Anchor().Ino())
	token, err := xfrcore.StageToken(s.entropy, "xops.scp.download.v2", key, req.Resume)
	var stageDest pathalg.LocalRootedDest
	var resumeOffset int64
	if err == nil {
		stageDest, err = xfrcore.MakeLocalStageDest(req.LocalDest, token)
	}
	if err == nil {
		resumeOffset, err = xfrcore.CalcResumeOffset(fileSize, spec.chunkSize, req.Resume, func() (int64, bool, error) { ls, sErr := root.Lstat(stageDest); return ls.Size(), ls.IsRegular(), sErr }, func() error { return root.Remove(stageDest) })
	}
	if err != nil {
		return 0, 0, 0, dig, false, err
	}
	committed, dropStage := false, false
	defer func() { xfrcore.RemoveLocalIf(root, stageDest, (!committed && !req.Resume) || dropStage) }()
	if chunksN, err = xfrcore.StreamDownloadChunks(ctx, rfs, root, emitter, stageDest, fileSize, resumeOffset, xfrcore.DownloadChunkParams{
		RemoteSource: req.RemoteSource, RemotePerm: st.Perm(), ChunkSize: spec.chunkSize, Concurrency: spec.concurrency, TransferID: spec.transferID, StartedAt: spec.startedAt,
	}); err == nil {
		dig, err = xfrcore.HashLocalStagedFile(root, stageDest, fileSize)
	}
	if err != nil {
		return 0, 0, 0, dig, false, err
	}
	if expDig, ok := req.ExpectedDigest.Get(); ok && !expDig.Equal(dig) {
		dropStage = true
		return 0, 0, 0, dig, false, domi18n.EF(ErrDigestMismatch, domi18n.KeyCommonMismatch, domi18n.Str("field", "sha256"), domi18n.Str("expected", expDig.String()), domi18n.Str("actual", dig.String()))
	}
	if err = remotecanon.VerifyDownloadSource(ctx, s.strictPaths(), rfs, spec.authBinding, req.RemoteSource, st.Anchor(), fileSize, st.ModTime(), canonSentinels()); err != nil {
		dropStage = true
		return 0, 0, 0, dig, false, err
	}
	if err = root.Rename(stageDest, req.LocalDest); err != nil {
		return 0, 0, 0, dig, false, err
	}
	committed = true
	if mt := st.ModTime(); req.PreserveTimes && xfrcore.ValidRFC3339(mt) {
		err = root.Chtimes(req.LocalDest, mt, mt)
		modPres = err == nil
	}
	return fileSize, resumeOffset, chunksN, dig, modPres, err
}

// downloadDirectoryTree 两阶段执行递归目录下载：先构造全图计划并校验跨平台碰撞与软链封闭性，再单次 WithRoot 落盘并自底向上回填目录 mtime。
func (s *Service) downloadDirectoryTree(ctx context.Context, rfs ports.RemoteFSPort, emitter *xfrcore.Emitter, rootStat ports.RemoteFileStat, baseSpec downloadFileSpec) (SCPDownloadResult, error) {
	req, pl := baseSpec.req, xfrcore.NewRecursiveDownloadPlan(baseSpec.maxFiles, baseSpec.maxBytes)
	if err := xfrcore.WalkRemoteDirTree(ctx, rfs, req.RemoteSource, rootStat, req.LocalDest, req.SymlinkPolicy, pl); err != nil {
		return SCPDownloadResult{}, err
	}
	if err := xfrcore.ValidateRecursivePlan(pl); err != nil {
		return SCPDownloadResult{}, err
	}
	out := SCPDownloadResult{LocalDest: req.LocalDest}
	return out, s.scopedFS.WithRoot(req.LocalRoot, func(root ports.RootHandle) (e error) {
		if e = xfrcore.CreatePlannedDirsAndSymlinks(root, pl.Dirs, nil, req.NoClobber, &out.DirsCreated, &out.SymlinksCreated); e == nil {
			e = s.downloadPlannedFiles(ctx, rfs, root, emitter, pl.Files, baseSpec, &out)
		}
		if e == nil {
			e = xfrcore.CreatePlannedDirsAndSymlinks(root, nil, pl.Symlinks, req.NoClobber, &out.DirsCreated, &out.SymlinksCreated)
		}
		if e == nil && req.PreserveTimes {
			e = xfrcore.ApplyDirTimesOrdered(pl.Dirs, func(a, b xfrcore.PlannedDir) int {
				return cmp.Or(cmp.Compare(b.Local.Depth(), a.Local.Depth()), a.Local.Compare(b.Local))
			},
				func(d xfrcore.PlannedDir) time.Time { return d.ModTime }, func(d xfrcore.PlannedDir, mt time.Time) error { return root.Chtimes(d.Local, mt, mt) }, &out.ModTimePreserved)
		}
		return e
	})
}
func (s *Service) downloadPlannedFiles(ctx context.Context, rfs ports.RemoteFSPort, root ports.RootHandle, emitter *xfrcore.Emitter, files []xfrcore.PlannedFile, baseSpec downloadFileSpec, out *SCPDownloadResult) error {
	for _, f := range files {
		spec := baseSpec
		spec.req.RemoteSource, spec.remoteStat, spec.req.LocalDest, spec.req.Resume = f.Remote, f.Stat, f.Local, false
		b, res, ch, _, mod, fErr := s.downloadFileIntoRoot(ctx, rfs, root, emitter, spec)
		if fErr != nil {
			return fErr
		}
		out.FilesDownloaded, out.BytesTransferred, out.ResumedBytes, out.ChunksTransferred, out.ModTimePreserved = out.FilesDownloaded+1, out.BytesTransferred+b, out.ResumedBytes+res, out.ChunksTransferred+ch, out.ModTimePreserved || mod
	}
	return nil
}
