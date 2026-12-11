package xfrtree

import (
	"cmp"
	"context"
	"strings"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/remotecanon"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/internal/xfrcore"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/internal/xfrrelay"
	"github.com/wentf9/xops-cli/core/ports"
)

type CopyRemoteTreeResult struct {
	SrcPath          pathalg.RemotePath
	DstPath          pathalg.RemotePath
	FilesCopied      int
	DirsCreated      int
	FilesSkipped     int
	BytesCopied      int64
	Digest           algebraic.Option[security.Digest]
	ModTimePreserved bool
}

type CopyRemoteTreeParams struct {
	SrcPath         pathalg.RemotePath
	DstPath         pathalg.RemotePath
	ExpandIntoDir   bool
	NoClobber       bool
	OverwritePolicy xfrcore.OverwritePolicy
	Interaction     ports.InteractionPort
	OverwritePrompt xfrcore.OverwritePromptFunc
	PreserveMode    bool
	PreserveTimes   bool
	SymlinkPolicy   pathalg.SymlinkPolicy
	ChunkSize       int64
	MaxFiles        int
	MaxBytes        uint64
	RenameSpec      ports.RemoteRenameSpec
	ExpectedAnchor  algebraic.Option[ports.RemoteFileAnchor]
	OpID            security.OperationID
	StartedAt       time.Time
	StrictPaths     bool
	Binding         security.OperationBinding
	BuildStagePath  func(finalDest pathalg.RemotePath) (pathalg.RemotePath, error)
}

func ResolveCopyTreeSymlinkPolicy(policy pathalg.SymlinkPolicy, src pathalg.RemotePath) (pathalg.SymlinkPolicy, error) {
	if !policy.IsValid() || policy != pathalg.SymlinkReject {
		return pathalg.SymlinkReject, domi18n.WrapS(
			xfrcore.ErrSymlinkPolicyDenied,
			ports.ErrSymlinkRejected,
			domi18n.KeyUCTransferSymlinkPol,
			domi18n.Str("policy", policy.String()),
			domi18n.BoundStr("path", src.String()),
		)
	}
	return pathalg.SymlinkReject, nil
}

func CopyRemoteTree(
	ctx context.Context,
	rfs ports.RemoteFSPort,
	emitter *xfrcore.Emitter,
	p CopyRemoteTreeParams,
) (CopyRemoteTreeResult, error) {
	if ctx == nil {
		return CopyRemoteTreeResult{}, xfrcore.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return CopyRemoteTreeResult{}, err
	}
	srcStat, err := rfs.Lstat(ctx, p.SrcPath)
	if err != nil {
		return CopyRemoteTreeResult{}, err
	}
	switch srcStat.FileType() {
	case ports.RemoteFileSymlink:
		return CopyRemoteTreeResult{}, domi18n.WrapS(
			xfrcore.ErrSymlinkPolicyDenied,
			ports.ErrSymlinkRejected,
			domi18n.KeyUCTransferSymlinkPol,
			domi18n.Str("policy", pathalg.SymlinkReject.String()),
			domi18n.BoundStr("path", p.SrcPath.String()),
		)
	case ports.RemoteFileRegular:
		return copyRemoteSingleFile(ctx, rfs, emitter, srcStat, p)
	case ports.RemoteFileDir:
		return copyRemoteDir(ctx, rfs, emitter, srcStat, p)
	default:
		return CopyRemoteTreeResult{}, domi18n.EF(
			xfrcore.ErrRemoteObjectUnsupported,
			domi18n.KeyUCTransferRemoteType,
			domi18n.BoundStr("path", p.SrcPath.String()),
			domi18n.Str("kind", srcStat.FileType().String()),
		)
	}
}

func copyRemoteSingleFile(
	ctx context.Context,
	rfs ports.RemoteFSPort,
	emitter *xfrcore.Emitter,
	srcStat ports.RemoteFileStat,
	p CopyRemoteTreeParams,
) (CopyRemoteTreeResult, error) {
	if uint64(srcStat.Size()) > p.MaxBytes {
		return CopyRemoteTreeResult{}, domi18n.EF(
			fsm.ErrTransferSizeExceeded,
			domi18n.KeyCommonSizeLimit,
			domi18n.Str("kind", "remote_file"),
			domi18n.Int64("size", srcStat.Size()),
			domi18n.Uint64("limit", p.MaxBytes),
		)
	}
	finalDst, err := remotecanon.ResolveUploadTarget(ctx, rfs, p.DstPath, remoteBaseName(p.SrcPath), p.ExpandIntoDir, false, false, xfrcore.ErrInvalidRequest)
	if err != nil {
		return CopyRemoteTreeResult{}, err
	}
	res, err := xfrrelay.ExecuteCopyRemoteFile(ctx, xfrrelay.CopyRemoteFileExecParams{
		StrictPaths: p.StrictPaths, Binding: p.Binding, SrcPath: p.SrcPath, DstPath: finalDst,
		PreserveMode: p.PreserveMode, PreserveTimes: p.PreserveTimes, ChunkSize: p.ChunkSize, RenameSpec: p.RenameSpec,
		OverwritePolicy: p.OverwritePolicy, Interaction: p.Interaction, OverwritePrompt: p.OverwritePrompt,
		OpID: p.OpID, StartedAt: p.StartedAt, BuildStagePath: p.BuildStagePath,
	}, rfs, emitter)
	if err != nil {
		return CopyRemoteTreeResult{}, err
	}
	if res.Skipped {
		return CopyRemoteTreeResult{SrcPath: p.SrcPath, DstPath: res.DstPath, FilesSkipped: 1}, nil
	}
	return CopyRemoteTreeResult{
		SrcPath:          p.SrcPath,
		DstPath:          res.DstPath,
		FilesCopied:      1,
		BytesCopied:      res.BytesCopied,
		Digest:           algebraic.Some(res.Digest),
		ModTimePreserved: res.ModTimePreserved,
	}, nil
}

func copyRemoteDir(
	ctx context.Context,
	rfs ports.RemoteFSPort,
	emitter *xfrcore.Emitter,
	srcStat ports.RemoteFileStat,
	p CopyRemoteTreeParams,
) (CopyRemoteTreeResult, error) {
	if p.ExpectedAnchor.IsSome() {
		return CopyRemoteTreeResult{}, domi18n.EF(xfrcore.ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "ExpectedAnchor"))
	}
	sent := canonSentinels()
	ns, err := remotecanon.ProbeNamespace(ctx, rfs, sent.Invalid)
	if err != nil {
		return CopyRemoteTreeResult{}, err
	}
	rootDst, err := remotecanon.ResolveUploadTarget(ctx, rfs, p.DstPath, remoteBaseName(p.SrcPath), p.ExpandIntoDir, false, true, xfrcore.ErrInvalidRequest)
	if err != nil {
		return CopyRemoteTreeResult{}, err
	}
	if err := checkCopyDirOverlap(ctx, rfs, ns, p.SrcPath, rootDst, srcStat, sent); err != nil {
		return CopyRemoteTreeResult{}, err
	}
	if err := remotecanon.VerifyPathAuthorizedWithNS(ctx, p.StrictPaths, rfs, ns, p.Binding, p.SrcPath, sent); err != nil {
		return CopyRemoteTreeResult{}, err
	}
	if err := remotecanon.VerifyPathAuthorizedWithNS(ctx, p.StrictPaths, rfs, ns, p.Binding, rootDst, sent); err != nil {
		return CopyRemoteTreeResult{}, err
	}
	if p.NoClobber {
		if exists, _, iErr := remotecanon.InspectUploadTarget(ctx, rfs, rootDst); iErr != nil {
			return CopyRemoteTreeResult{}, iErr
		} else if exists {
			return CopyRemoteTreeResult{}, domi18n.EF(
				ports.ErrAlreadyExists,
				domi18n.KeyCommonPathForbidden,
				domi18n.BoundStr("path", rootDst.String()),
				domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyUCTransferReasonNoClobber)),
			)
		}
	}
	pl := &xfrcore.RelayTreePlan{MaxFiles: p.MaxFiles, MaxBytes: p.MaxBytes}
	if err := xfrcore.WalkRemoteSourceTree(ctx, rfs, p.SrcPath, srcStat, rootDst, p.PreserveMode, pl); err != nil {
		return CopyRemoteTreeResult{}, err
	}
	if err := checkRemoteTreeCollisions(pl); err != nil {
		return CopyRemoteTreeResult{}, err
	}
	return commitCopyDirPlan(ctx, rfs, ns, emitter, rootDst, pl, p, sent)
}

func checkCopyDirOverlap(
	ctx context.Context,
	rfs ports.RemoteFSPort,
	ns remotecanon.RemoteNamespace,
	srcPath, rootDst pathalg.RemotePath,
	srcStat ports.RemoteFileStat,
	sent remotecanon.Sentinels,
) error {
	srcCanon, e1 := remotecanon.ResolveCanonicalPathWithNS(ctx, rfs, ns, srcPath, sent)
	dstCanon, e2 := remotecanon.ResolveCanonicalPathWithNS(ctx, rfs, ns, rootDst, sent)
	if err := cmp.Or(e1, e2); err != nil {
		return err
	}
	if xfrcore.IsSameRemotePathWithNS(ns, srcCanon, dstCanon) {
		return domi18n.EF(xfrcore.ErrInvalidRequest, domi18n.KeyUCTransferSelfCopyForbidden, domi18n.BoundStr("src", srcCanon.String()), domi18n.BoundStr("dst", dstCanon.String()))
	}
	if xfrcore.IsRemoteSubtreeOverlapWithNS(ns, srcCanon, dstCanon) {
		return domi18n.EF(xfrcore.ErrInvalidRequest, domi18n.KeyUCTransferSubtreeOverlap, domi18n.BoundStr("src", srcCanon.String()), domi18n.BoundStr("dst", dstCanon.String()))
	}
	if dstStat, err := rfs.Stat(ctx, rootDst); err == nil && xfrcore.IsSameRemoteAnchor(srcStat, dstStat) {
		return domi18n.EF(xfrcore.ErrInvalidRequest, domi18n.KeyUCTransferSelfCopyForbidden, domi18n.BoundStr("src", srcPath.String()), domi18n.BoundStr("dst", rootDst.String()))
	}
	return nil
}

func checkRemoteTreeCollisions(pl *xfrcore.RelayTreePlan) error {
	allDsts := make([]string, 0, len(pl.Dirs)+len(pl.Files))
	for _, d := range pl.Dirs {
		allDsts = append(allDsts, d.Dst.String())
	}
	for _, f := range pl.Files {
		allDsts = append(allDsts, f.Dst.String())
	}
	if err := pathalg.CheckComponentCollisions(allDsts); err != nil {
		return domi18n.WrapSentinel(xfrcore.ErrSymlinkPolicyDenied, err)
	}
	return nil
}

func commitCopyDirPlan(
	ctx context.Context,
	rfs ports.RemoteFSPort,
	ns remotecanon.RemoteNamespace,
	emitter *xfrcore.Emitter,
	rootDst pathalg.RemotePath,
	pl *xfrcore.RelayTreePlan,
	p CopyRemoteTreeParams,
	sent remotecanon.Sentinels,
) (CopyRemoteTreeResult, error) {
	skipped, err := filterCopyTreeOverwriteConflicts(ctx, rfs, ns, pl, p, sent)
	if err != nil {
		return CopyRemoteTreeResult{}, err
	}
	out := CopyRemoteTreeResult{SrcPath: p.SrcPath, DstPath: rootDst, FilesSkipped: skipped}
	if err := createPlannedCopyDirs(ctx, rfs, ns, pl.Dirs, p, sent, &out); err != nil {
		return out, err
	}
	if err := copyPlannedFiles(ctx, rfs, ns, emitter, pl, p, sent, &out); err != nil {
		return out, err
	}
	if p.PreserveTimes {
		if err := xfrcore.ApplyDirTimesOrdered(pl.Dirs, func(a, b xfrcore.PlannedRelayDir) int {
			return cmp.Or(cmp.Compare(strings.Count(b.Dst.String(), "/"), strings.Count(a.Dst.String(), "/")), a.Dst.Compare(b.Dst))
		}, func(d xfrcore.PlannedRelayDir) time.Time { return d.ModTime }, func(d xfrcore.PlannedRelayDir, mt time.Time) error {
			return rfs.Chtimes(ctx, d.Dst, mt, mt)
		}, &out.ModTimePreserved); err != nil {
			return out, err
		}
	}
	return out, nil
}

func createPlannedCopyDirs(
	ctx context.Context,
	rfs ports.RemoteFSPort,
	ns remotecanon.RemoteNamespace,
	dirs []xfrcore.PlannedRelayDir,
	p CopyRemoteTreeParams,
	sent remotecanon.Sentinels,
	out *CopyRemoteTreeResult,
) error {
	for _, d := range dirs {
		if err := remotecanon.VerifyPathAuthorizedWithNS(ctx, p.StrictPaths, rfs, ns, p.Binding, d.Dst, sent); err != nil {
			return err
		}
		exists, isDir, err := remotecanon.InspectUploadTarget(ctx, rfs, d.Dst)
		if err != nil {
			return err
		}
		if exists && !isDir {
			return domi18n.EF(
				ports.ErrAlreadyExists,
				domi18n.KeyCommonPathForbidden,
				domi18n.BoundStr("path", d.Dst.String()),
				domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyUCTransferReasonExistsNonDir)),
			)
		}
		if err := rfs.MkdirAll(ctx, d.Dst, d.Perm); err != nil {
			return err
		}
		out.DirsCreated++
	}
	return nil
}

func copyPlannedFiles(
	ctx context.Context,
	rfs ports.RemoteFSPort,
	ns remotecanon.RemoteNamespace,
	emitter *xfrcore.Emitter,
	pl *xfrcore.RelayTreePlan,
	p CopyRemoteTreeParams,
	sent remotecanon.Sentinels,
	out *CopyRemoteTreeResult,
) error {
	var dirProg *xfrcore.DirProgress
	if len(pl.Files) > 0 {
		dirProg = xfrcore.NewDirProgress(pl.TotalBytes, uint32(len(pl.Files)))
	}
	for _, f := range pl.Files {
		if err := copyOnePlannedFile(ctx, rfs, ns, emitter, f, p, sent, dirProg, out); err != nil {
			return err
		}
	}
	return nil
}

func copyOnePlannedFile(
	ctx context.Context,
	rfs ports.RemoteFSPort,
	ns remotecanon.RemoteNamespace,
	emitter *xfrcore.Emitter,
	f xfrcore.PlannedRelayFile,
	p CopyRemoteTreeParams,
	sent remotecanon.Sentinels,
	dirProg *xfrcore.DirProgress,
	out *CopyRemoteTreeResult,
) error {
	if err := remotecanon.VerifyPathAuthorizedWithNS(ctx, p.StrictPaths, rfs, ns, p.Binding, f.Src, sent); err != nil {
		return err
	}
	if err := remotecanon.VerifyPathAuthorizedWithNS(ctx, p.StrictPaths, rfs, ns, p.Binding, f.Dst, sent); err != nil {
		return err
	}
	if exists, isDir, err := remotecanon.InspectUploadTarget(ctx, rfs, f.Dst); err != nil || (exists && (isDir || p.NoClobber)) {
		if err != nil {
			return err
		}
		if isDir {
			return domi18n.EF(
				ports.ErrRemoteIsDir,
				domi18n.KeyCommonPathForbidden,
				domi18n.BoundStr("path", f.Dst.String()),
				domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyUCTransferReasonTargetIsDir)),
			)
		}
		return domi18n.EF(
			ports.ErrAlreadyExists,
			domi18n.KeyCommonPathForbidden,
			domi18n.BoundStr("path", f.Dst.String()),
			domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyUCTransferReasonAlreadyExist)),
		)
	}
	stagePath, err := p.BuildStagePath(f.Dst)
	if err != nil {
		return err
	}
	_, preserved, err := xfrcore.StreamRemoteToRemoteFile(ctx, rfs, rfs, emitter, xfrcore.RelayFileStreamParams{
		SrcPath: f.Src, DstPath: f.Dst, StagePath: stagePath, Size: f.Size, ChunkSize: p.ChunkSize,
		Perm: f.Perm, ApplyPerm: p.PreserveMode, PreserveTimes: p.PreserveTimes, ModTime: f.ModTime,
		RenameSpec: p.RenameSpec, TransferID: p.OpID, StartedAt: p.StartedAt,
		DirProgress: dirProg, FilePath: f.Dst.String(),
	})
	if err != nil {
		return err
	}
	out.FilesCopied++
	out.BytesCopied += f.Size
	out.ModTimePreserved = out.ModTimePreserved || preserved
	dirProg.MarkFileCompleted(ctx, emitter, p.OpID, fsm.TransferDirectionUpload, f.Dst.String(), uint64(f.Size), p.StartedAt, "relay")
	return nil
}

func remoteBaseName(p pathalg.RemotePath) string {
	if b, ok := p.Base(); ok {
		return b.String()
	}
	return ""
}
