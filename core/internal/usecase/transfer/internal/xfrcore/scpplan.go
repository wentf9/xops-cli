package xfrcore

import (
	"cmp"
	"context"
	"fmt"
	"io/fs"
	"slices"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
)

// SCP 递归上传/下载写前全图计划（INV-B2 / INV-B4）：遍历阶段完成 SymlinkPolicy、MaxFiles、MaxTotalBytes 与碰撞校验，落盘阶段零再判定。
type (
	// PlannedUploadDir 描述递归上传计划中的单个远端目录及其权限与源 mtime。
	PlannedUploadDir struct {
		Remote  pathalg.RemotePath
		Perm    fs.FileMode
		ModTime time.Time
	}
	// PlannedUploadFile 描述递归上传计划中的单个常规文件（远端目标 + 本地沙箱源）。
	PlannedUploadFile struct {
		PlannedUploadDir
		Local pathalg.LocalRootedDest
	}
	// RecursiveUploadPlan 聚合递归上传全图计划与限额游标。
	RecursiveUploadPlan struct {
		Dirs                 []PlannedUploadDir
		Files                []PlannedUploadFile
		AllLocal             []pathalg.LocalRootedDest
		TotalBytes, MaxBytes uint64
		MaxFiles             int
	}
	// PlannedDir 描述递归下载计划中的单个本地目录及其远端 mtime。
	PlannedDir struct {
		Local   pathalg.LocalRootedDest
		ModTime time.Time
	}
	// PlannedFile 描述递归下载计划中的单个常规文件（远端源 + 本地目标 + 远端 Lstat 快照）。
	PlannedFile struct {
		Remote pathalg.RemotePath
		Local  pathalg.LocalRootedDest
		Stat   ports.RemoteFileStat
	}
	// PlannedSymlink 描述递归下载计划中的单个封闭相对软链。
	PlannedSymlink struct {
		Local  pathalg.LocalRootedDest
		Target string
	}
	// RecursiveDownloadPlan 聚合递归下载全图计划、限额游标与 (dev,ino) 环路访问集（仅经 NewRecursiveDownloadPlan 构造）。
	RecursiveDownloadPlan struct {
		Dirs                 []PlannedDir
		Files                []PlannedFile
		Symlinks             []PlannedSymlink
		AllDests             []pathalg.LocalRootedDest
		TotalBytes, MaxBytes uint64
		MaxFiles             int
		visited              map[string]struct{}
	}
)

// NewRecursiveDownloadPlan 构造带空环路访问集的递归下载计划。
func NewRecursiveDownloadPlan(maxFiles int, maxBytes uint64) *RecursiveDownloadPlan {
	return &RecursiveDownloadPlan{MaxFiles: maxFiles, MaxBytes: maxBytes, visited: make(map[string]struct{})}
}

// WalkLocalUploadTree 按名称有序深度优先遍历沙箱本地目录，构建递归上传计划（软链一律拒绝）。
func WalkLocalUploadTree(
	ctx context.Context,
	//xops:borrowed
	root ports.RootHandle,
	localDir pathalg.LocalRootedDest,
	dirStat ports.LocalFileInfo,
	remoteDir pathalg.RemotePath,
	preserveMode bool,
	pl *RecursiveUploadPlan,
) error {
	if err := ctx.Err(); err != nil || len(pl.AllLocal) >= pl.MaxFiles {
		return PickIf[error](err != nil, err, domi18n.EF(ports.ErrLimitExceeded, domi18n.KeyCommonCountLimit, domi18n.Str("kind", "upload_entries"), domi18n.Int("count", len(pl.AllLocal)), domi18n.Int("limit", pl.MaxFiles)))
	}
	pl.Dirs, pl.AllLocal = append(pl.Dirs, PlannedUploadDir{Remote: remoteDir, Perm: PickIf(preserveMode && dirStat.Perm() != 0, dirStat.Perm(), DefaultDirPerm), ModTime: dirStat.ModTime()}), append(pl.AllLocal, localDir)
	entries, err := root.ReadDir(algebraic.Some(localDir))
	if err != nil {
		return err
	}
	slices.SortFunc(entries, func(a, b ports.LocalDirEntry) int { return cmp.Compare(a.Name(), b.Name()) })
	for _, ent := range entries {
		if err := walkLocalUploadEntry(ctx, root, localDir, remoteDir, ent, preserveMode, pl); err != nil {
			return err
		}
	}
	return nil
}
func walkLocalUploadEntry(ctx context.Context, root ports.RootHandle, localDir pathalg.LocalRootedDest, remoteDir pathalg.RemotePath, ent ports.LocalDirEntry, preserveMode bool, pl *RecursiveUploadPlan) error {
	if len(pl.AllLocal) >= pl.MaxFiles {
		return domi18n.EF(ports.ErrLimitExceeded, domi18n.KeyCommonCountLimit, domi18n.Str("kind", "upload_entries"), domi18n.Int("count", len(pl.AllLocal)), domi18n.Int("limit", pl.MaxFiles))
	}
	childLocal, e1 := localDir.JoinComponent(ent.Name())
	rName, e2 := pathalg.ParseRemoteName(ent.Name())
	childRemote, e3 := remoteDir.Join(rName)
	if err := FirstErr(e1, e2, e3); err != nil {
		return err
	}
	childStat, err := root.Lstat(childLocal)
	if err != nil {
		return err
	}
	switch {
	case childStat.IsSymlink():
		return domi18n.WrapS(ErrSymlinkPolicyDenied, ports.ErrSymlinkRejected, domi18n.KeyUCTransferSymlinkPol, domi18n.Str("policy", pathalg.SymlinkReject.String()), domi18n.BoundStr("path", childLocal.String()))
	case childStat.IsDir():
		return WalkLocalUploadTree(ctx, root, childLocal, childStat, childRemote, preserveMode, pl)
	case childStat.IsRegular():
		if uint64(childStat.Size()) > pl.MaxBytes-pl.TotalBytes {
			return domi18n.EF(fsm.ErrTransferSizeExceeded, domi18n.KeyCommonSizeLimit, domi18n.Str("kind", "upload_total"), domi18n.Uint64("size", pl.TotalBytes+uint64(childStat.Size())), domi18n.Uint64("limit", pl.MaxBytes))
		}
		pl.TotalBytes, pl.Files, pl.AllLocal = pl.TotalBytes+uint64(childStat.Size()), append(pl.Files, PlannedUploadFile{PlannedUploadDir: PlannedUploadDir{Remote: childRemote, Perm: childStat.Perm(), ModTime: childStat.ModTime()}, Local: childLocal}), append(pl.AllLocal, childLocal)
		return nil
	default:
		return domi18n.EF(ports.ErrNotRegularFile, domi18n.KeyCommonPathForbidden, domi18n.BoundStr("path", childLocal.String()), domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyUCTransferReasonNotRegular)))
	}
}

// WalkRemoteDirTree 按名称有序深度优先遍历远端目录，构建递归下载计划并以 (dev,ino) 或路径检测目录环路。
func WalkRemoteDirTree(ctx context.Context, rfs ports.RemoteFSPort, remoteDir pathalg.RemotePath, dirStat ports.RemoteFileStat, localDir pathalg.LocalRootedDest, symPolicy pathalg.SymlinkPolicy, pl *RecursiveDownloadPlan) error {
	if err := ctx.Err(); err != nil || len(pl.AllDests) >= pl.MaxFiles {
		return PickIf[error](err != nil, err, domi18n.EF(ports.ErrLimitExceeded, domi18n.KeyCommonCountLimit, domi18n.Str("kind", "download_entries"), domi18n.Int("count", len(pl.AllDests)), domi18n.Int("limit", pl.MaxFiles)))
	}
	visitKey := PickIf(dirStat.Anchor().HasDevIno(), fmt.Sprintf("%d:%d", dirStat.Anchor().Dev(), dirStat.Anchor().Ino()), remoteDir.String())
	if _, seen := pl.visited[visitKey]; seen {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyUCTransferRemoteCycle, domi18n.BoundStr("path", remoteDir.String()))
	}
	pl.visited[visitKey], pl.Dirs, pl.AllDests = struct{}{}, append(pl.Dirs, PlannedDir{Local: localDir, ModTime: dirStat.ModTime()}), append(pl.AllDests, localDir)
	entries, err := rfs.ReadDir(ctx, remoteDir)
	if err != nil {
		return err
	}
	slices.SortFunc(entries, func(a, b ports.RemoteDirEntry) int { return a.Name().Compare(b.Name()) })
	for _, ent := range entries {
		if err := walkRemoteEntry(ctx, rfs, remoteDir, localDir, ent, symPolicy, pl); err != nil {
			return err
		}
	}
	return nil
}
func walkRemoteEntry(ctx context.Context, rfs ports.RemoteFSPort, remoteDir pathalg.RemotePath, localDir pathalg.LocalRootedDest, ent ports.RemoteDirEntry, symPolicy pathalg.SymlinkPolicy, pl *RecursiveDownloadPlan) error {
	if len(pl.AllDests) >= pl.MaxFiles {
		return domi18n.EF(ports.ErrLimitExceeded, domi18n.KeyCommonCountLimit, domi18n.Str("kind", "download_entries"), domi18n.Int("count", len(pl.AllDests)), domi18n.Int("limit", pl.MaxFiles))
	}
	childRemote, e1 := remoteDir.Join(ent.Name())
	childLocal, e2 := localDir.JoinRemoteName(ent.Name())
	if err := FirstErr(e1, e2); err != nil {
		return err
	}
	childStat, err := rfs.Lstat(ctx, childRemote)
	if err != nil {
		return err
	}
	switch childStat.FileType() {
	case ports.RemoteFileDir:
		return WalkRemoteDirTree(ctx, rfs, childRemote, childStat, childLocal, symPolicy, pl)
	case ports.RemoteFileRegular:
		if uint64(childStat.Size()) > pl.MaxBytes-pl.TotalBytes {
			return domi18n.EF(fsm.ErrTransferSizeExceeded, domi18n.KeyCommonSizeLimit, domi18n.Str("kind", "download_total"), domi18n.Uint64("size", pl.TotalBytes+uint64(childStat.Size())), domi18n.Uint64("limit", pl.MaxBytes))
		}
		pl.TotalBytes, pl.Files, pl.AllDests = pl.TotalBytes+uint64(childStat.Size()), append(pl.Files, PlannedFile{Remote: childRemote, Local: childLocal, Stat: childStat}), append(pl.AllDests, childLocal)
		return nil
	case ports.RemoteFileSymlink:
		if symPolicy != pathalg.SymlinkContainedRelative {
			return domi18n.WrapS(ErrSymlinkPolicyDenied, ports.ErrSymlinkRejected, domi18n.KeyUCTransferSymlinkPol, domi18n.Str("policy", symPolicy.String()), domi18n.BoundStr("path", childRemote.String()))
		}
		target, rErr := rfs.ReadLink(ctx, childRemote)
		if rErr == nil {
			pl.Symlinks, pl.AllDests = append(pl.Symlinks, PlannedSymlink{Local: childLocal, Target: target}), append(pl.AllDests, childLocal)
		}
		return rErr
	default:
		return domi18n.EF(ErrRemoteObjectUnsupported, domi18n.KeyUCTransferRemoteType, domi18n.BoundStr("path", childRemote.String()), domi18n.Str("kind", childStat.FileType().String()))
	}
}

// ValidateRecursivePlan 校验下载全图跨平台路径碰撞与软链集合封闭性（失败统一包裹 ErrSymlinkPolicyDenied）。
func ValidateRecursivePlan(pl *RecursiveDownloadPlan) error {
	err := pathalg.CheckPathCollisions(pl.AllDests)
	if err == nil && len(pl.Symlinks) > 0 {
		bindings := make([]pathalg.SymlinkBinding, 0, len(pl.Symlinks))
		for _, sl := range pl.Symlinks {
			b, bErr := pathalg.NewSymlinkBinding(sl.Local, sl.Target)
			if bErr != nil {
				return domi18n.WrapSentinel(ErrSymlinkPolicyDenied, bErr)
			}
			bindings = append(bindings, b)
		}
		err = pathalg.ValidateContainedSymlinkSet(bindings)
	}
	return PickIf[error](err != nil, domi18n.WrapSentinel(ErrSymlinkPolicyDenied, err), nil)
}

// CreatePlannedDirsAndSymlinks 依序创建计划目录与软链，并经计数指针实时累计已创建数量（失败前已完成部分保持计数）。
func CreatePlannedDirsAndSymlinks(
	//xops:borrowed
	root ports.RootHandle,
	dirs []PlannedDir,
	symlinks []PlannedSymlink,
	noClobber bool,
	dirsCreated, symlinksCreated *int,
) error {
	for _, d := range dirs {
		if err := root.MkdirAll(d.Local, DefaultDirPerm); err != nil {
			return err
		}
		*dirsCreated++
	}
	for _, sl := range symlinks {
		if err := CreateLocalSymlink(root, sl.Local, sl.Target, noClobber); err != nil {
			return err
		}
		*symlinksCreated++
	}
	return nil
}
