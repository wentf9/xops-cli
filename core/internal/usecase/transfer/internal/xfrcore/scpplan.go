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
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/remotecanon"
	"github.com/wentf9/xops-cli/core/ports"
)

type (
	PlannedUploadDir struct {
		Remote  pathalg.RemotePath
		Perm    fs.FileMode
		ModTime time.Time
	}
	PlannedUploadFile struct {
		PlannedUploadDir
		Local pathalg.LocalRootedDest
		Size  int64
	}
	RecursiveUploadPlan struct {
		Dirs                 []PlannedUploadDir
		Files                []PlannedUploadFile
		AllLocal             []pathalg.LocalRootedDest
		TotalBytes, MaxBytes uint64
		MaxFiles             int
		SymlinkPolicy        pathalg.SymlinkPolicy
		SymlinksSkipped      int
		FilesSkipped         int
		Flavor               pathalg.LocalPathFlavor
	}
	PlannedDir struct {
		Local   pathalg.LocalRootedDest
		ModTime time.Time
	}
	PlannedFile struct {
		Remote pathalg.RemotePath
		Local  pathalg.LocalRootedDest
		Stat   ports.RemoteFileStat
	}
	PlannedSymlink struct {
		Local  pathalg.LocalRootedDest
		Target string
	}
	RecursiveDownloadPlan struct {
		Dirs                 []PlannedDir
		Files                []PlannedFile
		Symlinks             []PlannedSymlink
		AllDests             []pathalg.LocalRootedDest
		TotalBytes, MaxBytes uint64
		MaxFiles             int
		SymlinksSkipped      int
		FilesSkipped         int
		StrictPaths          bool
		AuthBinding          security.OperationBinding
		Flavor               pathalg.LocalPathFlavor
		ns                   remotecanon.RemoteNamespace
		visited              map[string]struct{}
	}
)

func EffectiveLocalFlavor(f pathalg.LocalPathFlavor) pathalg.LocalPathFlavor {
	if f.IsValid() {
		return f
	}
	return pathalg.LocalPathFlavorWindows
}

func NewRecursiveDownloadPlan(maxFiles int, maxBytes uint64) *RecursiveDownloadPlan {
	return &RecursiveDownloadPlan{MaxFiles: maxFiles, MaxBytes: maxBytes, visited: make(map[string]struct{})}
}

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
		if err != nil {
			return err
		}
		return domi18n.EF(ports.ErrLimitExceeded, domi18n.KeyCommonCountLimit, domi18n.Str("kind", "upload_entries"), domi18n.Int("count", len(pl.AllLocal)), domi18n.Int("limit", pl.MaxFiles))
	}
	dirPerm := DefaultDirPerm
	if preserveMode && dirStat.Perm() != 0 {
		dirPerm = dirStat.Perm()
	}
	pl.Dirs = append(pl.Dirs, PlannedUploadDir{Remote: remoteDir, Perm: dirPerm, ModTime: dirStat.ModTime()})
	pl.AllLocal = append(pl.AllLocal, localDir)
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
func walkLocalUploadEntry(
	ctx context.Context,
	root ports.RootHandle,
	localDir pathalg.LocalRootedDest,
	remoteDir pathalg.RemotePath,
	ent ports.LocalDirEntry,
	preserveMode bool,
	pl *RecursiveUploadPlan,
) error {
	if len(pl.AllLocal) >= pl.MaxFiles {
		return domi18n.EF(ports.ErrLimitExceeded, domi18n.KeyCommonCountLimit, domi18n.Str("kind", "upload_entries"), domi18n.Int("count", len(pl.AllLocal)), domi18n.Int("limit", pl.MaxFiles))
	}
	childLocal, e1 := localDir.JoinComponentFor(ent.Name(), EffectiveLocalFlavor(pl.Flavor))
	rName, e2 := pathalg.ParseRemoteName(ent.Name())
	childRemote, e3 := remoteDir.Join(rName)
	if err := cmp.Or(e1, e2, e3); err != nil {
		return err
	}
	childStat, err := root.Lstat(childLocal)
	if err != nil {
		return err
	}
	switch {
	case childStat.IsSymlink():
		if pl.SymlinkPolicy == pathalg.SymlinkSkip {
			pl.SymlinksSkipped++
			return nil
		}
		return domi18n.WrapS(
			ErrSymlinkPolicyDenied,
			ports.ErrSymlinkRejected,
			domi18n.KeyUCTransferSymlinkPol,
			domi18n.Str("policy", pl.SymlinkPolicy.String()),
			domi18n.BoundStr("path", childLocal.String()),
		)
	case childStat.IsDir():
		return WalkLocalUploadTree(ctx, root, childLocal, childStat, childRemote, preserveMode, pl)
	case childStat.IsRegular():
		if uint64(childStat.Size()) > pl.MaxBytes-pl.TotalBytes {
			return domi18n.EF(
				fsm.ErrTransferSizeExceeded,
				domi18n.KeyCommonSizeLimit,
				domi18n.Str("kind", "upload_total"),
				domi18n.Uint64("size", pl.TotalBytes+uint64(childStat.Size())),
				domi18n.Uint64("limit", pl.MaxBytes),
			)
		}
		pl.TotalBytes, pl.Files, pl.AllLocal = pl.TotalBytes+uint64(childStat.Size()), append(pl.Files, PlannedUploadFile{
			PlannedUploadDir: PlannedUploadDir{Remote: childRemote, Perm: childStat.Perm(), ModTime: childStat.ModTime()},
			Local:            childLocal,
			Size:             childStat.Size(),
		}), append(pl.AllLocal, childLocal)
		return nil
	default:
		return domi18n.EF(
			ports.ErrNotRegularFile,
			domi18n.KeyCommonPathForbidden,
			domi18n.BoundStr("path", childLocal.String()),
			domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyUCTransferReasonNotRegular)),
		)
	}
}

func WalkRemoteDirTree(
	ctx context.Context,
	rfs ports.RemoteFSPort,
	remoteDir pathalg.RemotePath,
	dirStat ports.RemoteFileStat,
	localDir pathalg.LocalRootedDest,
	symPolicy pathalg.SymlinkPolicy,
	pl *RecursiveDownloadPlan,
) error {
	if err := ctx.Err(); err != nil || len(pl.AllDests) >= pl.MaxFiles {
		if err != nil {
			return err
		}
		return domi18n.EF(ports.ErrLimitExceeded, domi18n.KeyCommonCountLimit, domi18n.Str("kind", "download_entries"), domi18n.Int("count", len(pl.AllDests)), domi18n.Int("limit", pl.MaxFiles))
	}
	visitKey, err := resolveRemoteDirVisitKey(ctx, rfs, remoteDir, dirStat, symPolicy, pl)
	if err != nil {
		return err
	}
	if _, seen := pl.visited[visitKey]; seen {
		if symPolicy == pathalg.SymlinkFollow {
			return domi18n.WrapS(ErrSymlinkPolicyDenied, ports.ErrSymlinkRejected, domi18n.KeyUCTransferRemoteCycle, domi18n.BoundStr("path", remoteDir.String()))
		}
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyUCTransferRemoteCycle, domi18n.BoundStr("path", remoteDir.String()))
	}
	pl.visited[visitKey] = struct{}{}
	defer delete(pl.visited, visitKey)
	pl.Dirs, pl.AllDests = append(pl.Dirs, PlannedDir{Local: localDir, ModTime: dirStat.ModTime()}), append(pl.AllDests, localDir)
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

func ensureRemotePlanNS(ctx context.Context, rfs ports.RemoteFSPort, pl *RecursiveDownloadPlan) (remotecanon.RemoteNamespace, error) {
	if pl.ns.IsValid() {
		return pl.ns, nil
	}
	ns, err := remotecanon.ProbeNamespace(ctx, rfs, ErrInvalidRequest)
	if err == nil {
		pl.ns = ns
	}
	return ns, err
}

func resolveRemoteDirVisitKey(
	ctx context.Context,
	rfs ports.RemoteFSPort,
	remoteDir pathalg.RemotePath,
	dirStat ports.RemoteFileStat,
	symPolicy pathalg.SymlinkPolicy,
	pl *RecursiveDownloadPlan,
) (string, error) {
	if dirStat.Anchor().HasDevIno() {
		return fmt.Sprintf("%d:%d", dirStat.Anchor().Dev(), dirStat.Anchor().Ino()), nil
	}
	if symPolicy != pathalg.SymlinkFollow {
		return remoteDir.String(), nil
	}
	ns, err := ensureRemotePlanNS(ctx, rfs, pl)
	if err != nil {
		return "", err
	}
	sent := remotecanon.Sentinels{Invalid: ErrInvalidRequest, Symlink: ErrSymlinkPolicyDenied}
	canon, err := remotecanon.ResolveCanonicalPathWithNS(ctx, rfs, ns, remoteDir, sent)
	if err != nil {
		return "", err
	}
	return canon.String(), nil
}

func walkRemoteEntry(
	ctx context.Context,
	rfs ports.RemoteFSPort,
	remoteDir pathalg.RemotePath,
	localDir pathalg.LocalRootedDest,
	ent ports.RemoteDirEntry,
	symPolicy pathalg.SymlinkPolicy,
	pl *RecursiveDownloadPlan,
) error {
	if len(pl.AllDests) >= pl.MaxFiles {
		return domi18n.EF(ports.ErrLimitExceeded, domi18n.KeyCommonCountLimit, domi18n.Str("kind", "download_entries"), domi18n.Int("count", len(pl.AllDests)), domi18n.Int("limit", pl.MaxFiles))
	}
	childRemote, e1 := remoteDir.Join(ent.Name())
	childLocal, e2 := localDir.JoinRemoteNameFor(ent.Name(), EffectiveLocalFlavor(pl.Flavor))
	if err := cmp.Or(e1, e2); err != nil {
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
		return appendPlannedRegularFile(childRemote, childLocal, childStat, pl)
	case ports.RemoteFileSymlink:
		return walkRemoteSymlinkEntry(ctx, rfs, childRemote, childLocal, symPolicy, pl)
	default:
		return domi18n.EF(ErrRemoteObjectUnsupported, domi18n.KeyUCTransferRemoteType, domi18n.BoundStr("path", childRemote.String()), domi18n.Str("kind", childStat.FileType().String()))
	}
}

func appendPlannedRegularFile(remoteSrc pathalg.RemotePath, localDest pathalg.LocalRootedDest, st ports.RemoteFileStat, pl *RecursiveDownloadPlan) error {
	if uint64(st.Size()) > pl.MaxBytes-pl.TotalBytes {
		return domi18n.EF(
			fsm.ErrTransferSizeExceeded,
			domi18n.KeyCommonSizeLimit,
			domi18n.Str("kind", "download_total"),
			domi18n.Uint64("size", pl.TotalBytes+uint64(st.Size())),
			domi18n.Uint64("limit", pl.MaxBytes),
		)
	}
	pl.TotalBytes += uint64(st.Size())
	pl.Files = append(pl.Files, PlannedFile{Remote: remoteSrc, Local: localDest, Stat: st})
	pl.AllDests = append(pl.AllDests, localDest)
	return nil
}

func walkRemoteSymlinkEntry(
	ctx context.Context,
	rfs ports.RemoteFSPort,
	childRemote pathalg.RemotePath,
	childLocal pathalg.LocalRootedDest,
	symPolicy pathalg.SymlinkPolicy,
	pl *RecursiveDownloadPlan,
) error {
	switch symPolicy {
	case pathalg.SymlinkSkip:
		pl.SymlinksSkipped++
		return nil
	case pathalg.SymlinkContainedRelative:
		target, rErr := rfs.ReadLink(ctx, childRemote)
		if rErr == nil {
			pl.Symlinks, pl.AllDests = append(pl.Symlinks, PlannedSymlink{Local: childLocal, Target: target}), append(pl.AllDests, childLocal)
		}
		return rErr
	case pathalg.SymlinkFollow:
		return walkRemoteFollowedSymlink(ctx, rfs, childRemote, childLocal, symPolicy, pl)
	default:
		return domi18n.WrapS(
			ErrSymlinkPolicyDenied,
			ports.ErrSymlinkRejected,
			domi18n.KeyUCTransferSymlinkPol,
			domi18n.Str("policy", symPolicy.String()),
			domi18n.BoundStr("path", childRemote.String()),
		)
	}
}

func walkRemoteFollowedSymlink(
	ctx context.Context,
	rfs ports.RemoteFSPort,
	childRemote pathalg.RemotePath,
	childLocal pathalg.LocalRootedDest,
	symPolicy pathalg.SymlinkPolicy,
	pl *RecursiveDownloadPlan,
) error {
	ns, err := ensureRemotePlanNS(ctx, rfs, pl)
	if err != nil {
		return err
	}
	sent := remotecanon.Sentinels{Invalid: ErrInvalidRequest, Symlink: ErrSymlinkPolicyDenied}
	resolved, targetStat, err := remotecanon.DereferenceRemoteSymlink(ctx, rfs, ns, childRemote, sent)
	if err != nil {
		return err
	}
	if err := remotecanon.VerifyPathAuthorizedWithNS(ctx, pl.StrictPaths, rfs, ns, pl.AuthBinding, resolved, sent); err != nil {
		return err
	}
	switch targetStat.FileType() {
	case ports.RemoteFileRegular:
		return appendPlannedRegularFile(resolved, childLocal, targetStat, pl)
	case ports.RemoteFileDir:
		return WalkRemoteDirTree(ctx, rfs, resolved, targetStat, childLocal, symPolicy, pl)
	default:
		return domi18n.EF(ErrRemoteObjectUnsupported, domi18n.KeyUCTransferRemoteType, domi18n.BoundStr("path", resolved.String()), domi18n.Str("kind", targetStat.FileType().String()))
	}
}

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
	if err != nil {
		return domi18n.WrapSentinel(ErrSymlinkPolicyDenied, err)
	}
	return nil
}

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
