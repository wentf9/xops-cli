package xfrtree

import (
	"cmp"
	"context"
	"errors"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/remotecanon"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/internal/xfrcore"
	"github.com/wentf9/xops-cli/core/ports"
)

type RenamePrecheckResult struct {
	Done           bool
	Skipped        bool
	CaseOnlyRename bool
}

type remoteRenameRelation uint8

const (
	remoteRenameDistinct remoteRenameRelation = iota
	remoteRenameSameEntry
	remoteRenameCaseOnly
	remoteRenameSubtreeOverlap
)

func PrecheckRemoteRename(
	ctx context.Context,
	rfs ports.RemoteFSPort,
	oldPath, newPath pathalg.RemotePath,
	hasExpectedAnchor bool,
	ovPol xfrcore.OverwritePolicy,
	interaction ports.InteractionPort,
	prompt xfrcore.OverwritePromptFunc,
) (RenamePrecheckResult, error) {
	if oldPath.IsRoot() {
		return RenamePrecheckResult{}, forbiddenRenameRootErr(oldPath)
	}
	if newPath.IsRoot() {
		return RenamePrecheckResult{}, forbiddenRenameRootErr(newPath)
	}
	if oldPath.IsWindowsDriveRoot() || newPath.IsWindowsDriveRoot() {
		if err := rejectWinDriveRootRename(ctx, rfs, oldPath, newPath); err != nil {
			return RenamePrecheckResult{}, err
		}
	}
	oldStat, oldErr := rfs.Lstat(ctx, oldPath)
	if oldErr != nil {
		return RenamePrecheckResult{}, oldErr
	}
	rel, relErr := checkRemoteRenameRelation(ctx, rfs, oldPath, newPath, oldStat)
	if relErr != nil {
		return RenamePrecheckResult{}, relErr
	}
	switch rel {
	case remoteRenameSameEntry:
		return RenamePrecheckResult{Done: !hasExpectedAnchor}, nil
	case remoteRenameCaseOnly:
		return RenamePrecheckResult{CaseOnlyRename: true}, nil
	case remoteRenameSubtreeOverlap:
		return RenamePrecheckResult{}, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyUCTransferSubtreeOverlap, domi18n.BoundStr("src", oldPath.String()), domi18n.BoundStr("dst", newPath.String()))
	}
	if !ovPol.NeedsOverwriteCheck() {
		return RenamePrecheckResult{}, nil
	}
	return decideRemoteRenameOverwrite(ctx, rfs, newPath, oldStat.IsDir(), ovPol, interaction, prompt)
}

func decideRemoteRenameOverwrite(
	ctx context.Context,
	rfs ports.RemoteFSPort,
	newPath pathalg.RemotePath,
	srcIsDir bool,
	ovPol xfrcore.OverwritePolicy,
	interaction ports.InteractionPort,
	prompt xfrcore.OverwritePromptFunc,
) (RenamePrecheckResult, error) {
	dstStat, dstErr := rfs.Lstat(ctx, newPath)
	if errors.Is(dstErr, ports.ErrNotFound) {
		return RenamePrecheckResult{}, nil
	}
	if dstErr != nil {
		return RenamePrecheckResult{}, dstErr
	}
	if kErr := validateRenameKindConflict(newPath, srcIsDir, dstStat.IsDir()); kErr != nil {
		return RenamePrecheckResult{}, kErr
	}
	proceed, oErr := xfrcore.NewOverwriteDecider(ovPol, interaction, prompt, false).Decide(ctx, newPath.String())
	if oErr != nil {
		return RenamePrecheckResult{}, oErr
	}
	return RenamePrecheckResult{Skipped: !proceed}, nil
}

func validateRenameKindConflict(newPath pathalg.RemotePath, srcIsDir, dstIsDir bool) error {
	if !srcIsDir && dstIsDir {
		return domi18n.EF(
			ports.ErrRemoteIsDir,
			domi18n.KeyCommonPathForbidden,
			domi18n.BoundStr("path", newPath.String()),
			domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyUCTransferReasonTargetIsDir)),
		)
	}
	if srcIsDir && !dstIsDir {
		return domi18n.EF(
			ports.ErrInvalidArgument,
			domi18n.KeyCommonPathForbidden,
			domi18n.BoundStr("path", newPath.String()),
			domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyUCTransferReasonExistsNonDir)),
		)
	}
	return nil
}

func rejectWinDriveRootRename(ctx context.Context, rfs ports.RemoteFSPort, oldPath, newPath pathalg.RemotePath) error {
	ns, nErr := remotecanon.ProbeNamespace(ctx, rfs, canonSentinels().Invalid)
	if nErr != nil {
		if errors.Is(nErr, ports.ErrUnsupported) {
			return nil
		}
		return nErr
	}
	if ns.IsWinSFTP() {
		if oldPath.IsWindowsDriveRoot() {
			return forbiddenRenameRootErr(oldPath)
		}
		if newPath.IsWindowsDriveRoot() {
			return forbiddenRenameRootErr(newPath)
		}
	}
	return nil
}

func checkRemoteRenameRelation(ctx context.Context, rfs ports.RemoteFSPort, oldPath, newPath pathalg.RemotePath, oldStat ports.RemoteFileStat) (remoteRenameRelation, error) {
	sent := canonSentinels()
	ns, nErr := remotecanon.ProbeNamespace(ctx, rfs, sent.Invalid)
	if nErr != nil {
		if errors.Is(nErr, ports.ErrUnsupported) {
			return fallbackRenameRelation(oldPath, newPath, oldStat.IsDir()), nil
		}
		return remoteRenameDistinct, nErr
	}
	if err := checkForbiddenRenameRoots(ns, oldPath, newPath); err != nil {
		return remoteRenameDistinct, err
	}
	if err := checkCanonicalRootAlias(ctx, rfs, ns, oldPath, oldStat.IsSymlink()); err != nil {
		return remoteRenameDistinct, err
	}
	if dstStat, dstErr := rfs.Lstat(ctx, newPath); dstErr == nil {
		if err := checkCanonicalRootAlias(ctx, rfs, ns, newPath, dstStat.IsSymlink()); err != nil {
			return remoteRenameDistinct, err
		}
	} else if !errors.Is(dstErr, ports.ErrNotFound) {
		return remoteRenameDistinct, dstErr
	}
	oldCanon, e1 := canonicalRemoteEntryPath(ctx, rfs, ns, oldPath, sent)
	newCanon, e2 := canonicalRemoteEntryPath(ctx, rfs, ns, newPath, sent)
	if cErr := cmp.Or(e1, e2); cErr != nil {
		if errors.Is(cErr, ports.ErrUnsupported) {
			return fallbackRenameRelation(oldPath, newPath, oldStat.IsDir()), nil
		}
		return remoteRenameDistinct, cErr
	}
	return classifyCanonicalRenameRelation(ns, oldCanon, newCanon, oldStat.IsDir())
}

func checkCanonicalRootAlias(ctx context.Context, rfs ports.RemoteFSPort, ns remotecanon.RemoteNamespace, p pathalg.RemotePath, isSymlink bool) error {
	if isSymlink {
		return nil
	}
	realP, err := rfs.RealPath(ctx, p)
	if err != nil {
		if errors.Is(err, ports.ErrNotFound) || errors.Is(err, ports.ErrUnsupported) {
			return nil
		}
		return err
	}
	if isForbiddenRenameRoot(ns, realP) {
		return forbiddenRenameRootErr(p)
	}
	return nil
}

func fallbackRenameRelation(oldPath, newPath pathalg.RemotePath, srcIsDir bool) remoteRenameRelation {
	if oldPath.Equal(newPath) {
		return remoteRenameSameEntry
	}
	var zeroNS remotecanon.RemoteNamespace
	if srcIsDir && xfrcore.IsRemoteSubtreeOverlapWithNS(zeroNS, oldPath, newPath) {
		return remoteRenameSubtreeOverlap
	}
	return remoteRenameDistinct
}

func classifyCanonicalRenameRelation(ns remotecanon.RemoteNamespace, oldCanon, newCanon pathalg.RemotePath, srcIsDir bool) (remoteRenameRelation, error) {
	if err := checkForbiddenRenameRoots(ns, oldCanon, newCanon); err != nil {
		return remoteRenameDistinct, err
	}
	if xfrcore.IsSameRemotePathWithNS(ns, oldCanon, newCanon) {
		if ns.IsWinSFTP() && isRemoteLeafCaseChange(oldCanon, newCanon) {
			return remoteRenameCaseOnly, nil
		}
		return remoteRenameSameEntry, nil
	}
	if srcIsDir && xfrcore.IsRemoteSubtreeOverlapWithNS(ns, oldCanon, newCanon) {
		return remoteRenameSubtreeOverlap, nil
	}
	return remoteRenameDistinct, nil
}

func checkForbiddenRenameRoots(ns remotecanon.RemoteNamespace, oldPath, newPath pathalg.RemotePath) error {
	if isForbiddenRenameRoot(ns, oldPath) {
		return forbiddenRenameRootErr(oldPath)
	}
	if isForbiddenRenameRoot(ns, newPath) {
		return forbiddenRenameRootErr(newPath)
	}
	return nil
}

func isForbiddenRenameRoot(ns remotecanon.RemoteNamespace, p pathalg.RemotePath) bool {
	return p.IsRoot() || (ns.IsWinSFTP() && p.IsWindowsDriveRoot())
}

func forbiddenRenameRootErr(p pathalg.RemotePath) error {
	return domi18n.EF(ports.ErrPermissionDenied, domi18n.KeyCommonPathForbidden, domi18n.BoundStr("path", p.String()), domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyCommonPermissionDeny)))
}

func isRemoteLeafCaseChange(oldCanon, newCanon pathalg.RemotePath) bool {
	oldBase, ok1 := oldCanon.Base()
	newBase, ok2 := newCanon.Base()
	return ok1 && ok2 && oldBase.String() != newBase.String()
}

// Canonicalize only parent dir and keep leaf name verbatim (no leaf symlink deref) for POSIX rename equivalence.
func canonicalRemoteEntryPath(ctx context.Context, rfs ports.RemoteFSPort, ns remotecanon.RemoteNamespace, p pathalg.RemotePath, sent remotecanon.Sentinels) (pathalg.RemotePath, error) {
	anchored, err := remotecanon.AnchorPath(ns, p)
	if err != nil {
		return p, err
	}
	base, ok := anchored.Base()
	if !ok {
		return anchored, nil
	}
	parentCanon, err := remotecanon.ResolveCanonicalPathWithNS(ctx, rfs, ns, anchored.Dir(), sent)
	if err != nil {
		return anchored, err
	}
	return parentCanon.Join(base)
}
