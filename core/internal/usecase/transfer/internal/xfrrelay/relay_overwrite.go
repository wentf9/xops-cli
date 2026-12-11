package xfrrelay

import (
	"cmp"
	"context"
	"errors"
	"time"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/remotecanon"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/internal/xfrcore"
	"github.com/wentf9/xops-cli/core/ports"
)

type CopyRemoteFileExecParams struct {
	StrictPaths     bool
	Binding         security.OperationBinding
	SrcPath         pathalg.RemotePath
	DstPath         pathalg.RemotePath
	PreserveMode    bool
	PreserveTimes   bool
	ChunkSize       int64
	RenameSpec      ports.RemoteRenameSpec
	OverwritePolicy xfrcore.OverwritePolicy
	Interaction     ports.InteractionPort
	OverwritePrompt xfrcore.OverwritePromptFunc
	OpID            security.OperationID
	StartedAt       time.Time
	BuildStagePath  func(pathalg.RemotePath) (pathalg.RemotePath, error)
}

func filterRelayOverwriteConflicts(
	ctx context.Context,
	deps RelayExecDeps,
	binding security.OperationBinding,
	srcRFS, dstRFS ports.RemoteFSPort,
	pl *xfrcore.RelayTreePlan,
	policy xfrcore.OverwritePolicy,
	promptFn xfrcore.OverwritePromptFunc,
	sent remotecanon.Sentinels,
) (int, error) {
	if err := precheckRelayDirs(ctx, deps.StrictPaths, binding, dstRFS, pl.Dirs, sent); err != nil {
		return 0, err
	}
	existing, err := precheckRelayFiles(ctx, deps.StrictPaths, binding, srcRFS, dstRFS, pl.Files, sent)
	if err != nil {
		return 0, err
	}
	if !policy.NeedsOverwriteCheck() || len(pl.Files) == 0 {
		return 0, nil
	}
	return applyRelayOverwriteDecider(ctx, pl, existing, policy, deps.Interaction, promptFn)
}

func precheckRelayDirs(
	ctx context.Context,
	strictPaths bool,
	binding security.OperationBinding,
	dstRFS ports.RemoteFSPort,
	dirs []xfrcore.PlannedRelayDir,
	sent remotecanon.Sentinels,
) error {
	for _, d := range dirs {
		if err := remotecanon.VerifyPathAuthorized(ctx, strictPaths, dstRFS, binding, d.Dst, sent); err != nil {
			return err
		}
		if exists, isDir, err := remotecanon.InspectUploadTarget(ctx, dstRFS, d.Dst); err != nil || (exists && !isDir) {
			if err != nil {
				return err
			}
			return domi18n.EF(
				ports.ErrAlreadyExists,
				domi18n.KeyCommonPathForbidden,
				domi18n.BoundStr("path", d.Dst.String()),
				domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyUCTransferReasonExistsNonDir)),
			)
		}
	}
	return nil
}

func precheckRelayFiles(
	ctx context.Context,
	strictPaths bool,
	binding security.OperationBinding,
	srcRFS, dstRFS ports.RemoteFSPort,
	files []xfrcore.PlannedRelayFile,
	sent remotecanon.Sentinels,
) ([]bool, error) {
	existing := make([]bool, len(files))
	for i, f := range files {
		if err := remotecanon.VerifyPathAuthorized(ctx, strictPaths, srcRFS, binding, f.Src, sent); err != nil {
			return nil, err
		}
		if err := remotecanon.VerifyPathAuthorized(ctx, strictPaths, dstRFS, binding, f.Dst, sent); err != nil {
			return nil, err
		}
		exists, isDir, err := remotecanon.InspectUploadTarget(ctx, dstRFS, f.Dst)
		if err != nil {
			return nil, err
		}
		if exists && isDir {
			return nil, domi18n.EF(
				ports.ErrRemoteIsDir,
				domi18n.KeyCommonPathForbidden,
				domi18n.BoundStr("path", f.Dst.String()),
				domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyUCTransferReasonTargetIsDir)),
			)
		}
		existing[i] = exists
	}
	return existing, nil
}

func applyRelayOverwriteDecider(
	ctx context.Context,
	pl *xfrcore.RelayTreePlan,
	existing []bool,
	policy xfrcore.OverwritePolicy,
	interaction ports.InteractionPort,
	promptFn xfrcore.OverwritePromptFunc,
) (int, error) {
	decider := xfrcore.NewOverwriteDecider(policy, interaction, promptFn, true)
	kept := make([]xfrcore.PlannedRelayFile, 0, len(pl.Files))
	var keptBytes uint64
	skipped := 0
	for i, f := range pl.Files {
		if existing[i] {
			ok, dErr := decider.Decide(ctx, f.Dst.String())
			if dErr != nil {
				return skipped, dErr
			}
			if !ok {
				skipped++
				continue
			}
		}
		kept = append(kept, f)
		keptBytes += uint64(f.Size)
	}
	pl.Files = kept
	pl.TotalBytes = keptBytes
	return skipped, nil
}

func checkRelaySingleOverwrite(
	ctx context.Context,
	dstRFS ports.RemoteFSPort,
	dst pathalg.RemotePath,
	policy xfrcore.OverwritePolicy,
	interaction ports.InteractionPort,
	promptFn xfrcore.OverwritePromptFunc,
) (proceed bool, err error) {
	exists, isDir, err := remotecanon.InspectUploadTarget(ctx, dstRFS, dst)
	if err != nil {
		return false, err
	}
	if exists && isDir {
		return false, domi18n.EF(
			ports.ErrRemoteIsDir,
			domi18n.KeyCommonPathForbidden,
			domi18n.BoundStr("path", dst.String()),
			domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyUCTransferReasonTargetIsDir)),
		)
	}
	if !exists || !policy.NeedsOverwriteCheck() {
		return true, nil
	}
	return xfrcore.NewOverwriteDecider(policy, interaction, promptFn, false).Decide(ctx, dst.String())
}

func checkRelayDirNoClobber(ctx context.Context, dstRFS ports.RemoteFSPort, rootDst pathalg.RemotePath, noClobber bool) error {
	if !noClobber {
		return nil
	}
	exists, _, err := remotecanon.InspectUploadTarget(ctx, dstRFS, rootDst)
	if err != nil {
		return err
	}
	if exists {
		return domi18n.EF(
			ports.ErrAlreadyExists,
			domi18n.KeyCommonPathForbidden,
			domi18n.BoundStr("path", rootDst.String()),
			domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyUCTransferReasonNoClobber)),
		)
	}
	return nil
}

func checkRelayDirOverlap(ctx context.Context, srcRFS, dstRFS ports.RemoteFSPort, srcPath, rootDst pathalg.RemotePath, sent remotecanon.Sentinels) error {
	ns, nErr := remotecanon.ProbeNamespace(ctx, srcRFS, sent.Invalid)
	if nErr != nil {
		return nErr
	}
	srcCanon, e1 := remotecanon.ResolveCanonicalPathWithNS(ctx, srcRFS, ns, srcPath, sent)
	dstCanon, e2 := remotecanon.ResolveCanonicalPathWithNS(ctx, dstRFS, ns, rootDst, sent)
	if err := cmp.Or(e1, e2); err != nil {
		return err
	}
	if xfrcore.IsRemoteSubtreeOverlapWithNS(ns, srcCanon, dstCanon) {
		return domi18n.EF(xfrcore.ErrInvalidRequest, domi18n.KeyUCTransferSubtreeOverlap, domi18n.BoundStr("src", srcCanon.String()), domi18n.BoundStr("dst", dstCanon.String()))
	}
	return nil
}

func CheckSameHostSelfCopy(
	ctx context.Context,
	srcRFS, dstRFS ports.RemoteFSPort,
	srcPath, dstPath pathalg.RemotePath,
	srcStat ports.RemoteFileStat,
	sent remotecanon.Sentinels,
) error {
	ns, nErr := remotecanon.ProbeNamespace(ctx, srcRFS, sent.Invalid)
	if nErr != nil {
		return nErr
	}
	srcCanon, e1 := remotecanon.ResolveCanonicalPathWithNS(ctx, srcRFS, ns, srcPath, sent)
	dstCanon, e2 := remotecanon.ResolveCanonicalPathWithNS(ctx, dstRFS, ns, dstPath, sent)
	if err := cmp.Or(e1, e2); err != nil {
		return err
	}
	if xfrcore.IsSameRemotePathWithNS(ns, srcCanon, dstCanon) {
		return domi18n.EF(xfrcore.ErrInvalidRequest, domi18n.KeyUCTransferSelfCopyForbidden, domi18n.BoundStr("src", srcPath.String()), domi18n.BoundStr("dst", dstPath.String()))
	}
	dstStat, err := dstRFS.Stat(ctx, dstPath)
	if errors.Is(err, ports.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if xfrcore.IsSameRemoteAnchor(srcStat, dstStat) {
		return domi18n.EF(xfrcore.ErrInvalidRequest, domi18n.KeyUCTransferSelfCopyForbidden, domi18n.BoundStr("src", srcPath.String()), domi18n.BoundStr("dst", dstPath.String()))
	}
	return nil
}
