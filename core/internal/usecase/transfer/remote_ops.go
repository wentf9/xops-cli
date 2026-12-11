package transfer

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/remotecanon"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/internal/xfrcore"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/internal/xfrtree"
	"github.com/wentf9/xops-cli/core/ports"
)

func canonSentinels() remotecanon.Sentinels {
	return remotecanon.Sentinels{Invalid: ErrInvalidRequest, Symlink: ErrSymlinkPolicyDenied}
}

//xops:syncclosure
func runSFTPMut(
	ctx context.Context,
	s *Service,
	base CallBase,
	action string,
	p pathalg.RemotePath,
	params map[string]string,
	preErr error,
	fn func(context.Context, ports.RemoteFSPort) error,
) error {
	_, err := runRemotePathOp[security.CapFileMut](ctx, s, base, "sftp", action, p, security.RiskModerate, params, preErr, func(c context.Context, rfs ports.RemoteFSPort) (struct{}, error) {
		return struct{}{}, fn(c, rfs)
	})
	return err
}
func runSFTPPathRead[T any](ctx context.Context, s *Service, req RemotePathRequest, action string, fn func(ports.RemoteFSPort, context.Context, pathalg.RemotePath) (T, error)) (T, error) {
	return runRemotePathOp[security.CapFileRead](ctx, s, req.CallBase, "sftp", action, req.Path, security.RiskSafe, nil, nil, func(c context.Context, rfs ports.RemoteFSPort) (T, error) {
		return fn(rfs, c, req.Path)
	})
}
func runSFTPPathMut(ctx context.Context, s *Service, req RemotePathRequest, action string, fn func(ports.RemoteFSPort, context.Context, pathalg.RemotePath) error) error {
	return runSFTPMut(ctx, s, req.CallBase, action, req.Path, nil, nil, func(c context.Context, rfs ports.RemoteFSPort) error { return fn(rfs, c, req.Path) })
}

func (s *Service) ListDir(ctx context.Context, req ListDirRequest) (ListDirResult, error) {
	return runRemotePathOp[security.CapFileRead](ctx,
		s,
		req.CallBase,
		"sftp",
		"list_dir",
		req.Path,
		security.RiskSafe,
		nil,
		nil,
		func(c context.Context, rfs ports.RemoteFSPort) (ListDirResult, error) {
			entries, err := rfs.ReadDir(c, req.Path)
			if err != nil {
				return ListDirResult{}, err
			}
			sorted := slices.Clone(entries)
			slices.SortFunc(sorted, func(a, b ports.RemoteDirEntry) int { return a.Name().Compare(b.Name()) })
			return ListDirResult{Path: req.Path, Entries: sorted}, nil
		})
}
func (s *Service) Stat(ctx context.Context, req StatRequest) (ports.RemoteFileStat, error) {
	action := "lstat"
	if req.FollowSymlinks {
		action = "stat"
	}
	return runRemotePathOp[security.CapFileRead](ctx, s, req.CallBase, "sftp", action, req.Path, security.RiskSafe, nil, nil,
		func(c context.Context, rfs ports.RemoteFSPort) (ports.RemoteFileStat, error) {
			if req.FollowSymlinks {
				return rfs.Stat(c, req.Path)
			}
			return rfs.Lstat(c, req.Path)
		})
}
func (s *Service) RealPath(ctx context.Context, req RealPathRequest) (pathalg.RemotePath, error) {
	return runSFTPPathRead(ctx, s, req, "realpath", ports.RemoteFSPort.RealPath)
}
func (s *Service) ReadLink(ctx context.Context, req ReadLinkRequest) (string, error) {
	return runSFTPPathRead(ctx, s, req, "readlink", ports.RemoteFSPort.ReadLink)
}

func (s *Service) StatVFS(ctx context.Context, req StatVFSRequest) (ports.RemoteStatVFS, error) {
	return runSFTPPathRead(ctx, s, req, "statvfs", ports.RemoteFSPort.StatVFS)
}

func (s *Service) MkdirAll(ctx context.Context, req MkdirAllRequest) error {
	perm, err := resolvePerm(req.Perm, defaultDirPerm)
	return runSFTPMut(ctx, s, req.CallBase, "mkdir_all", req.Path, nil, err, func(c context.Context, rfs ports.RemoteFSPort) error { return rfs.MkdirAll(c, req.Path, perm) })
}
func (s *Service) Remove(ctx context.Context, req RemoveRequest) error {
	return runSFTPPathMut(ctx, s, req, "remove", ports.RemoteFSPort.Remove)
}
func (s *Service) RemoveDir(ctx context.Context, req RemoveDirRequest) error {
	return runSFTPPathMut(ctx, s, req, "remove_dir", ports.RemoteFSPort.RemoveDir)
}
func (s *Service) Chmod(ctx context.Context, req ChmodRequest) error {
	var preErr error
	if req.Perm == 0 || req.Perm != req.Perm.Perm() {
		preErr = domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonPermInvalid, domi18n.Str("perm", fmt.Sprintf("%#o", req.Perm)))
	}
	return runSFTPMut(ctx, s, req.CallBase, "chmod", req.Path, map[string]string{"perm": fmt.Sprintf("%#o", req.Perm)}, preErr, func(c context.Context, rfs ports.RemoteFSPort) error {
		return rfs.Chmod(c, req.Path, req.Perm)
	})
}
func (s *Service) Chtimes(ctx context.Context, req ChtimesRequest) error {
	var preErr error
	if !xfrcore.ValidRFC3339(req.Atime) || !xfrcore.ValidRFC3339(req.Mtime) {
		preErr = domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "Atime/Mtime"))
	}
	return runSFTPMut(ctx, s, req.CallBase, "chtimes", req.Path, nil, preErr, func(c context.Context, rfs ports.RemoteFSPort) error {
		return rfs.Chtimes(c, req.Path, req.Atime, req.Mtime)
	})
}

func (s *Service) ReadFile(ctx context.Context, req ReadFileRequest) (ReadFileResult, error) {
	limits, preErr := s.resolveReadLimits(req.MaxBytes)
	return runRemotePathOp[security.CapFileRead](ctx,
		s,
		req.CallBase,
		"file",
		"read",
		req.Path,
		security.RiskSafe,
		nil,
		preErr,
		func(c context.Context, rfs ports.RemoteFSPort) (ReadFileResult, error) {
			st, data, dig, err := remotecanon.ReadBoundedFile(c, rfs, req.Path, limits)
			if err != nil {
				return ReadFileResult{}, err
			}
			return ReadFileResult{Stat: st, Content: data, Digest: dig}, nil
		})
}
func (s *Service) WriteFile(ctx context.Context, req WriteFileRequest) (WriteFileResult, error) {
	perm, e1 := resolvePerm(req.Perm, defaultRemoteFilePerm)
	var e2 error
	if int64(len(req.Content)) > maxAtomicReadBytes {
		e2 = domi18n.EF(
			ports.ErrLimitExceeded,
			domi18n.KeyCommonSizeLimit,
			domi18n.Str("kind", "payload"),
			domi18n.Int("size", len(req.Content)),
			domi18n.Int64("limit", maxAtomicReadBytes),
		)
	}
	targetHop, _ := req.Plan.Target()
	ovPol, e3 := s.resolveWriteOverwritePolicy(targetHop, req.OverwritePolicy, req.NoClobber, req.ExpectedAnchor.IsSome())
	writeSpec, e4 := ports.NewRemoteWriteSpec(ports.RemoteWriteSpecInput{
		Perm:           perm,
		ExpectedAnchor: req.ExpectedAnchor,
		NoClobber:      xfrcore.EffectiveNoClobber(ovPol, req.NoClobber),
		AtomicRename:   true,
	})
	return runRemotePathOp[security.CapFileMut](ctx,
		s,
		req.CallBase,
		"file",
		"write",
		req.Path,
		security.RiskModerate,
		nil,
		cmp.Or(e1, e2, e3, e4),
		func(c context.Context, rfs ports.RemoteFSPort) (WriteFileResult, error) {
			proceed, oErr := xfrtree.PrecheckRemoteWrite(c, rfs, req.Path, ovPol, s.interaction, req.OverwritePrompt)
			if oErr != nil || !proceed {
				return WriteFileResult{Skipped: oErr == nil}, oErr
			}
			if dir := req.Path.Dir(); req.CreateParents && !dir.IsRoot() && dir.String() != "." {
				if mErr := rfs.MkdirAll(c, dir, defaultDirPerm); mErr != nil {
					return WriteFileResult{}, mErr
				}
			}
			st, wErr := rfs.WriteFileAtomic(c, req.Path, writeSpec, bytes.NewReader(req.Content))
			if wErr != nil {
				return WriteFileResult{}, wErr
			}
			return WriteFileResult{Stat: st, BytesWritten: int64(len(req.Content)), Digest: security.DigestBytes(req.Content)}, nil
		})
}
func (s *Service) PatchFile(ctx context.Context, req PatchFileRequest) (PatchFileResult, error) {
	anc, okA := req.ExpectedAnchor.Get()
	dig, okD := req.ExpectedDigest.Get()
	bad := len(req.Edits) == 0 || slices.ContainsFunc(req.Edits, func(ed TextEdit) bool { return !ed.IsValid() }) || (okA && !anc.IsValid()) || (okD && !dig.IsValid())
	limits, e2 := s.resolveReadLimits(req.MaxBytes)
	preErr := e2
	if bad {
		preErr = domi18n.EF(
			ErrInvalidRequest,
			domi18n.KeyCommonFieldValueInvalid,
			domi18n.Str("field", "Edits/ExpectedAnchor/ExpectedDigest"),
		)
	}
	return runRemotePathOp[security.CapFileMut](ctx,
		s,
		req.CallBase,
		"file",
		"patch",
		req.Path,
		security.RiskModerate,
		nil,
		preErr,
		func(c context.Context, rfs ports.RemoteFSPort) (PatchFileResult, error) {
			return executeAnchoredPatch(c, rfs, req, limits)
		})
}
func executeAnchoredPatch(ctx context.Context, rfs ports.RemoteFSPort, req PatchFileRequest, limits ports.ReadLimits) (PatchFileResult, error) {
	beforeStat, origBytes, beforeDigest, err := remotecanon.ReadBoundedRegularFile(ctx, rfs, req.Path, limits)
	if err != nil {
		return PatchFileResult{}, err
	}
	if expAnc, okA := req.ExpectedAnchor.Get(); okA && !expAnc.Matches(beforeStat.Anchor()) {
		return PatchFileResult{}, domi18n.WrapSentinel(ports.ErrRemoteAnchorMismatch, domi18n.E(domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "ExpectedAnchor")))
	} else if expDig, okD := req.ExpectedDigest.Get(); okD && !expDig.Equal(beforeDigest) {
		return PatchFileResult{}, domi18n.WrapSentinel(ErrPatchConflict, ErrDigestMismatch)
	}
	patched, replacements, err := xfrcore.ApplyTextEdits(string(origBytes), req.Edits)
	if err != nil || int64(len(patched)) > maxAtomicReadBytes {
		if err != nil {
			return PatchFileResult{}, err
		}
		return PatchFileResult{}, domi18n.EF(
			ports.ErrLimitExceeded,
			domi18n.KeyCommonSizeLimit,
			domi18n.Str("kind", "patched_file"),
			domi18n.Int("size", len(patched)),
			domi18n.Int64("limit", maxAtomicReadBytes),
		)
	}
	perm := defaultRemoteFilePerm
	if beforeStat.Perm() != 0 {
		perm = beforeStat.Perm()
	}
	writeSpec, err := ports.NewRemoteWriteSpec(ports.RemoteWriteSpecInput{
		Perm:           perm,
		ExpectedAnchor: algebraic.Some(beforeStat.Anchor()),
		AtomicRename:   true,
	})
	var afterStat ports.RemoteFileStat
	patchedBytes := []byte(patched)
	if err == nil {
		afterStat, err = rfs.WriteFileAtomic(ctx, req.Path, writeSpec, bytes.NewReader(patchedBytes))
	}
	if err != nil {
		return PatchFileResult{}, err
	}
	return PatchFileResult{
		BeforeStat:     beforeStat,
		AfterStat:      afterStat,
		BeforeDigest:   beforeDigest,
		AfterDigest:    security.DigestBytes(patchedBytes),
		Replacements:   replacements,
		BytesWritten:   int64(len(patchedBytes)),
		PatchedContent: patchedBytes,
	}, nil
}

func (s *Service) RenameFile(ctx context.Context, req RenameFileRequest) error {
	_, err := s.RenameFileWithResult(ctx, req)
	return err
}

func (s *Service) RenameFileWithResult(ctx context.Context, req RenameFileRequest) (RenameFileResult, error) {
	defer closeStream(req.OperationStream)
	hop, e1 := s.validateBaseCall(ctx, req.CallBase)
	ovPol, e2 := s.resolveWriteOverwritePolicy(hop, req.OverwritePolicy, req.NoClobber, req.ExpectedAnchor.IsSome())
	renameSpec, e3 := ports.NewRemoteRenameSpec(ports.RemoteRenameSpecInput{ExpectedAnchor: req.ExpectedAnchor, NoClobber: xfrcore.EffectiveNoClobber(ovPol, req.NoClobber)})
	var pathErr error
	if !req.OldPath.IsValid() || !req.NewPath.IsValid() {
		pathErr = domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "OldPath/NewPath"))
	}
	if err := cmp.Or(e1, pathErr, e2, e3); err != nil {
		return RenameFileResult{}, err
	}
	spec := authOpSpec{
		base:         req.CallBase,
		targetHop:    hop,
		tool:         "file",
		action:       "rename",
		paths:        []pathalg.RemotePath{req.OldPath, req.NewPath},
		defaultRisk:  security.RiskModerate,
		summary:      "file rename " + req.OldPath.String() + " -> " + req.NewPath.String(),
		canonicalize: true,
	}
	return runAuthorizedRemoteFS[security.CapFileMut](ctx, s, spec, func(
		c context.Context,
		_ gate.Authorized[security.CapFileMut],
		rfs ports.RemoteFSPort,
		_ *xfrcore.Emitter,
	) (RenameFileResult, error) {
		pre, preErr := xfrtree.PrecheckRemoteRename(c, rfs, req.OldPath, req.NewPath, req.ExpectedAnchor.IsSome(), ovPol, s.interaction, req.OverwritePrompt)
		if preErr != nil || pre.Done || pre.Skipped {
			return RenameFileResult{Skipped: pre.Skipped}, preErr
		}
		execSpec := renameSpec
		if pre.CaseOnlyRename && execSpec.NoClobber() {
			// Exempt Windows SFTP case-only leaf renames from NoClobber since they rename in place.
			var sErr error
			if execSpec, sErr = ports.NewRemoteRenameSpec(ports.RemoteRenameSpecInput{ExpectedAnchor: req.ExpectedAnchor, NoClobber: false}); sErr != nil {
				return RenameFileResult{}, sErr
			}
		}
		return RenameFileResult{}, rfs.RenameAtomic(c, req.OldPath, req.NewPath, execSpec)
	})
}

func (s *Service) canonicalizeRemoteTargets(
	ctx context.Context,
	capKind security.CapabilityKind,
	spec authOpSpec,
	nodeID string,
	rpaths, recPaths []pathalg.RemotePath,
	extra []string,
) (gate.CanonicalizeResult, error) {
	resolved, resolvedRec, sent := extra, []string(nil), canonSentinels()
	if len(rpaths) > 0 || len(recPaths) > 0 {
		if err := s.withLeasedRemoteFS(ctx, spec.base, nodeID, func(leaseCtx context.Context, rfs ports.RemoteFSPort) error {
			ns, nErr := remotecanon.ProbeNamespace(leaseCtx, rfs, sent.Invalid)
			if nErr != nil {
				return nErr
			}
			var rErr error
			if resolved, rErr = remotecanon.ResolveCanonicalListWithNS(leaseCtx, rfs, ns, rpaths, spec.expandBase, extra, sent); rErr == nil && len(recPaths) > 0 {
				recExpand := ""
				if len(rpaths) == 0 {
					recExpand = spec.expandBase
				}
				resolvedRec, rErr = resolveRecCanonicalWithNS(leaseCtx, rfs, ns, recPaths, recExpand, spec.expandTarget, sent)
			}
			return rErr
		}); err != nil {
			return gate.CanonicalizeResult{}, err
		}
	}
	canBind, err := buildOperationBinding(capKind, spec, nodeID, resolved, resolvedRec)
	return gate.CanonicalizeResult{Binding: canBind, Paths: resolved, RecursivePaths: resolvedRec}, err
}

func resolveRecCanonicalWithNS(
	ctx context.Context,
	rfs ports.RemoteFSPort,
	ns remotecanon.RemoteNamespace,
	recPaths []pathalg.RemotePath,
	expandBase string,
	expandTarget pathalg.RemotePath,
	sent remotecanon.Sentinels,
) ([]string, error) {
	if expandBase == "" || !expandTarget.IsValid() {
		return remotecanon.ResolveCanonicalListWithNS(ctx, rfs, ns, recPaths, expandBase, nil, sent)
	}
	out := make([]string, 0, len(recPaths)*2+1)
	for _, p := range recPaths {
		eb := ""
		if p.Equal(expandTarget) {
			eb = expandBase
		}
		part, err := remotecanon.ResolveCanonicalListWithNS(ctx, rfs, ns, []pathalg.RemotePath{p}, eb, nil, sent)
		if err != nil {
			return nil, err
		}
		out = append(out, part...)
	}
	return out, nil
}
