package sftpshell

import (
	"context"
	"errors"
	"io/fs"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/sftpparse"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/sftpxfer"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func (s *Shell) cmdLocalMkdir(ctx context.Context, args []string) error {
	perm, positional, err := sftpparse.ParseMkdirFlags("lmkdir", args, ErrSyntax)
	if err != nil {
		return err
	}
	if len(positional) != 1 {
		return i18n.EF(ErrSyntax, i18n.KeySFTPUsage, i18n.Str("usage", "lmkdir [-m <octal>] <local-path>"))
	}
	anchor, target, err := s.resolveSingleLocalOpTarget(positional[0])
	if err != nil {
		return err
	}
	req := s.buildLocalFsOpRequest(engine.LocalFsOpMkdir, anchor, target)
	req.Perm = perm
	if _, err := s.sess.LocalFsOp(ctx, req); err != nil {
		return err
	}
	sftpxfer.WriteLocalMkdirSummary(s.stdout, s.loc, s.stdoutStyle, positional[0])
	return nil
}

func (s *Shell) cmdLocalRemove(ctx context.Context, args []sftpparse.ParsedToken) error {
	rec, force, _, _, positional, err := sftpparse.ParseOpFlags("lrm", true, true, false, false, args, ErrSyntax)
	if err != nil {
		return err
	}
	if len(positional) < 1 {
		return i18n.EF(ErrSyntax, i18n.KeySFTPUsage, i18n.Str("usage", "lrm [-r] [-f] <local-path|glob>..."))
	}
	effForce := force || s.opDefaults.Force
	sources, _, err := s.expandLocalSources(ctx, positional)
	if err != nil {
		return err
	}
	for _, raw := range sources {
		if err := s.removeLocalSingle(ctx, raw, rec, effForce); err != nil {
			return err
		}
	}
	return nil
}

func (s *Shell) removeLocalSingle(ctx context.Context, raw string, rec, force bool) error {
	anchor, target, err := s.resolveSingleLocalOpTarget(raw)
	if err != nil {
		return err
	}
	if err := s.precheckLocalRemoveTarget(ctx, raw, rec); err != nil {
		return err
	}
	act, err := s.confirmDeleteAction(ctx, raw, true, force)
	if err != nil {
		return err
	}
	switch act {
	case sftpxfer.ConfirmProceed:
	case sftpxfer.ConfirmSkip:
		return nil
	case sftpxfer.ConfirmAbort, sftpxfer.ConfirmActionInvalid:
		return ErrCommandCanceled
	default:
		return ErrCommandCanceled
	}
	req := s.buildLocalFsOpRequest(engine.LocalFsOpRemove, anchor, target)
	req.Recursive = rec
	res, err := s.sess.LocalFsOp(ctx, req)
	if err != nil {
		return err
	}
	sftpxfer.WriteLocalRemovedSummary(s.stdout, s.loc, s.stdoutStyle, raw, res.ItemsRemoved)
	return nil
}

func (s *Shell) precheckLocalRemoveTarget(ctx context.Context, raw string, rec bool) error {
	if s.localFS == nil {
		return nil
	}
	entry, exists, err := s.probeLocalEntryLstat(ctx, raw)
	if err != nil {
		return err
	}
	if !exists {
		return i18n.EF(engine.ErrNotFound, i18n.KeySFTPLocalNotFound, i18n.BoundStr("path", raw))
	}
	if entry.IsDir && entry.Mode&fs.ModeSymlink == 0 && !rec {
		return i18n.E(i18n.KeySFTPLocalRemoveDirRequiresR, i18n.BoundStr("path", raw))
	}
	return nil
}

func (s *Shell) cmdLocalCopy(ctx context.Context, args []sftpparse.ParsedToken) error {
	rec, force, noClobber, _, positional, err := sftpparse.ParseOpFlags("lcp", true, true, true, false, args, ErrSyntax)
	if err != nil {
		return err
	}
	if len(positional) < 2 {
		return i18n.EF(ErrSyntax, i18n.KeySFTPUsage, i18n.Str("usage", "lcp [-r] [-f] [-n] <local-src|glob>... <local-dst>"))
	}
	eff, err := sftpparse.ResolveOpFlags("lcp", s.opDefaults, true, rec, force, noClobber, false, false, ErrSyntax)
	if err != nil {
		return err
	}
	return s.runLocalCopyOrMove(ctx, engine.LocalFsOpCopy, positional, eff)
}

func (s *Shell) cmdLocalMove(ctx context.Context, args []sftpparse.ParsedToken) error {
	_, force, noClobber, _, positional, err := sftpparse.ParseOpFlags("lmv", false, true, true, false, args, ErrSyntax)
	if err != nil {
		return err
	}
	if len(positional) < 2 {
		return i18n.EF(ErrSyntax, i18n.KeySFTPUsage, i18n.Str("usage", "lmv [-f] [-n] <local-src|glob>... <local-dst>"))
	}
	eff, err := sftpparse.ResolveOpFlags("lmv", s.opDefaults, false, false, force, noClobber, false, false, ErrSyntax)
	if err != nil {
		return err
	}
	return s.runLocalCopyOrMove(ctx, engine.LocalFsOpMove, positional, eff)
}

func (s *Shell) runLocalCopyOrMove(ctx context.Context, kind engine.LocalFsOpKind, positional []sftpparse.ParsedToken, eff sftpparse.EffectiveOpFlags) error {
	dstRaw := positional[len(positional)-1].Literal()
	sources, expandedGlob, err := s.expandLocalSources(ctx, positional[:len(positional)-1])
	if err != nil {
		return err
	}
	dstIsDir, dErr := s.probeLocalPathDir(ctx, dstRaw)
	if dErr != nil && (s.scopedLocalOnly || !domi18n.HasErrorID(dErr, i18n.KeySFTPLocalRelEscape)) {
		return dErr
	}
	if len(sources) > 1 && s.localFS != nil && !dstIsDir {
		return i18n.EF(ErrSyntax, i18n.KeySFTPMultiSourceDestNotDir, i18n.BoundStr("path", dstRaw))
	}
	intoDir := len(sources) > 1 || dstIsDir || sftpparse.IsDirInputHint(dstRaw)
	multiItem := len(sources) > 1 || expandedGlob
	var batchState sftpxfer.OverwriteBatchState
	for _, srcRaw := range sources {
		if err := s.execLocalCopyOrMoveSingle(ctx, kind, srcRaw, dstRaw, intoDir, eff, multiItem, &batchState); err != nil {
			return err
		}
	}
	return nil
}

func (s *Shell) execLocalCopyOrMoveSingle(
	ctx context.Context,
	kind engine.LocalFsOpKind,
	srcRaw, dstRaw string,
	intoDir bool,
	eff sftpparse.EffectiveOpFlags,
	multiItem bool,
	batchState *sftpxfer.OverwriteBatchState,
) error {
	effectiveDst := dstRaw
	if intoDir {
		effectiveDst = sftpparse.JoinLocalDestIntoDir(dstRaw, srcRaw)
	}
	snap := s.dirSnapshot()
	anchor, srcDest, dstDest, err := sftpparse.ResolveCommonLocalAnchor(
		snap.localDir, s.sandboxRoot, snap.sandboxSub, s.scopedLocalOnly, srcRaw, effectiveDst, ErrSyntax,
	)
	if err != nil {
		return err
	}
	itemRec, err := s.resolveLocalCopyRecursive(ctx, kind, srcRaw, eff)
	if err != nil {
		return err
	}
	ovPol, effNoClobber, ovPrompt := sftpxfer.ResolveTransferOverwriteOptions(eff, itemRec, multiItem, s.confirmEnv(), batchState)
	req := s.buildLocalFsOpRequest(kind, anchor, srcDest)
	req.Dest = algebraic.Some(dstDest)
	req.Recursive = itemRec
	req.NoClobber = effNoClobber
	req.OverwritePolicy = ovPol
	req.OverwritePrompt = ovPrompt
	res, err := s.sess.LocalFsOp(ctx, req)
	if err != nil {
		if !itemRec && multiItem && eff.NoClobber && errors.Is(err, engine.ErrAlreadyExists) {
			s.writeSkipped(effectiveDst, true)
			return nil
		}
		return err
	}
	if res.ItemsCopied == 0 && res.FilesSkipped > 0 {
		if eff.NoClobber {
			s.writeSkipped(effectiveDst, true)
		}
		return nil
	}
	sftpxfer.WriteLocalCopyOrMoveSummary(s.stdout, s.loc, s.stdoutStyle, kind, srcRaw, effectiveDst, res.ItemsCopied, res.FilesSkipped)
	return nil
}

func (s *Shell) resolveLocalCopyRecursive(
	ctx context.Context, kind engine.LocalFsOpKind, srcRaw string, eff sftpparse.EffectiveOpFlags,
) (bool, error) {
	if kind != engine.LocalFsOpCopy {
		return false, nil
	}
	entry, exists, err := s.probeLocalEntryLstat(ctx, srcRaw)
	if err != nil && (s.scopedLocalOnly || !domi18n.HasErrorID(err, i18n.KeySFTPLocalRelEscape)) {
		return false, err
	}
	return eff.Recursive || (exists && entry.IsDir && entry.Mode&fs.ModeSymlink == 0), nil
}

func (s *Shell) resolveSingleLocalOpTarget(raw string) (pathalg.LocalDir, pathalg.LocalRootedDest, error) {
	snap := s.dirSnapshot()
	if s.scopedLocalOnly {
		dest, err := sftpparse.ResolveScopedUploadTarget(snap.sandboxSub, raw, ErrSyntax)
		return s.sandboxRoot, dest, err
	}
	src, err := sftpparse.ResolveLocalUploadPath(snap.localDir, raw, ErrSyntax)
	if err != nil {
		return algebraic.Zero[pathalg.LocalDir](), algebraic.Zero[pathalg.LocalRootedDest](), err
	}
	dest, err := pathalg.ParseLocalRootedDestFor(src.Base(), engine.HostLocalPathFlavor())
	return src.Dir(), dest, err
}

func (s *Shell) buildLocalFsOpRequest(kind engine.LocalFsOpKind, anchor pathalg.LocalDir, target pathalg.LocalRootedDest) engine.LocalFsOpRequest {
	req := engine.LocalFsOpRequest{
		ExplicitCLI: true, Kind: kind, ScopedLocalOnly: s.scopedLocalOnly, Target: target,
	}
	if s.scopedLocalOnly {
		req.SandboxRoot = algebraic.Some(s.sandboxRoot)
	} else {
		req.LocalDir = algebraic.Some(anchor)
	}
	return req
}
