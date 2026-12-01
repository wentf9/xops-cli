package sftpshell

import (
	"context"
	"fmt"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/lineedit"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/sftpparse"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// cmdLocalMkdir 经受门控 ExtendedShellClient.LocalFsOp（ExplicitCLI: true）在本机创建目录。
func (s *Shell) cmdLocalMkdir(ctx context.Context, args []string) error {
	ext, err := s.requireExtended("lmkdir")
	if err != nil {
		return err
	}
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
	if _, err := ext.LocalFsOp(ctx, req); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(s.stdout, "%s\n", s.loc.T(i18n.KeySFTPOutputLocalMkdir,
		i18n.BoundStr("path", lineedit.SanitizeDisplay(positional[0])),
	))
	return nil
}

// cmdLocalRemove 经受门控 ExtendedShellClient.LocalFsOp（ExplicitCLI: true）删除本机文件或后序递归目录（-r）。
func (s *Shell) cmdLocalRemove(ctx context.Context, args []string) error {
	ext, err := s.requireExtended("lrm")
	if err != nil {
		return err
	}
	recursive, _, _, _, positional, err := sftpparse.ParseOpFlags("lrm", true, false, false, false, args, ErrSyntax)
	if err != nil {
		return err
	}
	if len(positional) < 1 {
		return i18n.EF(ErrSyntax, i18n.KeySFTPUsage, i18n.Str("usage", "lrm [-r] <local-path>..."))
	}
	for _, raw := range positional {
		anchor, target, err := s.resolveSingleLocalOpTarget(raw)
		if err != nil {
			return err
		}
		req := s.buildLocalFsOpRequest(engine.LocalFsOpRemove, anchor, target)
		req.Recursive = recursive
		res, err := ext.LocalFsOp(ctx, req)
		if err != nil {
			return err
		}
		_, _ = fmt.Fprintf(s.stdout, "%s\n", s.loc.T(i18n.KeySFTPOutputLocalRemoved,
			i18n.BoundStr("path", lineedit.SanitizeDisplay(raw)),
			i18n.Int("count", res.ItemsRemoved),
		))
	}
	return nil
}

// cmdLocalCopy 经受门控 ExtendedShellClient.LocalFsOp（ExplicitCLI: true）执行本机文件/目录复制并支持覆写确认。
func (s *Shell) cmdLocalCopy(ctx context.Context, args []string) error {
	ext, err := s.requireExtended("lcp")
	if err != nil {
		return err
	}
	recursive, force, noClobber, _, positional, err := sftpparse.ParseOpFlags("lcp", true, true, true, false, args, ErrSyntax)
	if err != nil {
		return err
	}
	if len(positional) != 2 {
		return i18n.EF(ErrSyntax, i18n.KeySFTPUsage, i18n.Str("usage", "lcp [-r] [-f] [-n] <local-src> <local-dst>"))
	}
	anchor, srcDest, dstDest, err := sftpparse.ResolveCommonLocalAnchor(
		s.localDir, s.sandboxRoot, s.sandboxSub, s.scopedLocalOnly, positional[0], positional[1], ErrSyntax,
	)
	if err != nil {
		return err
	}
	if err := s.confirmLocalOverwrite(ctx, anchor, dstDest, force, noClobber); err != nil {
		return err
	}
	req := s.buildLocalFsOpRequest(engine.LocalFsOpCopy, anchor, srcDest)
	req.Dest = algebraic.Some(dstDest)
	req.Recursive = recursive
	req.NoClobber = noClobber
	res, err := ext.LocalFsOp(ctx, req)
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(s.stdout, "%s\n", s.loc.T(i18n.KeySFTPOutputLocalCopied,
		i18n.BoundStr("src", lineedit.SanitizeDisplay(positional[0])),
		i18n.BoundStr("dest", lineedit.SanitizeDisplay(positional[1])),
		i18n.Int("count", res.ItemsCopied),
	))
	return nil
}

// cmdLocalMove 经受门控 ExtendedShellClient.LocalFsOp（ExplicitCLI: true）执行本机文件/目录原子移动并支持覆写确认。
func (s *Shell) cmdLocalMove(ctx context.Context, args []string) error {
	ext, err := s.requireExtended("lmv")
	if err != nil {
		return err
	}
	_, force, noClobber, _, positional, err := sftpparse.ParseOpFlags("lmv", false, true, true, false, args, ErrSyntax)
	if err != nil {
		return err
	}
	if len(positional) != 2 {
		return i18n.EF(ErrSyntax, i18n.KeySFTPUsage, i18n.Str("usage", "lmv [-f] [-n] <local-src> <local-dst>"))
	}
	anchor, srcDest, dstDest, err := sftpparse.ResolveCommonLocalAnchor(
		s.localDir, s.sandboxRoot, s.sandboxSub, s.scopedLocalOnly, positional[0], positional[1], ErrSyntax,
	)
	if err != nil {
		return err
	}
	if err := s.confirmLocalOverwrite(ctx, anchor, dstDest, force, noClobber); err != nil {
		return err
	}
	req := s.buildLocalFsOpRequest(engine.LocalFsOpMove, anchor, srcDest)
	req.Dest = algebraic.Some(dstDest)
	req.NoClobber = noClobber
	if _, err := ext.LocalFsOp(ctx, req); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(s.stdout, "%s\n", s.loc.T(i18n.KeySFTPOutputLocalMoved,
		i18n.BoundStr("src", lineedit.SanitizeDisplay(positional[0])),
		i18n.BoundStr("dest", lineedit.SanitizeDisplay(positional[1])),
	))
	return nil
}

func (s *Shell) resolveSingleLocalOpTarget(raw string) (pathalg.LocalDir, pathalg.LocalRootedDest, error) {
	if s.scopedLocalOnly {
		dest, err := resolveScopedUploadTarget(s.sandboxSub, raw)
		return s.sandboxRoot, dest, err
	}
	src, err := resolveLocalUploadPath(s.localDir, raw)
	if err != nil {
		return zeroVal[pathalg.LocalDir](), zeroVal[pathalg.LocalRootedDest](), err
	}
	dest, err := pathalg.ParseLocalRootedDest(src.Base())
	return src.Dir(), dest, err
}

func (s *Shell) buildLocalFsOpRequest(kind engine.LocalFsOpKind, anchor pathalg.LocalDir, target pathalg.LocalRootedDest) engine.LocalFsOpRequest {
	req := engine.LocalFsOpRequest{
		ExplicitCLI:     true,
		Kind:            kind,
		ScopedLocalOnly: s.scopedLocalOnly,
		Target:          target,
	}
	if s.scopedLocalOnly {
		req.SandboxRoot = algebraic.Some(s.sandboxRoot)
	} else {
		req.LocalDir = algebraic.Some(anchor)
	}
	return req
}
