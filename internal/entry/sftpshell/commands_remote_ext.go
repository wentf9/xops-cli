package sftpshell

import (
	"context"
	"fmt"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/lineedit"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/sftpparse"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// requireExtended 通过具名可选接口断言获取 ExtendedShellClient（零匿名接口断言，兼容既有 TransferClient 测试桩）。
func (s *Shell) requireExtended(cmd string) (ExtendedShellClient, error) {
	ext, ok := s.eng.(ExtendedShellClient)
	if !ok || ext == nil {
		return nil, i18n.EF(engine.ErrUnsupported, i18n.KeySFTPExtendedUnsupported, i18n.Str("cmd", cmd))
	}
	return ext, nil
}

// cmdCopyRemote 执行同主机远端流式原子拷贝（cp [-f] [-n] [-p] <src>... <dst>），支持远端 glob 与覆写确认。
func (s *Shell) cmdCopyRemote(ctx context.Context, args []string) error {
	ext, err := s.requireExtended("cp")
	if err != nil {
		return err
	}
	_, force, noClobber, preserve, positional, err := sftpparse.ParseOpFlags("cp", false, true, true, true, args, ErrSyntax)
	if err != nil {
		return err
	}
	if len(positional) < 2 {
		return i18n.EF(ErrSyntax, i18n.KeySFTPUsage, i18n.Str("usage", "cp [-f] [-n] [-p] <src-path>... <dst-path>"))
	}
	dstArg := positional[len(positional)-1]
	dstPath, err := resolveRemotePath(s.remoteDir, dstArg)
	if err != nil {
		return err
	}
	sources, expandedGlob, err := s.resolveCopyRemoteSources(ctx, positional[:len(positional)-1])
	if err != nil {
		return err
	}
	isDir, _ := s.remoteIsDir(ctx, dstPath)
	intoDir := len(sources) > 1 || expandedGlob || isDir
	for _, src := range sources {
		target, tErr := resolveCopyDest(dstPath, src, intoDir)
		if tErr != nil {
			return tErr
		}
		if err := s.confirmRemoteOverwrite(ctx, target, false, "", force, noClobber); err != nil {
			return err
		}
		res, cErr := ext.CopyRemoteFile(ctx, engine.CopyRemoteFileRequest{
			RemoteCall:    s.remoteCall(nil),
			Privilege:     s.privilege,
			SrcPath:       src,
			DstPath:       target,
			NoClobber:     noClobber,
			PreserveMode:  preserve,
			PreserveTimes: preserve,
		})
		if cErr != nil {
			return cErr
		}
		_, _ = fmt.Fprintf(s.stdout, "%s\n", s.loc.T(i18n.KeySFTPOutputCopied,
			i18n.BoundStr("src", lineedit.SanitizeDisplay(src.String())),
			i18n.BoundStr("dest", lineedit.SanitizeDisplay(res.DstPath.String())),
			i18n.Int64("bytes", res.BytesCopied),
		))
	}
	return nil
}

func (s *Shell) resolveCopyRemoteSources(ctx context.Context, rawArgs []string) ([]pathalg.RemotePath, bool, error) {
	var out []pathalg.RemotePath
	expanded := false
	globTotal := 0
	for _, raw := range rawArgs {
		if sftpparse.HasGlobMeta(raw) {
			matched, _, err := s.expandRemoteGlobWithBudget(ctx, raw, sftpparse.MaxGlobMatches-globTotal)
			if err != nil {
				return nil, false, err
			}
			globTotal += len(matched)
			out = append(out, matched...)
			expanded = true
			continue
		}
		p, err := resolveRemotePath(s.remoteDir, raw)
		if err != nil {
			return nil, false, err
		}
		out = append(out, p)
	}
	return out, expanded, nil
}

func (s *Shell) remoteIsDir(ctx context.Context, p pathalg.RemotePath) (bool, error) {
	st, err := s.eng.StatRemoteFile(ctx, engine.RemoteStatRequest{
		RemoteCall:     s.remoteCall(nil),
		Privilege:      s.privilege,
		Path:           p,
		FollowSymlinks: true,
	})
	if err != nil {
		return false, err
	}
	return st.IsDir(), nil
}

func resolveCopyDest(dst, src pathalg.RemotePath, intoDir bool) (pathalg.RemotePath, error) {
	if !intoDir {
		return dst, nil
	}
	base, ok := src.Base()
	if !ok {
		return zeroVal[pathalg.RemotePath](), i18n.EF(ErrSyntax, i18n.KeySFTPCannotInferLocalName, i18n.BoundStr("path", src.String()))
	}
	return dst.Join(base)
}
