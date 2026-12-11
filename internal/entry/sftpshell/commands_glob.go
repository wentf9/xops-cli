package sftpshell

import (
	"context"
	"fmt"

	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/lineedit"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/sftpglob"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/sftpparse"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func (s *Shell) cmdGlob(ctx context.Context, args []sftpparse.ParsedToken) error {
	if len(args) < 1 {
		return i18n.EF(ErrSyntax, i18n.KeySFTPUsage, i18n.Str("usage", "glob <remote-pattern>..."))
	}
	all, err := sftpglob.ExpandGlobPaths(ctx, args, s.currentRemoteDir(), s.remoteGlobLister, ErrSyntax, engine.ErrNotFound)
	if err != nil {
		return err
	}
	for _, p := range all {
		_, _ = fmt.Fprintf(s.stdout, "%s\n", lineedit.SanitizeDisplay(p.String()))
	}
	return nil
}

func (s *Shell) remoteGlobLister(ctx context.Context, dir string) ([]sftpglob.Entry, error) {
	return sftpglob.ListRemoteEntries(ctx, s.currentRemoteDir(), dir, s.sess.ListDir, ErrSyntax)
}

func (s *Shell) localGlobLister(ctx context.Context, dir string) ([]sftpglob.Entry, error) {
	ref, err := s.resolveLocalRefFromSnapshot(s.dirSnapshot(), dir)
	if err != nil {
		return nil, err
	}
	entries, err := s.localReadDir(ctx, ref)
	if err != nil {
		return nil, err
	}
	out := make([]sftpglob.Entry, 0, len(entries))
	for _, e := range entries {
		out = append(out, sftpglob.Entry{Name: e.Name, IsDir: e.IsDir})
	}
	return out, nil
}

func (s *Shell) expandRemoteSources(ctx context.Context, tokens []sftpparse.ParsedToken) ([]sftpglob.ResolvedRemoteArg, bool, error) {
	return sftpglob.ExpandRemoteSources(ctx, tokens, s.currentRemoteDir(), s.remoteGlobLister, ErrSyntax, engine.ErrNotFound)
}

func (s *Shell) expandLocalSources(ctx context.Context, tokens []sftpparse.ParsedToken) ([]string, bool, error) {
	return sftpglob.ExpandLocalSources(ctx, tokens, s.localFS != nil, s.localGlobLister, ErrSyntax, engine.ErrNotFound, engine.ErrUnsupported)
}
