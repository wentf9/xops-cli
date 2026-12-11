package sftpshell

import (
	"context"
	"fmt"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/lineedit"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/sftpglob"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/sftpls"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/sftpparse"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func (s *Shell) cmdPWD(args []string) error {
	if len(args) > 0 {
		return i18n.EF(ErrSyntax, i18n.KeySFTPNoArgsAllowed, i18n.Str("cmd", "pwd"))
	}
	_, _ = fmt.Fprintf(s.stdout, "%s\n", lineedit.SanitizeDisplay(s.currentRemoteDir().String()))
	return nil
}

func (s *Shell) cmdCD(ctx context.Context, args []sftpparse.ParsedToken) error {
	if len(args) > 1 {
		return i18n.EF(ErrSyntax, i18n.KeySFTPUsage, i18n.Str("usage", "cd [remote-path|glob]"))
	}
	target := s.homeRemoteDir
	rawDisplay := target.String()
	if len(args) == 1 {
		matched, err := sftpglob.ExpandSingleForCD(ctx, args[0], false, s.remoteGlobLister, ErrSyntax, engine.ErrNotFound)
		if err != nil {
			return err
		}
		rawDisplay = matched
		if target, err = sftpparse.ResolveRemotePath(s.currentRemoteDir(), matched, ErrSyntax); err != nil {
			return err
		}
	}
	realPath, err := s.sess.RealPath(ctx, target)
	if err != nil {
		return sftpparse.WrapRemotePathErr(rawDisplay, err)
	}
	st, err := s.sess.Stat(ctx, realPath, true)
	if err != nil {
		return sftpparse.WrapRemotePathErr(realPath.String(), err)
	}
	if !st.IsDir() {
		return i18n.E(i18n.KeySFTPRemoteNotDir, i18n.BoundStr("path", realPath.String()), i18n.Str("type", st.FileType().String()))
	}
	s.setRemoteDir(realPath)
	s.completer.InvalidateCache()
	return nil
}

func (s *Shell) cmdLS(ctx context.Context, args []sftpparse.ParsedToken) error {
	return s.runListRemote(ctx, "ls", args, false, false)
}

func (s *Shell) cmdLL(ctx context.Context, args []sftpparse.ParsedToken) error {
	return s.runListRemote(ctx, "ll", args, true, true)
}

func (s *Shell) runListRemote(ctx context.Context, cmd string, args []sftpparse.ParsedToken, defaultLong, defaultAll bool) error {
	return sftpls.RunRemoteList(ctx, sftpls.RemoteListConfig{
		Cmd:         cmd,
		Args:        args,
		DefaultLong: defaultLong,
		DefaultAll:  defaultAll,
		MakeOpts:    s.listRenderOptions,
		CurrentDir:  s.currentRemoteDir(),
		Expand:      s.expandRemoteSources,
		ListDir:     s.sess.ListDir,
		Stat:        s.sess.Stat,
		Stdout:      s.stdout,
		ErrSyntax:   ErrSyntax,
	})
}

func (s *Shell) cmdLPWD(args []string) error {
	if len(args) > 0 {
		return i18n.EF(ErrSyntax, i18n.KeySFTPNoArgsAllowed, i18n.Str("cmd", "lpwd"))
	}
	_, _ = fmt.Fprintf(s.stdout, "%s\n", lineedit.SanitizeDisplay(s.currentLocalDir().String()))
	return nil
}

func (s *Shell) cmdLCD(ctx context.Context, args []sftpparse.ParsedToken) error {
	if len(args) != 1 {
		return i18n.EF(ErrSyntax, i18n.KeySFTPUsage, i18n.Str("usage", "lcd <local-path|glob>"))
	}
	resolvedArg := args[0].Literal()
	if args[0].HasWild() {
		if s.localFS == nil {
			return i18n.EF(engine.ErrUnsupported, i18n.KeySFTPLocalFSUnavailable)
		}
		var err error
		if resolvedArg, err = sftpglob.ExpandSingleForCD(ctx, args[0], true, s.localGlobLister, ErrSyntax, engine.ErrNotFound); err != nil {
			return err
		}
	}
	nextDir, nextSub, err := s.resolveLocalDirArg(resolvedArg)
	if err != nil {
		return err
	}
	if s.localFS != nil {
		entry, exists, sErr := s.localStat(ctx, s.makeLocalRef(nextDir, nextSub))
		if sErr != nil {
			return sErr
		}
		if !exists || !entry.IsDir {
			return i18n.E(i18n.KeySFTPLocalNotDir, i18n.BoundStr("path", nextDir.String()))
		}
	}
	s.setLocalDir(nextDir, nextSub)
	return nil
}

func (s *Shell) resolveLocalDirArg(raw string) (pathalg.LocalDir, []string, error) {
	return s.resolveLocalDirFromSnapshot(s.dirSnapshot(), raw)
}

func (s *Shell) resolveLocalDirFromSnapshot(snap shellDirSnapshot, raw string) (pathalg.LocalDir, []string, error) {
	if s.scopedLocalOnly {
		nextSub, err := sftpparse.ResolveScopedLocalSegments(snap.sandboxSub, raw, ErrSyntax)
		if err != nil {
			return algebraic.Zero[pathalg.LocalDir](), nil, err
		}
		nextDir, err := sftpparse.JoinLocalDirSegments(s.sandboxRoot, nextSub)
		return nextDir, nextSub, err
	}
	nextDir, err := sftpparse.ResolveLocalDir(snap.localDir, raw, ErrSyntax)
	return nextDir, nil, err
}

func (s *Shell) cmdLLS(ctx context.Context, args []sftpparse.ParsedToken) error {
	return s.runListLocal(ctx, "lls", args, false, false)
}

func (s *Shell) cmdLLL(ctx context.Context, args []sftpparse.ParsedToken) error {
	return s.runListLocal(ctx, "lll", args, true, true)
}

func (s *Shell) runListLocal(ctx context.Context, cmd string, args []sftpparse.ParsedToken, defaultLong, defaultAll bool) error {
	snap := s.dirSnapshot()
	return sftpls.RunLocalList(ctx, sftpls.LocalListConfig[localTargetRef]{
		Cmd:         cmd,
		Args:        args,
		DefaultLong: defaultLong,
		DefaultAll:  defaultAll,
		HasLocalFS:  s.localFS != nil,
		MakeOpts:    s.listRenderOptions,
		CurrentRef:  s.makeLocalRef(snap.localDir, snap.sandboxSub),
		Expand:      s.expandLocalSources,
		ResolveTarget: func(raw string) (localTargetRef, error) {
			return s.resolveLocalRefFromSnapshot(snap, raw)
		},
		ReadDir: func(c context.Context, ref localTargetRef) ([]sftpls.LocalEntryInfo, error) {
			entries, err := s.localReadDir(c, ref)
			if err != nil {
				return nil, err
			}
			out := make([]sftpls.LocalEntryInfo, 0, len(entries))
			for _, e := range entries {
				out = append(out, sftpls.LocalEntryInfo{Name: e.Name, IsDir: e.IsDir, Mode: e.Mode, Size: e.Size, ModTime: e.ModTime})
			}
			return out, nil
		},
		Stat: func(c context.Context, ref localTargetRef) (sftpls.LocalEntryInfo, bool, error) {
			e, ok, err := s.localStat(c, ref)
			return sftpls.LocalEntryInfo{Name: e.Name, IsDir: e.IsDir, Mode: e.Mode, Size: e.Size, ModTime: e.ModTime}, ok, err
		},
		Stdout:    s.stdout,
		ErrSyntax: ErrSyntax,
	})
}

func (s *Shell) listRenderOptions(longFmt, showAll, oneCol bool) sftpls.RenderOptions {
	layout := sftpls.LayoutOneCol
	switch {
	case longFmt:
		layout = sftpls.LayoutLong
	case !oneCol && s.isInteractiveTTY():
		layout = sftpls.LayoutMultiCol
	}
	return sftpls.RenderOptions{
		Layout: layout, ShowAll: showAll,
		TermCols: s.queryTermCols(), Now: time.Now(),
		Style: s.stdoutStyle,
	}
}
