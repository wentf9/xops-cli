package sftpshell

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/lineedit"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/sftpparse"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func (s *Shell) cmdPWD(args []string) error {
	if len(args) > 0 {
		return i18n.EF(ErrSyntax, i18n.KeySFTPNoArgsAllowed, i18n.Str("cmd", "pwd"))
	}
	_, _ = fmt.Fprintf(s.stdout, "%s\n", lineedit.SanitizeDisplay(s.remoteDir.String()))
	return nil
}

func (s *Shell) cmdCD(ctx context.Context, args []string) error {
	if len(args) > 1 {
		return i18n.EF(ErrSyntax, i18n.KeySFTPUsage, i18n.Str("usage", "cd [remote-path]"))
	}
	target := s.homeRemoteDir
	if len(args) == 1 {
		var err error
		if target, err = resolveRemotePath(s.remoteDir, args[0]); err != nil {
			return err
		}
	}
	realPath, err := s.eng.RealPathRemote(ctx, engine.RemotePathOpRequest{
		RemoteCall: s.remoteCall(nil),
		Privilege:  s.privilege,
		Path:       target,
	})
	if err != nil {
		return err
	}
	st, err := s.eng.StatRemoteFile(ctx, engine.RemoteStatRequest{
		RemoteCall:     s.remoteCall(nil),
		Privilege:      s.privilege,
		Path:           realPath,
		FollowSymlinks: true,
	})
	if err != nil {
		return err
	}
	if !st.IsDir() {
		return i18n.E(i18n.KeySFTPRemoteNotDir,
			i18n.BoundStr("path", realPath.String()),
			i18n.Str("type", st.FileType().String()),
		)
	}
	s.remoteDir = realPath
	return nil
}

func (s *Shell) cmdLS(ctx context.Context, args []string) error {
	return s.runListRemote(ctx, "ls", args, false, false)
}

// cmdLL 执行详细远端目录列表（等价于 ls -la，支持额外路径与 glob 模式展开）。
func (s *Shell) cmdLL(ctx context.Context, args []string) error {
	return s.runListRemote(ctx, "ll", args, true, true)
}

func (s *Shell) runListRemote(ctx context.Context, cmd string, args []string, defaultLong, defaultAll bool) error {
	longFmt, showAll, oneCol, pathArg, err := sftpparse.ParseListFlags(cmd, args, ErrSyntax)
	if err != nil {
		return err
	}
	longFmt = longFmt || defaultLong
	showAll = showAll || defaultAll

	if pathArg != "" && sftpparse.HasGlobMeta(pathArg) {
		_, entries, gErr := s.expandRemoteGlob(ctx, pathArg)
		if gErr != nil {
			return gErr
		}
		s.printRemoteEntries(entries, longFmt, true, oneCol)
		return nil
	}
	target := s.remoteDir
	if pathArg != "" {
		if target, err = resolveRemotePath(s.remoteDir, pathArg); err != nil {
			return err
		}
	}
	res, err := s.eng.ListRemoteDir(ctx, engine.RemotePathOpRequest{
		RemoteCall: s.remoteCall(nil),
		Privilege:  s.privilege,
		Path:       target,
	})
	if err != nil {
		return err
	}
	s.printRemoteEntries(res.Entries, longFmt, showAll, oneCol)
	return nil
}

func (s *Shell) printRemoteEntries(raw []engine.RemoteDirEntry, longFmt, showAll, oneCol bool) {
	entries := slices.Clone(raw)
	slices.SortFunc(entries, func(a, b engine.RemoteDirEntry) int { return a.Name().Compare(b.Name()) })
	if longFmt {
		for _, e := range entries {
			if !showAll && strings.HasPrefix(e.Name().String(), ".") {
				continue
			}
			_, _ = fmt.Fprintf(s.stdout, "%s %10d %s %s\n", sftpparse.FormatRemoteEntryMode(e), e.Size(), sftpparse.FormatMTime(e.ModTime()), sftpparse.FormatRemoteEntryName(e))
		}
		return
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if !showAll && strings.HasPrefix(e.Name().String(), ".") {
			continue
		}
		names = append(names, sftpparse.FormatRemoteEntryName(e))
	}
	if !oneCol && s.isInteractiveTTY() {
		_, _ = io.WriteString(s.stdout, sftpparse.FormatMultiColumn(names, 80))
		return
	}
	for _, n := range names {
		_, _ = fmt.Fprintf(s.stdout, "%s\n", n)
	}
}

func (s *Shell) cmdLPWD(args []string) error {
	if len(args) > 0 {
		return i18n.EF(ErrSyntax, i18n.KeySFTPNoArgsAllowed, i18n.Str("cmd", "lpwd"))
	}
	_, _ = fmt.Fprintf(s.stdout, "%s\n", lineedit.SanitizeDisplay(s.localDir.String()))
	return nil
}

func (s *Shell) cmdLCD(ctx context.Context, args []string) error {
	if len(args) != 1 {
		return i18n.EF(ErrSyntax, i18n.KeySFTPUsage, i18n.Str("usage", "lcd <local-path>"))
	}
	nextDir, nextSub, err := s.resolveLocalDirArg(args[0])
	if err != nil {
		return err
	}
	if s.localFS != nil {
		ok, err := s.localFS.IsDir(ctx, nextDir)
		if err != nil {
			return err
		}
		if !ok {
			return i18n.E(i18n.KeySFTPLocalNotDir, i18n.BoundStr("path", nextDir.String()))
		}
	}
	s.localDir = nextDir
	if s.scopedLocalOnly {
		s.sandboxSub = nextSub
	}
	return nil
}

func (s *Shell) resolveLocalDirArg(raw string) (pathalg.LocalDir, []string, error) {
	if s.scopedLocalOnly {
		nextSub, err := resolveScopedLocalSegments(s.sandboxSub, raw)
		if err != nil {
			return zeroVal[pathalg.LocalDir](), nil, err
		}
		nextDir, err := joinLocalDirSegments(s.sandboxRoot, nextSub)
		return nextDir, nextSub, err
	}
	nextDir, err := resolveLocalDir(s.localDir, raw)
	return nextDir, nil, err
}

func (s *Shell) cmdLLS(ctx context.Context, args []string) error {
	longFmt, showAll, oneCol, pathArg, err := sftpparse.ParseListFlags("lls", args, ErrSyntax)
	if err != nil {
		return err
	}
	if s.localFS == nil {
		return i18n.EF(engine.ErrUnsupported, i18n.KeySFTPLocalFSUnavailable)
	}
	target := s.localDir
	if pathArg != "" {
		if target, _, err = s.resolveLocalDirArg(pathArg); err != nil {
			return err
		}
	}
	entries, err := s.localFS.ReadDir(ctx, target)
	if err != nil {
		return err
	}
	sorted := slices.Clone(entries)
	slices.SortFunc(sorted, func(a, b LocalDirEntry) int { return cmp.Compare(a.Name, b.Name) })
	s.printLocalEntries(sorted, longFmt, showAll, oneCol)
	return nil
}

func (s *Shell) printLocalEntries(sorted []LocalDirEntry, longFmt, showAll, oneCol bool) {
	if longFmt {
		s.printLocalEntriesLong(sorted, showAll)
		return
	}
	names := make([]string, 0, len(sorted))
	for _, e := range sorted {
		if !showAll && strings.HasPrefix(e.Name, ".") {
			continue
		}
		names = append(names, formatLocalEntryName(e))
	}
	if !oneCol && s.isInteractiveTTY() {
		_, _ = io.WriteString(s.stdout, sftpparse.FormatMultiColumn(names, 80))
		return
	}
	for _, n := range names {
		_, _ = fmt.Fprintf(s.stdout, "%s\n", n)
	}
}

func (s *Shell) printLocalEntriesLong(sorted []LocalDirEntry, showAll bool) {
	for _, e := range sorted {
		if !showAll && strings.HasPrefix(e.Name, ".") {
			continue
		}
		_, _ = fmt.Fprintf(s.stdout, "%s %10d %s %s\n", e.Mode.String(), e.Size, sftpparse.FormatMTime(e.ModTime), formatLocalEntryName(e))
	}
}

func formatLocalEntryName(e LocalDirEntry) string {
	display := lineedit.SanitizeDisplay(e.Name)
	if e.IsDir {
		display += "/"
	}
	return display
}
