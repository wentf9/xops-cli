package sftpshell

import (
	"cmp"
	"context"
	"fmt"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/lineedit"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/sftpparse"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// cmdGlob 展开一个或多个远端 glob 模式并将经终端清洗后的命中路径逐行输出（单命令累计上限 1,000 条）。
func (s *Shell) cmdGlob(ctx context.Context, args []string) error {
	if len(args) < 1 {
		return i18n.EF(ErrSyntax, i18n.KeySFTPUsage, i18n.Str("usage", "glob <remote-pattern>..."))
	}
	var all []pathalg.RemotePath
	for _, pat := range args {
		paths, _, err := s.expandRemoteGlobWithBudget(ctx, pat, sftpparse.MaxGlobMatches-len(all))
		if err != nil {
			return err
		}
		all = append(all, paths...)
	}
	for _, p := range all {
		_, _ = fmt.Fprintf(s.stdout, "%s\n", lineedit.SanitizeDisplay(p.String()))
	}
	return nil
}

// expandRemoteGlob 基于远端父目录列举与 path.Match 语义展开远端通配符，严格执行 1,000 条上限与字典序排序。
func (s *Shell) expandRemoteGlob(ctx context.Context, rawPattern string) ([]pathalg.RemotePath, []engine.RemoteDirEntry, error) {
	return s.expandRemoteGlobWithBudget(ctx, rawPattern, sftpparse.MaxGlobMatches)
}

func (s *Shell) expandRemoteGlobWithBudget(ctx context.Context, rawPattern string, budget int) ([]pathalg.RemotePath, []engine.RemoteDirEntry, error) {
	dirPart, basePattern, err := sftpparse.SplitGlobPattern(rawPattern, false, ErrSyntax)
	if err != nil {
		return nil, nil, err
	}
	parent := s.remoteDir
	if dirPart != "" {
		if parent, err = resolveRemotePath(s.remoteDir, dirPart); err != nil {
			return nil, nil, err
		}
	}
	res, err := s.eng.ListRemoteDir(ctx, engine.RemotePathOpRequest{
		RemoteCall: s.remoteCall(nil),
		Privilege:  s.privilege,
		Path:       parent,
	})
	if err != nil {
		return nil, nil, err
	}
	entries := slices.Clone(res.Entries)
	slices.SortFunc(entries, func(a, b engine.RemoteDirEntry) int { return a.Name().Compare(b.Name()) })

	var (
		matchedPaths   []pathalg.RemotePath
		matchedEntries []engine.RemoteDirEntry
	)
	for _, e := range entries {
		ok, mErr := sftpparse.MatchGlobName(basePattern, e.Name().String())
		if mErr != nil {
			return nil, nil, i18n.WrapS(ErrSyntax, mErr, i18n.KeySFTPGlobInvalidPattern, i18n.BoundStr("pattern", rawPattern))
		}
		if !ok {
			continue
		}
		if len(matchedPaths) >= budget {
			return nil, nil, i18n.EF(ErrSyntax, i18n.KeySFTPGlobLimitExceeded,
				i18n.BoundStr("pattern", rawPattern),
				i18n.Int("max", sftpparse.MaxGlobMatches),
			)
		}
		joined, jErr := parent.Join(e.Name())
		if jErr != nil {
			return nil, nil, jErr
		}
		matchedPaths = append(matchedPaths, joined)
		matchedEntries = append(matchedEntries, e)
	}
	if len(matchedPaths) == 0 {
		return nil, nil, i18n.EF(engine.ErrNotFound, i18n.KeySFTPGlobNoMatch, i18n.BoundStr("pattern", rawPattern))
	}
	return matchedPaths, matchedEntries, nil
}

// expandLocalGlob 经只读 LocalFS 展开本机 glob 模式（供 put 批量上传使用，严格尊重 ScopedLocalOnly 与 1,000 条上限）。
func (s *Shell) expandLocalGlob(ctx context.Context, rawPattern string) ([]string, error) {
	if s.localFS == nil {
		return nil, i18n.EF(engine.ErrUnsupported, i18n.KeySFTPLocalFSUnavailable)
	}
	dirPart, basePattern, err := sftpparse.SplitGlobPattern(rawPattern, true, ErrSyntax)
	if err != nil {
		return nil, err
	}
	parent := s.localDir
	if dirPart != "" {
		if parent, _, err = s.resolveLocalDirArg(dirPart); err != nil {
			return nil, err
		}
	}
	entries, err := s.localFS.ReadDir(ctx, parent)
	if err != nil {
		return nil, err
	}
	sorted := slices.Clone(entries)
	slices.SortFunc(sorted, func(a, b LocalDirEntry) int { return cmp.Compare(a.Name, b.Name) })
	return filterLocalGlobMatches(sorted, dirPart, basePattern, rawPattern)
}

func filterLocalGlobMatches(sorted []LocalDirEntry, dirPart, basePattern, rawPattern string) ([]string, error) {
	var out []string
	for _, e := range sorted {
		ok, mErr := sftpparse.MatchGlobName(basePattern, e.Name)
		if mErr != nil {
			return nil, i18n.WrapS(ErrSyntax, mErr, i18n.KeySFTPGlobInvalidPattern, i18n.BoundStr("pattern", rawPattern))
		}
		if !ok {
			continue
		}
		if len(out) >= sftpparse.MaxGlobMatches {
			return nil, i18n.EF(ErrSyntax, i18n.KeySFTPGlobLimitExceeded,
				i18n.BoundStr("pattern", rawPattern),
				i18n.Int("max", sftpparse.MaxGlobMatches),
			)
		}
		out = append(out, joinLocalGlobPath(dirPart, e.Name))
	}
	if len(out) == 0 {
		return nil, i18n.EF(engine.ErrNotFound, i18n.KeySFTPGlobNoMatch, i18n.BoundStr("pattern", rawPattern))
	}
	return out, nil
}

func joinLocalGlobPath(dirPart, name string) string {
	switch dirPart {
	case "":
		return name
	case "/":
		return "/" + name
	default:
		return dirPart + "/" + name
	}
}
