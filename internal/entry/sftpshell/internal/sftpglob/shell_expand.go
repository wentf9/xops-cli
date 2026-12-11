package sftpglob

import (
	"context"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/sftpparse"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type ResolvedRemoteArg struct {
	Path  pathalg.RemotePath
	Label string
}

func ExpandGlobPaths(
	ctx context.Context,
	args []sftpparse.ParsedToken,
	cwd pathalg.RemotePath,
	lister DirLister,
	errSyntax, errNotFound error,
) ([]pathalg.RemotePath, error) {
	budget := &Budget{}
	var all []pathalg.RemotePath
	for _, pat := range args {
		matched, err := ExpandSegments(ctx, pat, false, lister, budget, errSyntax, errNotFound)
		if err != nil {
			return nil, err
		}
		for _, m := range matched {
			rp, rErr := sftpparse.ResolveRemotePath(cwd, m, errSyntax)
			if rErr != nil {
				return nil, rErr
			}
			all = append(all, rp)
		}
	}
	return all, nil
}

func ListRemoteEntries(
	ctx context.Context,
	cwd pathalg.RemotePath,
	dir string,
	listDir func(context.Context, pathalg.RemotePath) (engine.ListDirResult, error),
	errSyntax error,
) ([]Entry, error) {
	target := cwd
	if dir != "" {
		var err error
		if target, err = sftpparse.ResolveRemotePath(target, dir, errSyntax); err != nil {
			return nil, err
		}
	}
	res, err := listDir(ctx, target)
	if err != nil {
		return nil, err
	}
	out := make([]Entry, 0, len(res.Entries))
	for _, e := range res.Entries {
		out = append(out, Entry{Name: e.Name().String(), IsDir: e.FileType() == engine.RemoteFileDir})
	}
	return out, nil
}

func ExpandRemoteSources(
	ctx context.Context,
	tokens []sftpparse.ParsedToken,
	cwd pathalg.RemotePath,
	lister DirLister,
	errSyntax, errNotFound error,
) ([]ResolvedRemoteArg, bool, error) {
	rawPaths, expanded, err := ExpandMany(ctx, tokens, false, lister, errSyntax, errNotFound)
	if err != nil {
		return nil, false, err
	}
	seen := make(map[string]struct{}, len(rawPaths))
	out := make([]ResolvedRemoteArg, 0, len(rawPaths))
	for _, raw := range rawPaths {
		rp, rErr := sftpparse.ResolveRemotePath(cwd, raw, errSyntax)
		if rErr != nil {
			return nil, false, rErr
		}
		key := rp.String()
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, ResolvedRemoteArg{Path: rp, Label: raw})
	}
	return out, expanded, nil
}

func ExpandLocalSources(
	ctx context.Context,
	tokens []sftpparse.ParsedToken,
	hasLocalFS bool,
	lister DirLister,
	errSyntax, errNotFound, errUnsupported error,
) ([]string, bool, error) {
	if !hasLocalFS {
		out := make([]string, 0, len(tokens))
		for _, tok := range tokens {
			if tok.HasWild() {
				return nil, false, i18n.EF(errUnsupported, i18n.KeySFTPLocalFSUnavailable)
			}
			out = append(out, tok.Literal())
		}
		return out, false, nil
	}
	return ExpandMany(ctx, tokens, true, lister, errSyntax, errNotFound)
}
