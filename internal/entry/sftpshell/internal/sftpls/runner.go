package sftpls

import (
	"context"
	"io"
	"io/fs"
	"time"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/sftpglob"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/sftpparse"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type LocalEntryInfo struct {
	Name    string
	IsDir   bool
	Mode    fs.FileMode
	Size    int64
	ModTime time.Time
}

type RemoteListConfig struct {
	Cmd         string
	Args        []sftpparse.ParsedToken
	DefaultLong bool
	DefaultAll  bool
	MakeOpts    func(longFmt, showAll, oneCol bool) RenderOptions
	CurrentDir  pathalg.RemotePath
	Expand      func(context.Context, []sftpparse.ParsedToken) ([]sftpglob.ResolvedRemoteArg, bool, error)
	ListDir     func(context.Context, pathalg.RemotePath) (engine.ListDirResult, error)
	Stat        func(context.Context, pathalg.RemotePath, bool) (engine.RemoteFileStat, error)
	Stdout      io.Writer
	ErrSyntax   error
}

type LocalListConfig[K any] struct {
	Cmd           string
	Args          []sftpparse.ParsedToken
	DefaultLong   bool
	DefaultAll    bool
	HasLocalFS    bool
	MakeOpts      func(longFmt, showAll, oneCol bool) RenderOptions
	CurrentRef    K
	Expand        func(context.Context, []sftpparse.ParsedToken) ([]string, bool, error)
	ResolveTarget func(raw string) (K, error)
	ReadDir       func(context.Context, K) ([]LocalEntryInfo, error)
	Stat          func(context.Context, K) (LocalEntryInfo, bool, error)
	Stdout        io.Writer
	ErrSyntax     error
}

func RunRemoteList(ctx context.Context, cfg RemoteListConfig) error {
	lf, err := sftpparse.ParseListFlags(cfg.Cmd, cfg.Args, cfg.ErrSyntax)
	if err != nil {
		return err
	}
	opts := cfg.MakeOpts(lf.Long || cfg.DefaultLong, lf.ShowAll || cfg.DefaultAll, lf.OneCol)
	fetch := func(c context.Context, dir pathalg.RemotePath) ([]Item, error) {
		return FetchRemoteItems(c, dir, cfg.ListDir)
	}
	if len(lf.Paths) == 0 {
		items, lErr := fetch(ctx, cfg.CurrentDir)
		if lErr != nil {
			return sftpparse.WrapRemotePathErr(cfg.CurrentDir.String(), lErr)
		}
		_, _ = io.WriteString(cfg.Stdout, RenderItems(items, opts))
		return nil
	}
	targets, _, err := cfg.Expand(ctx, lf.Paths)
	if err != nil {
		return err
	}
	files, dirs, err := ClassifyRemoteTargets(ctx, targets, cfg.Stat)
	if err != nil {
		return err
	}
	out, err := RenderGroups(ctx, files, dirs, len(lf.Paths) > 1, opts, func(c context.Context, dir pathalg.RemotePath) ([]Item, error) {
		items, fErr := fetch(c, dir)
		if fErr != nil {
			return nil, sftpparse.WrapRemotePathErr(dir.String(), fErr)
		}
		return items, nil
	})
	if err != nil {
		return err
	}
	_, _ = io.WriteString(cfg.Stdout, out)
	return nil
}

func FetchRemoteItems(
	ctx context.Context,
	dir pathalg.RemotePath,
	listDir func(context.Context, pathalg.RemotePath) (engine.ListDirResult, error),
) ([]Item, error) {
	res, err := listDir(ctx, dir)
	if err != nil {
		return nil, err
	}
	items := make([]Item, 0, len(res.Entries))
	for _, e := range res.Entries {
		items = append(items, FromRemoteDirEntry(e))
	}
	return items, nil
}

func ClassifyRemoteTargets(
	ctx context.Context,
	targets []sftpglob.ResolvedRemoteArg,
	statFn func(context.Context, pathalg.RemotePath, bool) (engine.RemoteFileStat, error),
) ([]Item, []DirTarget[pathalg.RemotePath], error) {
	var files []Item
	var dirs []DirTarget[pathalg.RemotePath]
	for _, t := range targets {
		st, err := statFn(ctx, t.Path, true)
		if err != nil {
			if lst, lErr := statFn(ctx, t.Path, false); lErr == nil {
				st, err = lst, nil
			}
		}
		if err != nil {
			label := t.Label
			if label == "" {
				label = t.Path.String()
			}
			return nil, nil, sftpparse.WrapRemotePathErr(label, err)
		}
		if st.IsDir() {
			dirs = append(dirs, DirTarget[pathalg.RemotePath]{Key: t.Path, Label: t.Label})
			continue
		}
		files = append(files, FromRemoteStat(t.Label, st))
	}
	return files, dirs, nil
}

func RunLocalList[K any](ctx context.Context, cfg LocalListConfig[K]) error {
	lf, err := sftpparse.ParseListFlags(cfg.Cmd, cfg.Args, cfg.ErrSyntax)
	if err != nil {
		return err
	}
	if !cfg.HasLocalFS {
		return i18n.EF(engine.ErrUnsupported, i18n.KeySFTPLocalFSUnavailable)
	}
	opts := cfg.MakeOpts(lf.Long || cfg.DefaultLong, lf.ShowAll || cfg.DefaultAll, lf.OneCol)
	fetch := func(c context.Context, ref K) ([]Item, error) {
		return FetchLocalItems(c, ref, cfg.ReadDir)
	}
	if len(lf.Paths) == 0 {
		items, lErr := fetch(ctx, cfg.CurrentRef)
		if lErr != nil {
			return lErr
		}
		_, _ = io.WriteString(cfg.Stdout, RenderItems(items, opts))
		return nil
	}
	expanded, _, err := cfg.Expand(ctx, lf.Paths)
	if err != nil {
		return err
	}
	files, dirs, err := ClassifyLocalTargets(ctx, expanded, cfg.ResolveTarget, cfg.Stat)
	if err != nil {
		return err
	}
	out, err := RenderGroups(ctx, files, dirs, len(lf.Paths) > 1, opts, fetch)
	if err != nil {
		return err
	}
	_, _ = io.WriteString(cfg.Stdout, out)
	return nil
}

func FetchLocalItems[K any](
	ctx context.Context,
	ref K,
	readDir func(context.Context, K) ([]LocalEntryInfo, error),
) ([]Item, error) {
	entries, err := readDir(ctx, ref)
	if err != nil {
		return nil, err
	}
	items := make([]Item, 0, len(entries))
	for _, e := range entries {
		items = append(items, FromLocal(e.Name, "", e.IsDir, e.Mode, e.Size, e.ModTime))
	}
	return items, nil
}

func ClassifyLocalTargets[K any](
	ctx context.Context,
	targets []string,
	resolveFn func(string) (K, error),
	statFn func(context.Context, K) (LocalEntryInfo, bool, error),
) ([]Item, []DirTarget[K], error) {
	var files []Item
	var dirs []DirTarget[K]
	for _, raw := range targets {
		ref, err := resolveFn(raw)
		if err != nil {
			return nil, nil, err
		}
		entry, exists, err := statFn(ctx, ref)
		if err != nil {
			return nil, nil, err
		}
		if !exists {
			return nil, nil, i18n.EF(engine.ErrNotFound, i18n.KeySFTPLocalNotFound, i18n.BoundStr("path", raw))
		}
		if entry.IsDir {
			dirs = append(dirs, DirTarget[K]{Key: ref, Label: raw})
			continue
		}
		files = append(files, FromLocal(entry.Name, raw, false, entry.Mode, entry.Size, entry.ModTime))
	}
	return files, dirs, nil
}
