package sftpls

import (
	"context"
	"fmt"
	"io/fs"
	"strings"
	"time"

	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/lineedit"
)

type DirTarget[K any] struct {
	Key   K
	Label string
}

func FromRemoteDirEntry(e engine.RemoteDirEntry) Item {
	return Item{
		Name:    e.Name().String(),
		Kind:    remoteFileTypeToKind(e.FileType()),
		Mode:    e.Mode(),
		Size:    e.Size(),
		ModTime: e.ModTime(),
	}
}

func FromRemoteStat(display string, st engine.RemoteFileStat) Item {
	name := display
	if base, ok := st.Path().Base(); ok {
		name = base.String()
	}
	return Item{
		Name:        name,
		DisplayName: display,
		Kind:        remoteFileTypeToKind(st.FileType()),
		Mode:        st.Mode(),
		Size:        st.Size(),
		ModTime:     st.ModTime(),
	}
}

func FromLocal(name, display string, isDir bool, mode fs.FileMode, size int64, modTime time.Time) Item {
	kind := KindRegular
	switch {
	case mode&fs.ModeSymlink != 0:
		kind = KindSymlink
	case isDir || mode.IsDir():
		kind = KindDir
	case mode&(fs.ModeNamedPipe|fs.ModeSocket|fs.ModeDevice|fs.ModeCharDevice) != 0:
		kind = KindOther
	}
	return Item{
		Name:        name,
		DisplayName: display,
		Kind:        kind,
		Mode:        mode,
		Size:        size,
		ModTime:     modTime,
	}
}

func remoteFileTypeToKind(ft engine.RemoteFileType) FileKind {
	switch ft {
	case engine.RemoteFileDir:
		return KindDir
	case engine.RemoteFileSymlink:
		return KindSymlink
	case engine.RemoteFileRegular:
		return KindRegular
	default:
		return KindOther
	}
}

func RenderGroups[K any](
	ctx context.Context,
	files []Item,
	dirs []DirTarget[K],
	multiInput bool,
	opts RenderOptions,
	listDir func(context.Context, K) ([]Item, error),
) (string, error) {
	var b strings.Builder
	printed := false
	if len(files) > 0 {
		fileOpts := opts
		fileOpts.ShowAll = true
		b.WriteString(RenderItems(files, fileOpts))
		printed = true
	}
	showHeader := len(dirs) > 1 || len(files) > 0 || multiInput
	for _, d := range dirs {
		items, err := listDir(ctx, d.Key)
		if err != nil {
			return "", err
		}
		if showHeader {
			if printed {
				b.WriteByte('\n')
			}
			_, _ = fmt.Fprintf(&b, "%s\n", opts.Style.Heading(lineedit.SanitizeDisplay(d.Label)+":"))
		}
		b.WriteString(RenderItems(items, opts))
		printed = true
	}
	return b.String(), nil
}
