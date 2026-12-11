// Package sftpxfer 提供交互式 SFTP Shell 的空间预检、上传源构造、覆写确认、命令监督与进度流消费。
package sftpxfer

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/internal/entry/cli/progressui"
	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/lineedit"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/sftpls"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/sftpparse"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

const (
	precheckMaxDepth   = 32
	precheckMaxDirs    = 256
	precheckMaxEntries = 10000
	precheckMaxWalkUp  = 32
)

type LocalEntry struct {
	Name  string
	IsDir bool
	Size  int64
}

type LocalProber struct {
	Stat    func(ctx context.Context, rawPath string) (LocalEntry, bool, error)
	ReadDir func(ctx context.Context, rawDir string) ([]LocalEntry, error)
}

type StatVFSFunc func(ctx context.Context, path pathalg.RemotePath) (engine.RemoteStatVFS, error)

func PrecheckRemoteSpace(
	ctx context.Context,
	sources []string,
	remoteCWD pathalg.RemotePath,
	remoteArg string,
	local LocalProber,
	statVFS StatVFSFunc,
	stderr io.Writer,
	loc *i18n.Localizer,
	st termstyle.Styler,
	errSyntax error,
) {
	if ctx.Err() != nil || local.Stat == nil || statVFS == nil || len(sources) == 0 {
		return
	}
	needed := estimateSourcesBytes(ctx, sources, local)
	if needed == 0 || ctx.Err() != nil {
		return
	}
	probe := remoteCWD
	if remoteArg != "" {
		if p, err := sftpparse.ResolveRemotePath(remoteCWD, remoteArg, errSyntax); err == nil {
			probe = p
		}
	}
	vfs, checkedPath, err := probeStatVFSUpward(ctx, probe, remoteCWD, statVFS)
	if err != nil || !vfs.IsValid() || vfs.AvailableBytes() >= needed {
		return
	}
	msg := loc.T(i18n.KeySFTPMsgLowRemoteSpace,
		i18n.BoundStr("path", lineedit.SanitizeDisplay(checkedPath.String())),
		i18n.BoundStr("avail", sftpls.FormatHumanSize(clampUint64ToInt64(vfs.AvailableBytes()))),
		i18n.BoundStr("needed", sftpls.FormatHumanSize(clampUint64ToInt64(needed))),
	)
	_, _ = fmt.Fprintf(stderr, "%s\n", st.PaintUntrusted(termstyle.RoleWarn, "sftp: "+msg))
}

func probeStatVFSUpward(ctx context.Context, start, fallbackCWD pathalg.RemotePath, statVFS StatVFSFunc) (engine.RemoteStatVFS, pathalg.RemotePath, error) {
	cur := start
	triedCWD := false
	for range precheckMaxWalkUp {
		vfs, err := statVFS(ctx, cur)
		if err == nil {
			return vfs, cur, nil
		}
		if errors.Is(err, engine.ErrUnsupported) || !errors.Is(err, engine.ErrNotFound) {
			return algebraic.Zero[engine.RemoteStatVFS](), cur, err
		}
		parent := cur.Dir()
		if !parent.IsValid() || parent == cur {
			if triedCWD || !fallbackCWD.IsValid() || fallbackCWD == cur {
				return algebraic.Zero[engine.RemoteStatVFS](), cur, err
			}
			triedCWD = true
			cur = fallbackCWD
			continue
		}
		cur = parent
	}
	return algebraic.Zero[engine.RemoteStatVFS](), cur, engine.ErrNotFound
}

type byteWalkFrame struct {
	path  string
	depth int
}

func estimateSourcesBytes(ctx context.Context, sources []string, local LocalProber) uint64 {
	var total uint64
	dirsVisited := 0
	entriesSeen := 0
	for _, raw := range sources {
		if ctx.Err() != nil {
			return 0
		}
		entry, exists, err := local.Stat(ctx, raw)
		if err != nil || !exists {
			continue
		}
		if !entry.IsDir {
			total = saturatingAddBytes(total, entry.Size)
			continue
		}
		if local.ReadDir != nil {
			total = walkLocalDirBytes(ctx, raw, local.ReadDir, total, &dirsVisited, &entriesSeen)
		}
	}
	return total
}

func walkLocalDirBytes(
	ctx context.Context,
	root string,
	readDir func(context.Context, string) ([]LocalEntry, error),
	total uint64,
	dirsVisited, entriesSeen *int,
) uint64 {
	stack := []byteWalkFrame{{path: root, depth: 0}}
	for len(stack) > 0 && *dirsVisited < precheckMaxDirs && *entriesSeen < precheckMaxEntries {
		if ctx.Err() != nil {
			return 0
		}
		frame := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		*dirsVisited++
		entries, err := readDir(ctx, frame.path)
		if err != nil {
			continue
		}
		total, stack = accumulateDirEntries(frame, entries, total, stack, entriesSeen)
	}
	return total
}

func accumulateDirEntries(
	frame byteWalkFrame,
	entries []LocalEntry,
	total uint64,
	stack []byteWalkFrame,
	entriesSeen *int,
) (uint64, []byteWalkFrame) {
	for _, e := range entries {
		if *entriesSeen >= precheckMaxEntries {
			break
		}
		*entriesSeen++
		if !e.IsDir {
			total = saturatingAddBytes(total, e.Size)
			continue
		}
		if frame.depth+1 >= precheckMaxDepth {
			continue
		}
		stack = append(stack, byteWalkFrame{path: joinLocalWalkChild(frame.path, e.Name), depth: frame.depth + 1})
	}
	return total, stack
}

func joinLocalWalkChild(parent, name string) string {
	if parent == "" || parent == "." {
		return name
	}
	if strings.HasSuffix(parent, "/") || strings.HasSuffix(parent, `\`) {
		return parent + name
	}
	return parent + "/" + name
}

func BuildUploadSource(
	localDir, sandboxRoot pathalg.LocalDir,
	sandboxSub []string,
	scopedOnly bool,
	symlinkPolicy pathalg.SymlinkPolicy,
	rawLocal string,
	recursive bool,
	errSyntax error,
) (engine.LocalUploadSource, string, error) {
	if scopedOnly {
		rel, err := sftpparse.ResolveScopedUploadTarget(sandboxSub, rawLocal, errSyntax)
		if err != nil {
			return algebraic.Zero[engine.LocalUploadSource](), "", err
		}
		src, err := engine.NewScopedUploadSource(sandboxRoot, rel)
		return src, rel.Base(), err
	}
	srcPath, err := sftpparse.ResolveLocalUploadPath(localDir, rawLocal, errSyntax)
	if err != nil {
		return algebraic.Zero[engine.LocalUploadSource](), "", err
	}
	if recursive {
		relBase, err := pathalg.ParseLocalRootedDestFor(srcPath.Base(), engine.HostLocalPathFlavor())
		if err != nil {
			return algebraic.Zero[engine.LocalUploadSource](), "", err
		}
		src, err := engine.NewScopedUploadSource(srcPath.Dir(), relBase)
		return src, relBase.Base(), err
	}
	opPolicy := symlinkPolicy
	if opPolicy == pathalg.SymlinkSkip {
		opPolicy = pathalg.SymlinkReject
	}
	src, err := engine.NewOperatorUploadSource(srcPath, opPolicy)
	return src, srcPath.Base(), err
}

func ResolvePutDest(cwd pathalg.RemotePath, remoteArg, localBase string, forceIntoDir bool, errSyntax error) (pathalg.RemotePath, bool, error) {
	if remoteArg != "" {
		dest, err := sftpparse.ResolveRemotePath(cwd, remoteArg, errSyntax)
		return dest, true, err
	}
	if forceIntoDir {
		return cwd, true, nil
	}
	name, err := pathalg.ParseRemoteName(localBase)
	if err != nil {
		return algebraic.Zero[pathalg.RemotePath](), false, err
	}
	dest, err := cwd.Join(name)
	return dest, false, err
}

type ProgressConfig struct {
	NewStream       func(ctx context.Context, buffer int) (*events.OperationStream, error)
	Buffer          int
	ShowProgress    bool
	UseBar          bool
	TermDumb        bool
	Style           termstyle.Styler
	TermCols        int
	WidthFunc       func() int
	BindPromptPause func(onStart, onEnd func()) (unregister func())
	Label           string
	Stderr          io.Writer
	Loc             *i18n.Localizer
}

//xops:syncclosure
func RunWithProgressStream(ctx context.Context, cfg ProgressConfig, fn func(context.Context, *events.OperationStream) error) error {
	stream, err := cfg.NewStream(ctx, cfg.Buffer)
	if err != nil {
		return err
	}
	if stream == nil {
		return fn(ctx, nil)
	}
	if cfg.ShowProgress && cfg.UseBar {
		renderer := progressui.New(progressui.Config{
			Out:             cfg.Stderr,
			IsTTY:           true,
			TermDumb:        cfg.TermDumb,
			Enabled:         true,
			Loc:             cfg.Loc,
			Label:           cfg.Label,
			Style:           cfg.Style,
			Width:           cfg.TermCols,
			WidthFunc:       cfg.WidthFunc,
			BindPromptPause: cfg.BindPromptPause,
		})
		defer renderer.Close()
		if renderer.Active() {
			return renderer.RunWithStream(ctx, stream, func(runCtx context.Context) error {
				return fn(runCtx, stream)
			})
		}
		return runDrainProgressStream(ctx, stream, false, cfg.Stderr, cfg.Loc, cfg.Style, fn)
	}
	return runDrainProgressStream(ctx, stream, cfg.ShowProgress, cfg.Stderr, cfg.Loc, cfg.Style, fn)
}

//xops:syncclosure
func runDrainProgressStream(
	ctx context.Context,
	stream *events.OperationStream,
	showProgress bool,
	stderr io.Writer,
	loc *i18n.Localizer,
	st termstyle.Styler,
	fn func(context.Context, *events.OperationStream) error,
) error {
	return conc.RunWait(ctx, func(wCtx context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(pCtx context.Context) error {
			return consumeTransferProgress(pCtx, stream, showProgress, stderr, loc, st)
		}); gErr != nil {
			stream.Close()
			return gErr
		}
		defer stream.Close()
		return fn(wCtx, stream)
	})
}

func consumeTransferProgress(ctx context.Context, stream *events.OperationStream, showProgress bool, stderr io.Writer, loc *i18n.Localizer, st termstyle.Styler) error {
	for {
		ev, ok, err := stream.Next(ctx)
		if err != nil || !ok {
			return nil
		}
		if !showProgress {
			continue
		}
		if tp, ok := ev.(*events.TransferProgressEvent); ok && tp.IsValid() {
			msg := loc.T(i18n.KeySFTPOutputProgress,
				i18n.BoundStr("stage", tp.Stage()),
				i18n.Str("transferred", termkit.FormatIECUint64(tp.BytesTransferred())),
				i18n.Str("total", termkit.FormatIECUint64(tp.TotalBytes())),
			)
			_, _ = fmt.Fprintf(stderr, "%s\n", st.PaintUntrusted(termstyle.RoleMuted, msg))
		}
	}
}

func saturatingAddBytes(acc uint64, size int64) uint64 {
	if size <= 0 {
		return acc
	}
	u := uint64(size)
	if acc > math.MaxUint64-u {
		return math.MaxUint64
	}
	return acc + u
}

func clampUint64ToInt64(v uint64) int64 {
	if v > math.MaxInt64 {
		return math.MaxInt64
	}
	return int64(v)
}
