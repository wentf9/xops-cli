package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"strings"
	"sync/atomic"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell"
)

const (
	defaultSFTPHistoryMaxLines             = 500
	defaultSFTPHistoryMaxBytes int64       = 256 * 1024
	sftpHistoryDirPerm         fs.FileMode = 0o700
	sftpHistoryFilePerm        fs.FileMode = 0o600
)

var (
	_ sftpshell.RawTerminal  = (*sftpRawTerminalAdapter)(nil)
	_ sftpshell.HistoryStore = (*sftpHistoryStoreAdapter)(nil)
)

type inputTTYProber interface {
	IsInputTTY() bool
}

type inputSizeQuerier interface {
	InputSize() (ports.TerminalSize, error)
}

type inputRawTerminal interface {
	//xops:syncclosure
	//xops:borrowed
	WithInputRawTerminal(ctx context.Context, fn func(term ports.TerminalHandle) error) error
}

//xops:opaque
//xops:failclosed
type sftpRawTerminalAdapter struct {
	term  ports.TerminalPort
	in    io.Reader
	out   io.Writer
	valid bool
}

func newSFTPRawTerminalAdapter(term ports.TerminalPort, in io.Reader, out io.Writer) *sftpRawTerminalAdapter {
	if term == nil || in == nil || out == nil {
		return &sftpRawTerminalAdapter{}
	}
	return &sftpRawTerminalAdapter{term: term, in: in, out: out, valid: true}
}

func (a *sftpRawTerminalAdapter) IsTTY() bool {
	if a == nil || !a.valid || a.term == nil {
		return false
	}
	if p, ok := a.term.(inputTTYProber); ok {
		return p.IsInputTTY()
	}
	return a.term.IsInteractive()
}

func (a *sftpRawTerminalAdapter) IsOutputTTY() bool {
	return a != nil && a.valid && a.term != nil && a.term.IsInteractive()
}

func resolveSFTPRawTermOut(stdout, stderr io.Writer, stdoutTTY, stderrTTY bool) (uiOut io.Writer, suppressEditOut bool) {
	if stdoutTTY && stdout != nil {
		return stdout, false
	}
	if stderrTTY && stderr != nil {
		return stderr, false
	}
	return io.Discard, true
}

func (a *sftpRawTerminalAdapter) Size() (cols, rows int, ok bool) {
	if a == nil || !a.valid || a.term == nil {
		return 0, 0, false
	}
	snap := queryRawTermSize(a.term)
	return snap.cols, snap.rows, snap.ok
}

//xops:syncclosure
//xops:borrowed
func (a *sftpRawTerminalAdapter) WithRaw(ctx context.Context, fn func(term sftpshell.RawTermHandle) error) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if fn == nil {
		return ports.ErrNilCallback
	}
	if a == nil || !a.valid || a.term == nil {
		return ports.ErrInvalidArgument
	}
	if inRaw, ok := a.term.(inputRawTerminal); ok {
		return inRaw.WithInputRawTerminal(ctx, func(raw ports.TerminalHandle) error {
			return a.withCancelableHandle(ctx, raw.ResizeEvents(), func(term sftpshell.RawTermHandle) error { return fn(term) })
		})
	}
	return a.term.WithRawTerminal(ctx, func(raw ports.TerminalHandle) error {
		return a.withCancelableHandle(ctx, raw.ResizeEvents(), func(term sftpshell.RawTermHandle) error { return fn(term) })
	})
}

//xops:syncclosure
//xops:borrowed
func (a *sftpRawTerminalAdapter) withCancelableHandle(ctx context.Context, srcResize <-chan ports.TerminalSize, fn func(term sftpshell.RawTermHandle) error) error {
	return a.term.WrapCancelableStdin(ctx, a.in, func(cancelIn io.Reader) error {
		if srcResize == nil {
			h := newActiveSFTPRawTermHandle(cancelIn, a.out, a.term, nil)
			defer h.active.Store(false)
			return fn(h)
		}
		notifyCh := make(chan struct{}, 1)
		var cbErr error
		nErr := conc.RunScoped(ctx, func(_ context.Context, n *conc.Nursery) error {
			if err := n.Go(func(gCtx context.Context) error {
				forwardResizeSignals(gCtx, srcResize, notifyCh)
				return nil
			}); err != nil {
				return err
			}
			h := newActiveSFTPRawTermHandle(cancelIn, a.out, a.term, notifyCh)
			defer h.active.Store(false)
			cbErr = fn(h)
			return cbErr
		})
		if cbErr != nil {
			return cbErr
		}
		return nErr
	})
}

func forwardResizeSignals(ctx context.Context, src <-chan ports.TerminalSize, dst chan<- struct{}) {
	for {
		select {
		case <-ctx.Done():
			return
		case _, ok := <-src:
			if !ok {
				return
			}
			select {
			case dst <- struct{}{}:
			default:
			}
		}
	}
}

type rawTermSizeSnapshot struct {
	cols int
	rows int
	ok   bool
}

func queryRawTermSize(term ports.TerminalPort) rawTermSizeSnapshot {
	if term == nil {
		return rawTermSizeSnapshot{}
	}
	sz, err := queryPortSize(term)
	if err != nil || !sz.IsValid() {
		return rawTermSizeSnapshot{}
	}
	return rawTermSizeSnapshot{cols: int(sz.Cols()), rows: int(sz.Rows()), ok: true}
}

func queryPortSize(term ports.TerminalPort) (ports.TerminalSize, error) {
	if q, ok := term.(inputSizeQuerier); ok {
		return q.InputSize()
	}
	return term.Size()
}

type sftpRawTermHandleAdapter struct {
	in       io.Reader
	out      io.Writer
	sizePort ports.TerminalPort
	resizeCh <-chan struct{}
	active   atomic.Bool
}

func newActiveSFTPRawTermHandle(in io.Reader, out io.Writer, sizePort ports.TerminalPort, resizeCh <-chan struct{}) *sftpRawTermHandleAdapter {
	h := &sftpRawTermHandleAdapter{in: in, out: out, sizePort: sizePort, resizeCh: resizeCh}
	h.active.Store(true)
	return h
}

func (h *sftpRawTermHandleAdapter) ReadContext(ctx context.Context, p []byte) (int, error) {
	if ctx == nil {
		return 0, ports.ErrNilContext
	}
	if h == nil || !h.active.Load() {
		return 0, ports.ErrHandleExpired
	}
	if cr, ok := h.in.(ports.ContextReader); ok {
		return cr.ReadContext(ctx, p)
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	return h.in.Read(p)
}

func (h *sftpRawTermHandleAdapter) Write(p []byte) (int, error) {
	if h == nil || !h.active.Load() {
		return 0, ports.ErrHandleExpired
	}
	return h.out.Write(p)
}

func (h *sftpRawTermHandleAdapter) Size() (int, int, bool) {
	if h == nil || !h.active.Load() {
		return 0, 0, false
	}
	snap := queryRawTermSize(h.sizePort)
	return snap.cols, snap.rows, snap.ok
}

func (h *sftpRawTermHandleAdapter) ResizeEvents() <-chan struct{} {
	if h == nil || !h.active.Load() {
		return nil
	}
	return h.resizeCh
}

//xops:opaque
//xops:failclosed
type sftpHistoryStoreAdapter struct {
	fs       ports.ScopedRootFS
	rootDir  pathalg.LocalDir
	fileDest pathalg.LocalRootedDest
	maxLines int
	limits   ports.ReadLimits
	valid    bool
}

func newSFTPHistoryStoreAdapter(
	fsPort ports.ScopedRootFS,
	rootDir pathalg.LocalDir,
	fileDest pathalg.LocalRootedDest,
	maxLines int,
) (*sftpHistoryStoreAdapter, error) {
	if fsPort == nil || !rootDir.IsValid() || !fileDest.IsValid() {
		return nil, ports.ErrInvalidArgument
	}
	if maxLines <= 0 {
		maxLines = defaultSFTPHistoryMaxLines
	}
	limits, err := ports.NewReadLimits(defaultSFTPHistoryMaxBytes)
	if err != nil {
		return nil, err
	}
	return &sftpHistoryStoreAdapter{
		fs:       fsPort,
		rootDir:  rootDir,
		fileDest: fileDest,
		maxLines: maxLines,
		limits:   limits,
		valid:    true,
	}, nil
}

func (h *sftpHistoryStoreAdapter) checkArgs(ctx context.Context) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if h == nil || !h.valid {
		return ports.ErrInvalidArgument
	}
	return nil
}

func (h *sftpHistoryStoreAdapter) Load(ctx context.Context) ([]string, error) {
	if err := h.checkArgs(ctx); err != nil {
		return nil, err
	}
	var raw []byte
	err := h.fs.WithRoot(h.rootDir, func(root ports.RootHandle) error {
		if _, sErr := root.Lstat(h.fileDest); errors.Is(sErr, ports.ErrNotFound) {
			return ports.ErrNotFound
		} else if sErr != nil {
			return sErr
		}
		return osfs.WithSidecarLock(ctx, root, h.fileDest, ports.LockShared, sftpHistoryFilePerm, func(ports.LockedFile) error {
			var rErr error
			raw, rErr = root.ReadAllBounded(h.fileDest, h.limits)
			return rErr
		})
	})
	if errors.Is(err, ports.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return sftpshell.MergeHistoryLines(splitRawHistoryLines(raw), nil, h.maxLines), nil
}

func (h *sftpHistoryStoreAdapter) AppendAndMerge(ctx context.Context, pending []string) ([]string, error) {
	if err := h.checkArgs(ctx); err != nil {
		return nil, err
	}
	var merged []string
	err := h.withExclusiveHistoryLock(ctx, func(root ports.RootHandle) error {
		raw, rErr := root.ReadAllBounded(h.fileDest, h.limits)
		if rErr != nil && !errors.Is(rErr, ports.ErrNotFound) {
			return rErr
		}
		merged = sftpshell.MergeHistoryLines(splitRawHistoryLines(raw), pending, h.maxLines)
		return atomicWriteHistoryPayload(root, h.fileDest, formatHistoryPayload(merged))
	})
	if err != nil {
		return nil, err
	}
	return merged, nil
}

//xops:syncclosure
//xops:borrowed
func (h *sftpHistoryStoreAdapter) withExclusiveHistoryLock(ctx context.Context, fn func(root ports.RootHandle) error) error {
	enteredRoot := false
	err := h.fs.WithRoot(h.rootDir, func(root ports.RootHandle) error {
		enteredRoot = true
		return h.runExclusiveInRoot(ctx, root, func(r ports.RootHandle) error { return fn(r) })
	})
	if !enteredRoot && errors.Is(err, ports.ErrNotFound) {
		if eErr := h.fs.EnsureRoot(h.rootDir, sftpHistoryDirPerm); eErr != nil {
			return eErr
		}
		return h.fs.WithRoot(h.rootDir, func(root ports.RootHandle) error {
			return h.runExclusiveInRoot(ctx, root, func(r ports.RootHandle) error { return fn(r) })
		})
	}
	return err
}

//xops:syncclosure
//xops:borrowed
func (h *sftpHistoryStoreAdapter) runExclusiveInRoot(
	ctx context.Context,
	//xops:borrowed
	root ports.RootHandle,
	fn func(root ports.RootHandle) error,
) error {
	if parent, hasParent := h.fileDest.Parent(); hasParent {
		if mErr := root.MkdirAll(parent, sftpHistoryDirPerm); mErr != nil {
			return mErr
		}
	}
	return osfs.WithSidecarLock(ctx, root, h.fileDest, ports.LockExclusive, sftpHistoryFilePerm, func(ports.LockedFile) error {
		return fn(root)
	})
}

func atomicWriteHistoryPayload(
	//xops:borrowed
	root ports.RootHandle,
	dest pathalg.LocalRootedDest,
	payload []byte,
) error {
	return root.AtomicReplace(dest, sftpHistoryFilePerm, func(w io.Writer) error {
		n, wErr := w.Write(payload)
		if wErr == nil && n != len(payload) {
			return io.ErrShortWrite
		}
		return wErr
	})
}

func splitRawHistoryLines(raw []byte) []string {
	if len(raw) == 0 {
		return nil
	}
	parts := strings.Split(string(raw), "\n")
	out := make([]string, 0, len(parts))
	for _, line := range parts {
		clean := strings.TrimRight(line, "\r")
		if clean == "" {
			continue
		}
		out = append(out, clean)
	}
	return out
}

func formatHistoryPayload(lines []string) []byte {
	var buf bytes.Buffer
	for _, line := range lines {
		buf.WriteString(line)
		buf.WriteByte('\n')
	}
	return buf.Bytes()
}
