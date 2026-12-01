package cmdwire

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
)

const (
	defaultSFTPHistoryMaxLines             = 500
	defaultSFTPHistoryMaxBytes int64       = 256 * 1024
	sftpHistoryDirPerm         fs.FileMode = 0o700
	sftpHistoryFilePerm        fs.FileMode = 0o600
)

// SFTPRawTermHandle 为单次 SFTP Shell 交互行编辑提供作用域内裸终端读写与窗口尺寸查询（供 P4 sftpshell 直接适配）。
type SFTPRawTermHandle interface {
	io.Reader
	io.Writer
	Size() (cols, rows int, ok bool)
	ResizeEvents() <-chan struct{}
}

// SFTPRawTerminalAdapter 包装 ports.TerminalPort 与其底层输入/输出流，为 SFTP Shell 提供单行作用域裸终端适配器；
// 零值失败关闭（IsTTY 返回 false，WithRaw 返回 ErrInvalidArgument）。
//
//xops:opaque
//xops:failclosed
type SFTPRawTerminalAdapter struct {
	term  ports.TerminalPort
	in    io.Reader
	out   io.Writer
	valid bool
}

// NewSFTPRawTerminalAdapter 构造绑定 ports.TerminalPort 与底层流的 SFTP 裸终端适配器；任一必填依赖为 nil 时保持未初始化失败关闭态。
func NewSFTPRawTerminalAdapter(term ports.TerminalPort, in io.Reader, out io.Writer) *SFTPRawTerminalAdapter {
	if term == nil || in == nil || out == nil {
		return &SFTPRawTerminalAdapter{}
	}
	return &SFTPRawTerminalAdapter{term: term, in: in, out: out, valid: true}
}

// IsTTY 报告底层终端是否处于交互式 TTY 状态；零值实例失败关闭返回 false。
func (a *SFTPRawTerminalAdapter) IsTTY() bool {
	return a != nil && a.valid && a.term != nil && a.term.IsInteractive()
}

// WithRaw 在同步作用域内进入原始终端模式并借出带失效哨兵的 SFTPRawTermHandle，回调退出前确定性收敛缩放转发协程并恢复终端模式。
//
//xops:syncclosure
//xops:borrowed
func (a *SFTPRawTerminalAdapter) WithRaw(ctx context.Context, fn func(term SFTPRawTermHandle) error) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if fn == nil {
		return ports.ErrNilCallback
	}
	if a == nil || !a.valid || a.term == nil {
		return ports.ErrInvalidArgument
	}
	return a.term.WithRawTerminal(ctx, func(raw ports.TerminalHandle) error {
		// 先提取 resize 通道再启动 Nursery 后台转发，避免借用句柄 raw 逃逸进并发闭包或结构体字段（linearlease）。
		srcResize := raw.ResizeEvents()
		if srcResize == nil {
			h := newActiveSFTPRawTermHandle(a.in, a.out, a.term, nil)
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
			h := newActiveSFTPRawTermHandle(a.in, a.out, a.term, notifyCh)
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
	sz, err := term.Size()
	if err != nil || !sz.IsValid() {
		return rawTermSizeSnapshot{}
	}
	return rawTermSizeSnapshot{cols: int(sz.Cols()), rows: int(sz.Rows()), ok: true}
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

func (h *sftpRawTermHandleAdapter) Read(p []byte) (int, error) {
	if h == nil || !h.active.Load() {
		return 0, ports.ErrHandleExpired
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

// SFTPHistoryStoreAdapter 基于 ports.ScopedRootFS + 旁路锁 + 0600 AtomicReplace 为 SFTP Shell 提供持久化历史存储。
//
//xops:opaque
//xops:failclosed
type SFTPHistoryStoreAdapter struct {
	fs       ports.ScopedRootFS
	rootDir  pathalg.LocalDir
	fileDest pathalg.LocalRootedDest
	maxLines int
	limits   ports.ReadLimits
	valid    bool
}

// NewSFTPHistoryStoreAdapter 校验沙箱 FS、根目录与相对文件名并构造 SFTP 历史持久化适配器（maxLines<=0 默认 500）。
func NewSFTPHistoryStoreAdapter(
	fsPort ports.ScopedRootFS,
	rootDir pathalg.LocalDir,
	fileDest pathalg.LocalRootedDest,
	maxLines int,
) (*SFTPHistoryStoreAdapter, error) {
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
	return &SFTPHistoryStoreAdapter{
		fs:       fsPort,
		rootDir:  rootDir,
		fileDest: fileDest,
		maxLines: maxLines,
		limits:   limits,
		valid:    true,
	}, nil
}

// Load 在旁路共享锁保护下只读加载历史命令行；若目录或文件尚不存在则零副作用返回 (nil, nil)。
func (h *SFTPHistoryStoreAdapter) Load(ctx context.Context) ([]string, error) {
	if ctx == nil {
		return nil, ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if h == nil || !h.valid {
		return nil, ports.ErrInvalidArgument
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
	return decodeHistoryLines(raw, h.maxLines), nil
}

// Save 在旁路独占锁保护下以 0600 AtomicReplace 原子持久化最新不超过 maxLines 条历史记录（去除内嵌 CR/LF）。
// 优先直接打开已有根目录，仅当根目录不存在（ports.ErrNotFound）时才调用 EnsureRoot，避免改动既有 $HOME 目录权限或 ACL。
func (h *SFTPHistoryStoreAdapter) Save(ctx context.Context, lines []string) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if h == nil || !h.valid {
		return ports.ErrInvalidArgument
	}
	payload := encodeHistoryLines(lines, h.maxLines)
	err := h.fs.WithRoot(h.rootDir, func(root ports.RootHandle) error {
		return h.saveHistoryInRoot(ctx, root, payload)
	})
	if errors.Is(err, ports.ErrNotFound) {
		if eErr := h.fs.EnsureRoot(h.rootDir, sftpHistoryDirPerm); eErr != nil {
			return eErr
		}
		return h.fs.WithRoot(h.rootDir, func(root ports.RootHandle) error {
			return h.saveHistoryInRoot(ctx, root, payload)
		})
	}
	return err
}

func (h *SFTPHistoryStoreAdapter) saveHistoryInRoot(
	ctx context.Context,
	//xops:borrowed
	root ports.RootHandle,
	payload []byte,
) error {
	if parent, hasParent := h.fileDest.Parent(); hasParent {
		if mErr := root.MkdirAll(parent, sftpHistoryDirPerm); mErr != nil {
			return mErr
		}
	}
	return osfs.WithSidecarLock(ctx, root, h.fileDest, ports.LockExclusive, sftpHistoryFilePerm, func(ports.LockedFile) error {
		return root.AtomicReplace(h.fileDest, sftpHistoryFilePerm, func(w io.Writer) error {
			n, wErr := w.Write(payload)
			if wErr == nil && n != len(payload) {
				return io.ErrShortWrite
			}
			return wErr
		})
	})
}

func decodeHistoryLines(raw []byte, maxLines int) []string {
	if len(raw) == 0 {
		return nil
	}
	parts := strings.Split(string(raw), "\n")
	out := make([]string, 0, min(len(parts), maxLines))
	for _, line := range parts {
		clean := strings.TrimRight(line, "\r")
		if clean == "" {
			continue
		}
		out = append(out, clean)
	}
	if len(out) > maxLines {
		out = out[len(out)-maxLines:]
	}
	return out
}

func encodeHistoryLines(lines []string, maxLines int) []byte {
	filtered := make([]string, 0, min(len(lines), maxLines))
	for _, line := range lines {
		clean := strings.ReplaceAll(strings.ReplaceAll(line, "\r", ""), "\n", "")
		if strings.TrimSpace(clean) == "" {
			continue
		}
		filtered = append(filtered, clean)
	}
	if len(filtered) > maxLines {
		filtered = filtered[len(filtered)-maxLines:]
	}
	var buf bytes.Buffer
	for _, line := range filtered {
		buf.WriteString(line)
		buf.WriteByte('\n')
	}
	return buf.Bytes()
}
