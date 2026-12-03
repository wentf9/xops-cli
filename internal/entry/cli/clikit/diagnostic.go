package clikit

import (
	"context"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/cliflag"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const (
	defaultDiagBuffer       = 256
	defaultDiagBackpressure = 5 * time.Millisecond
)

// DiagnosticFlags 追踪命令行 `-v/--verbose` 与 `-q/--quiet` 标志的确定性末次覆写状态（ADR-019 C3 / ADR-022 R-M4）：
//   - `-q`/`--quiet` 将 Quiet 置为 true 且 Verbosity 归零，`--quiet=false` 经 ClearQuiet 取消静默；
//   - `-v`/`--verbose` 将 Quiet 置为 false 并递增 Verbosity（封顶 engine.DiagnosticLevelMax = 3），
//     `--verbose=false` 经 ResetVerbose 将 Verbosity 归零。
type DiagnosticFlags struct {
	Verbosity uint8
	Quiet     bool
}

// AddVerbose 累加一级诊断输出（上限 3）并取消早先的 `-q` 静默状态。
func (f *DiagnosticFlags) AddVerbose() {
	f.Quiet = false
	if f.Verbosity < engine.DiagnosticLevelMax {
		f.Verbosity++
	}
}

// ResetVerbose 将诊断详细级别归零（供 `--verbose=false` 单趟回放调用，不影响 Quiet 状态）。
func (f *DiagnosticFlags) ResetVerbose() {
	if f == nil {
		return
	}
	f.Verbosity = 0
}

// SetQuiet 启用静默模式并将早先的 `-v` 详细级别归零。
func (f *DiagnosticFlags) SetQuiet() {
	f.Quiet = true
	f.Verbosity = 0
}

// ClearQuiet 取消静默模式（供 `--quiet=false` 单趟回放调用，不影响既有 Verbosity 状态）。
func (f *DiagnosticFlags) ClearQuiet() {
	if f == nil {
		return
	}
	f.Quiet = false
}

// ApplyDiagOccurrence 按单个 cliflag.Occurrence 单趟回放 `-v/--verbose` 与 `-q/--quiet` 标志（R-M4）。
func ApplyDiagOccurrence(occ cliflag.Occurrence, dst *DiagnosticFlags) bool {
	if dst == nil {
		return false
	}
	switch occ.ID {
	case "verbose":
		if occ.BoolVal {
			dst.AddVerbose()
		} else {
			dst.ResetVerbose()
		}
		return true
	case "quiet":
		if occ.BoolVal {
			dst.SetQuiet()
		} else {
			dst.ClearQuiet()
		}
		return true
	default:
		return false
	}
}

// ApplyShortFlag 尝试消费 `-v` 或 `-q` 短标志；命中时更新状态并返回 true。
func (f *DiagnosticFlags) ApplyShortFlag(ch byte) bool {
	switch ch {
	case 'v':
		f.AddVerbose()
		return true
	case 'q':
		f.SetQuiet()
		return true
	default:
		return false
	}
}

// ActiveLevel 返回当前生效的诊断级别（0 表示关闭；1..3 对应 debug1/debug2/debug3）。
func (f DiagnosticFlags) ActiveLevel() uint8 {
	if f.Quiet || f.Verbosity == 0 {
		return 0
	}
	if f.Verbosity > engine.DiagnosticLevelMax {
		return engine.DiagnosticLevelMax
	}
	return f.Verbosity
}

// DiagnosticWriterConfig 描述有界可取消 CLI 诊断输出器的构造参数（ADR-019 C3）。
type DiagnosticWriterConfig struct {
	Writer       io.Writer                            // 必填：诊断输出目标（CLI 严格传 stderr，绝不污染 stdout/--json）
	MaxLevel     uint8                                // 诊断级别上限（1..3；<=0 表示关闭，>3 钳位至 3）
	Buffer       int                                  // 有界队列容量（<=0 默认 256）
	ShowTraceID  bool                                 // 为 true 时在存在 TraceID 的记录上附加 [trace=...] 前缀
	Backpressure algebraic.Option[algebraic.Duration] // 满队列退让上限（默认 5ms，防阻塞 stderr 卡死热路径）
}

type diagQueueItem struct {
	rec   engine.DiagnosticEvent
	flush chan struct{}
}

// DiagnosticWriter 是受 core/conc.Nursery 监督的有界可取消 CLI 诊断输出器（实现 engine.DiagnosticSink）：
//   - 正常速率下按序将 debug1:/debug2:/debug3: 记录写入 stderr（绝不写 stdout）；
//   - 满队列时在有限退让窗口或 ctx 取消后非阻塞丢弃并累计计数，并在恢复或 Close 排空时输出可见丢弃提示；
//   - Close() 通过 sync.Once 与读写锁消除并发 Emit 发送竞态，并确定性等待全部缓冲排空（0 goroutine 泄漏）。
//
//xops:opaque
//xops:failclosed
type DiagnosticWriter struct {
	dst          io.Writer
	maxLevel     uint8
	showTraceID  bool
	backpressure time.Duration

	mu        sync.RWMutex
	closed    bool
	ch        chan diagQueueItem
	closing   chan struct{}
	closeOnce sync.Once
	nursery   *conc.Nursery
	dropped   atomic.Uint64
	totalDrop atomic.Uint64
	valid     bool
}

var _ engine.DiagnosticSink = (*DiagnosticWriter)(nil)

// NewDiagnosticWriter 校验输出目标并启动受 Nursery 监督的消费者协程，返回并发安全的 DiagnosticWriter。
func NewDiagnosticWriter(ctx context.Context, cfg DiagnosticWriterConfig) (*DiagnosticWriter, error) {
	if ctx == nil {
		return nil, i18n.E(i18n.KeyCLINilContext)
	}
	if cfg.Writer == nil {
		return nil, i18n.EF(ErrInvalidConfig, i18n.KeyCLIDiagWriterInvalid)
	}
	maxLevel := cfg.MaxLevel
	if maxLevel > engine.DiagnosticLevelMax {
		maxLevel = engine.DiagnosticLevelMax
	}
	bufSize := cfg.Buffer
	if bufSize <= 0 {
		bufSize = defaultDiagBuffer
	}
	bp := defaultDiagBackpressure
	if d, ok := cfg.Backpressure.Get(); ok && d.IsPositive() {
		bp = d.Std()
	}
	n, err := conc.NewNursery(context.WithoutCancel(ctx))
	if err != nil {
		return nil, err
	}
	w := &DiagnosticWriter{
		dst:          cfg.Writer,
		maxLevel:     maxLevel,
		showTraceID:  cfg.ShowTraceID,
		backpressure: bp,
		ch:           make(chan diagQueueItem, bufSize),
		closing:      make(chan struct{}),
		nursery:      n,
		valid:        true,
	}
	if err := n.Go(func(context.Context) error {
		w.consumeLoop()
		return nil
	}); err != nil {
		_ = n.Close()
		return nil, err
	}
	return w, nil
}

// Emit 接收一条脱敏诊断记录；无效接收者、nil/已取消上下文、无效记录或超级别记录均安全静默忽略。
func (w *DiagnosticWriter) Emit(ctx context.Context, rec engine.DiagnosticEvent) {
	if w == nil || !w.valid || w.maxLevel == 0 || ctx == nil || ctx.Err() != nil || !rec.IsValid() || rec.Level() > w.maxLevel {
		return
	}
	item := diagQueueItem{rec: rec}
	w.mu.RLock()
	if w.closed {
		w.mu.RUnlock()
		return
	}
	select {
	case w.ch <- item:
		w.mu.RUnlock()
		return
	default:
	}
	timer := time.NewTimer(w.backpressure)
	defer timer.Stop()
	select {
	case w.ch <- item:
	case <-ctx.Done():
	case <-w.closing:
	case <-timer.C:
		w.dropped.Add(1)
		w.totalDrop.Add(1)
	}
	w.mu.RUnlock()
}

// Flush 向消费者发送同步屏障并等待此前已入队的诊断记录全部写入底层输出流（用于终态报错前保序）。
func (w *DiagnosticWriter) Flush(ctx context.Context) {
	if w == nil || !w.valid {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	done := make(chan struct{})
	w.mu.RLock()
	if w.closed {
		w.mu.RUnlock()
		return
	}
	select {
	case w.ch <- diagQueueItem{flush: done}:
		w.mu.RUnlock()
	case <-w.closing:
		w.mu.RUnlock()
		return
	case <-ctx.Done():
		w.mu.RUnlock()
		return
	}
	select {
	case <-done:
	case <-w.closing:
	case <-ctx.Done():
	}
}

// Close 幂等关闭诊断队列并确定性等待所有在途记录与丢弃计数提示排空至 stderr。
func (w *DiagnosticWriter) Close() error {
	if w == nil || !w.valid {
		return nil
	}
	var closeErr error
	w.closeOnce.Do(func() {
		close(w.closing)
		w.mu.Lock()
		w.closed = true
		close(w.ch)
		w.mu.Unlock()
		closeErr = w.nursery.Wait()
	})
	return closeErr
}

// DroppedCount 返回该诊断输出器生命周期内因队列满载退让而丢弃的事件总数。
func (w *DiagnosticWriter) DroppedCount() uint64 {
	if w == nil {
		return 0
	}
	return w.totalDrop.Load()
}

func (w *DiagnosticWriter) consumeLoop() {
	for item := range w.ch {
		if item.flush != nil {
			w.flushDropped()
			close(item.flush)
			continue
		}
		w.flushDropped()
		w.writeRecord(item.rec)
	}
	w.flushDropped()
}

func (w *DiagnosticWriter) flushDropped() {
	if n := w.dropped.Swap(0); n > 0 {
		_, _ = fmt.Fprintf(w.dst, "debug: dropped %d diagnostic events\n", n)
	}
}

func (w *DiagnosticWriter) writeRecord(rec engine.DiagnosticEvent) {
	_, _ = io.WriteString(w.dst, formatDiagnosticLine(rec, w.showTraceID))
}

func formatDiagnosticLine(rec engine.DiagnosticEvent, showTrace bool) string {
	var b strings.Builder
	_, _ = fmt.Fprintf(&b, "debug%d:", rec.Level())
	if host := strings.TrimSpace(rec.HostLabel()); host != "" {
		b.WriteString(" [")
		b.WriteString(host)
		b.WriteByte(']')
	}
	if showTrace {
		if tid, ok := rec.TraceID().Get(); ok && tid.IsValid() {
			b.WriteString(" [trace=")
			b.WriteString(tid.String())
			b.WriteByte(']')
		}
	}
	b.WriteByte(' ')
	b.WriteString(rec.Message())
	b.WriteByte('\n')
	return b.String()
}

type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func newLockedWriter(w io.Writer) *lockedWriter {
	return &lockedWriter{w: w}
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

// WithDiagnosticSink 在同步作用域内按 diag 开关装配有界 DiagnosticWriter（写向互斥保护的 stderr 副本）并调用 fn，
// 退出前确定性关闭与排空所有诊断事件，保证零 stdout/--json 污染、零数据竞态与零协程泄漏。
//
//xops:syncclosure
func (r *Runtime) WithDiagnosticSink(
	ctx context.Context,
	diag DiagnosticFlags,
	failCode int,
	jsonOut bool,
	fn func(scopedRT *Runtime, sink engine.DiagnosticSink) int,
) int {
	level := diag.ActiveLevel()
	if level == 0 {
		return fn(r, nil)
	}
	lw := newLockedWriter(r.Stderr)
	dw, err := NewDiagnosticWriter(ctx, DiagnosticWriterConfig{
		Writer:      lw,
		MaxLevel:    level,
		ShowTraceID: level >= engine.DiagnosticLevelMax,
	})
	if err != nil {
		return r.Fail(failCode, jsonOut, err)
	}
	scoped := *r
	scoped.Stderr = lw
	scoped.diagFlush = func() { dw.Flush(context.WithoutCancel(ctx)) }
	defer func() { _ = dw.Close() }()
	return fn(&scoped, dw)
}

// WithEngineDiagnostic 在同步作用域内自动按 diag（-v/-vv/-vvv/-q）装配 DiagnosticWriter 与核心 EngineHandle，
// 确保 Engine 运行期及关闭期的全部诊断记录均有序排空至 stderr 且不污染 stdout/--json。
//
//xops:syncclosure
func (r *Runtime) WithEngineDiagnostic(
	ctx context.Context,
	opts EngineInitOptions,
	diag DiagnosticFlags,
	failCode int,
	jsonOut bool,
	fn func(scopedRT *Runtime, runner SessionRunner) int,
) int {
	opts.Quiet = diag.Quiet
	return r.WithDiagnosticSink(ctx, diag, failCode, jsonOut, func(scopedRT *Runtime, sink engine.DiagnosticSink) int {
		if sink != nil {
			opts.DiagnosticSink = sink
		}
		return scopedRT.WithEngine(ctx, opts, failCode, jsonOut, func(runner SessionRunner) int {
			return fn(scopedRT, runner)
		})
	})
}
