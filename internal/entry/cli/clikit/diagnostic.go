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
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/cliflag"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

const (
	defaultDiagBuffer       = 256
	defaultDiagBackpressure = 5 * time.Millisecond
)

type DiagnosticFlags struct {
	Verbosity uint8
	Quiet     bool
}

func (f *DiagnosticFlags) AddVerbose() {
	f.Quiet = false
	if f.Verbosity < engine.DiagnosticLevelMax {
		f.Verbosity++
	}
}

func (f *DiagnosticFlags) ResetVerbose() {
	if f == nil {
		return
	}
	f.Verbosity = 0
}

func (f *DiagnosticFlags) SetQuiet() {
	f.Quiet = true
	f.Verbosity = 0
}

func (f *DiagnosticFlags) ClearQuiet() {
	if f == nil {
		return
	}
	f.Quiet = false
}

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

func (f DiagnosticFlags) ActiveLevel() uint8 {
	if f.Quiet || f.Verbosity == 0 {
		return 0
	}
	if f.Verbosity > engine.DiagnosticLevelMax {
		return engine.DiagnosticLevelMax
	}
	return f.Verbosity
}

type DiagnosticWriterConfig struct {
	Writer       io.Writer
	MaxLevel     uint8
	Buffer       int
	ShowTraceID  bool
	Backpressure algebraic.Option[algebraic.Duration]
	Style        termstyle.Styler
}

type diagQueueItem struct {
	rec   engine.DiagnosticEvent
	flush chan struct{}
}

//xops:opaque
//xops:failclosed
type DiagnosticWriter struct {
	dst          io.Writer
	maxLevel     uint8
	showTraceID  bool
	backpressure time.Duration
	style        termstyle.Styler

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
		style:        cfg.Style,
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
		_, _ = fmt.Fprintln(w.dst, w.style.Warn(fmt.Sprintf("debug: dropped %d diagnostic events", n)))
	}
}

func (w *DiagnosticWriter) writeRecord(rec engine.DiagnosticEvent) {
	_, _ = io.WriteString(w.dst, formatDiagnosticLine(rec, w.showTraceID, w.style))
}

func formatDiagnosticLine(rec engine.DiagnosticEvent, showTrace bool, st termstyle.Styler) string {
	var b strings.Builder
	b.WriteString(st.Debug(fmt.Sprintf("debug%d:", rec.Level())))
	if hostSeg := formatDiagnosticHost(st, rec.HostLabel()); hostSeg != "" {
		b.WriteByte(' ')
		b.WriteString(hostSeg)
	}
	if showTrace {
		if tid, ok := rec.TraceID().Get(); ok && tid.IsValid() {
			b.WriteByte(' ')
			b.WriteString(st.Debug("[trace=" + tid.String() + "]"))
		}
	}
	b.WriteByte(' ')
	b.WriteString(rec.Message())
	b.WriteByte('\n')
	return b.String()
}

func formatDiagnosticHost(st termstyle.Styler, host string) string {
	clean := strings.TrimSpace(security.StripTerminalEscapes(host, security.TerminalStripOptions{}))
	if clean == "" {
		return ""
	}
	return st.Paint(termstyle.RoleAccent, "["+clean+"]")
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

func (l *lockedWriter) Unwrap() io.Writer {
	if l == nil {
		return nil
	}
	return l.w
}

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
		Style:       r.StderrStyle(jsonOut),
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

//xops:syncclosure
func (r *Runtime) WithEngineDiagnostic(
	ctx context.Context,
	opts EngineInitOptions,
	diag DiagnosticFlags,
	failCode int,
	jsonOut bool,
	fn func(scopedRT *Runtime, clients EngineClients) int,
) int {
	opts.Quiet = diag.Quiet
	return r.WithDiagnosticSink(ctx, diag, failCode, jsonOut, func(scopedRT *Runtime, sink engine.DiagnosticSink) int {
		if sink != nil {
			opts.DiagnosticSink = sink
		}
		return scopedRT.WithEngine(ctx, opts, failCode, jsonOut, func(clients EngineClients) int {
			return fn(scopedRT, clients)
		})
	})
}
