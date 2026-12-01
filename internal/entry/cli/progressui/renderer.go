package progressui

import (
	"context"
	"io"
	"sync"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const (
	defaultMinInterval = 80 * time.Millisecond
	defaultLineWidth   = 80
	defaultBarWidth    = 24
	clearLineSeq       = "\r\x1b[K"
)

// Clock 提供可注入的时间源函数，便于单元测试以确定性虚拟时钟验证 80ms 节流刷新。
type Clock func() time.Time

// Config 定义纯 Go ANSI 进度条渲染器的初始化参数；Out 必须为 stderr（绝不传入 stdout）。
type Config struct {
	Out         io.Writer       // 仅写 stderr；nil 时静默 no-op
	IsTTY       bool            // stderr 是否为交互终端；false 时静默 no-op
	Enabled     bool            // 是否启用进度条（!noProgress）；false 时静默 no-op
	Quiet       bool            // -q/--quiet；true 时静默 no-op
	JSON        bool            // --json；true 时静默 no-op
	Loc         *i18n.Localizer // 可选本地化器（预留扩展）
	Clock       Clock           // 可选时间源；nil 时回退 time.Now
	Label       string          // 可选固定标签前缀（如目标主机或路径）
	Width       int             // 最大行宽列数（<=0 默认 80）
	BarWidth    int             // 进度条主体字符宽（<=0 默认 24）
	MinInterval time.Duration   // 最小渲染节流间隔（<=0 默认 80ms）
}

type transferEntry struct {
	bytesTransferred uint64
	totalBytes       uint64
	rateBytesPerSec  uint64
	stage            string
	done             bool
}

// Renderer 订阅 events.TransferProgressEvent 并在 stderr 上节流渲染单行 ANSI 进度条。
// 所有公开方法均并发安全，适用于单机传输与多节点批量传输聚合渲染。
type Renderer struct {
	out         io.Writer
	active      bool
	clock       Clock
	label       string
	width       int
	barWidth    int
	minInterval time.Duration

	mu           sync.Mutex
	items        map[string]transferEntry
	lastRenderAt time.Time
	hasRendered  bool
	dirty        bool
	frameSeq     uint64
}

// New 依据配置构造不可变运行态参数的进度条渲染器；非 TTY、Quiet、JSON、未启用或 Out 为 nil 时进入静默 no-op 态。
func New(cfg Config) *Renderer {
	active := cfg.Out != nil && cfg.IsTTY && cfg.Enabled && !cfg.Quiet && !cfg.JSON
	clk := cfg.Clock
	if clk == nil {
		clk = time.Now
	}
	width := cfg.Width
	if width <= 0 {
		width = defaultLineWidth
	}
	barWidth := cfg.BarWidth
	if barWidth <= 0 {
		barWidth = defaultBarWidth
	}
	interval := cfg.MinInterval
	if interval <= 0 {
		interval = defaultMinInterval
	}
	return &Renderer{
		out:         cfg.Out,
		active:      active,
		clock:       clk,
		label:       sanitizeText(cfg.Label),
		width:       width,
		barWidth:    barWidth,
		minInterval: interval,
		items:       make(map[string]transferEntry),
	}
}

// Active 报告当前渲染器是否处于实际输出态（仅当 stderr 为 TTY 且未启用 Quiet/JSON/禁用时返回 true）。
func (r *Renderer) Active() bool {
	return r != nil && r.active
}

// HandleEvent 消费任意核心事件；仅对合法的 *events.TransferProgressEvent 执行状态更新与节流渲染。
func (r *Renderer) HandleEvent(ev events.Event) {
	if !r.Active() || ev == nil {
		return
	}
	tp, ok := ev.(*events.TransferProgressEvent)
	if !ok {
		return
	}
	r.HandleProgress(tp)
}

// HandleProgress 消费单条传输进度事件并按 80ms 最小节流间隔渲染；首帧与完成帧强制立即输出。
func (r *Renderer) HandleProgress(ev *events.TransferProgressEvent) {
	if !r.Active() || ev == nil || !ev.IsValid() {
		return
	}
	now := r.clock()
	key := ev.TransferID().String()
	done := isTerminalProgress(ev)

	r.mu.Lock()
	defer r.mu.Unlock()

	r.items[key] = transferEntry{
		bytesTransferred: ev.BytesTransferred(),
		totalBytes:       ev.TotalBytes(),
		rateBytesPerSec:  ev.RateBytesPerSec(),
		stage:            sanitizeText(ev.Stage()),
		done:             done,
	}
	r.dirty = true
	if !r.hasRendered || done || now.Sub(r.lastRenderAt) >= r.minInterval {
		r.renderLocked(now)
	}
}

// Flush 若存在尚未渲染的最新进度快照则立即输出末帧，确保 100% 或完成态不被节流吞掉。
func (r *Renderer) Flush() {
	if !r.Active() {
		return
	}
	now := r.clock()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.dirty && len(r.items) > 0 {
		r.renderLocked(now)
	}
}

// Clear 若此前向 stderr 写入过进度帧，则输出 \r\x1b[K 清空当前行避免污染后续输出。
func (r *Renderer) Clear() {
	if !r.Active() {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.hasRendered {
		return
	}
	_, _ = io.WriteString(r.out, clearLineSeq)
}

// Finish 先强制刷新未落盘末帧（保证最终 100%/完成态可见），再输出 \r\x1b[K 干净清行退场。
func (r *Renderer) Finish() {
	if !r.Active() {
		return
	}
	now := r.clock()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.dirty && len(r.items) > 0 {
		r.renderLocked(now)
	}
	if r.hasRendered {
		_, _ = io.WriteString(r.out, clearLineSeq)
	}
}

// DrainStream 在当前协程内同步排空单个 OperationStream 直至确定性 EOF 或上下文取消（不自动调用 Finish）。
func (r *Renderer) DrainStream(ctx context.Context, stream *events.OperationStream) error {
	if stream == nil {
		return nil
	}
	for {
		ev, ok, err := stream.Next(ctx)
		if err != nil {
			return err
		}
		if !ok {
			return nil
		}
		r.HandleEvent(ev)
	}
}

// AttachStream 同步排空单个 OperationStream 并在退出前保证调用 Finish 输出末帧并清行。
func (r *Renderer) AttachStream(ctx context.Context, stream *events.OperationStream) error {
	defer r.Finish()
	return r.DrainStream(ctx, stream)
}

// RunWithStream 在 core/conc.RunWait 托管下并行驱动进度流消费与业务回调 fn：
// fn 返回后自动关闭 stream 促使消费协程排空全部残留进度快照并确定性退出，最终调用 Finish 清行退场（0 goroutine 泄漏）。
//
//xops:syncclosure
func (r *Renderer) RunWithStream(ctx context.Context, stream *events.OperationStream, fn func(context.Context) error) error {
	if stream == nil {
		return fn(ctx)
	}
	return r.RunWithStreams(ctx, []*events.OperationStream{stream}, fn)
}

// RunWithStreams 在 core/conc.RunWait 托管下并行排空多条 OperationStream（用于批量 SCP 多节点聚合进度条）并执行 fn；
// fn 返回后确定性关闭所有流、等待全部消费协程排空并调用 Finish 退场。
//
//xops:syncclosure
func (r *Renderer) RunWithStreams(ctx context.Context, streams []*events.OperationStream, fn func(context.Context) error) error {
	if !r.Active() || len(streams) == 0 {
		return fn(ctx)
	}
	var fnErr error
	drainCtx := context.WithoutCancel(ctx)
	waitErr := conc.RunWait(drainCtx, func(_ context.Context, n *conc.Nursery) error {
		for _, s := range streams {
			if s == nil {
				continue
			}
			st := s
			if err := n.Go(func(c context.Context) error {
				_ = r.DrainStream(c, st)
				return nil
			}); err != nil {
				return err
			}
		}
		defer closeStreams(streams)
		fnErr = fn(ctx)
		return nil
	})
	r.Finish()
	if fnErr != nil {
		return fnErr
	}
	return waitErr
}

func closeStreams(streams []*events.OperationStream) {
	for _, s := range streams {
		if s != nil {
			s.Close()
		}
	}
}

func isTerminalProgress(ev *events.TransferProgressEvent) bool {
	if ev.TotalBytes() > 0 && ev.BytesTransferred() >= ev.TotalBytes() {
		return true
	}
	switch ev.Stage() {
	case "done", "completed", "committed", "failed":
		return true
	default:
		return false
	}
}

func (r *Renderer) renderLocked(now time.Time) {
	snap := r.aggregateLocked()
	line := formatProgressLine(r.label, snap, r.width, r.barWidth, r.frameSeq)
	_, _ = io.WriteString(r.out, clearLineSeq+line)
	r.lastRenderAt = now
	r.hasRendered = true
	r.dirty = false
	r.frameSeq++
}

type progressSnapshot struct {
	bytesTransferred uint64
	totalBytes       uint64
	rateBytesPerSec  uint64
	unknownTotal     bool
	itemCount        int
	doneCount        int
}

func (r *Renderer) aggregateLocked() progressSnapshot {
	var snap progressSnapshot
	snap.itemCount = len(r.items)
	for _, it := range r.items {
		snap.bytesTransferred += it.bytesTransferred
		snap.totalBytes += it.totalBytes
		if it.totalBytes == 0 {
			snap.unknownTotal = true
		}
		if !it.done {
			snap.rateBytesPerSec += it.rateBytesPerSec
		} else {
			snap.doneCount++
		}
	}
	if snap.rateBytesPerSec == 0 {
		for _, it := range r.items {
			snap.rateBytesPerSec += it.rateBytesPerSec
		}
	}
	return snap
}
