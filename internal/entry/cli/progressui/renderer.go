package progressui

import (
	"io"
	"sync"
	"time"

	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

const (
	defaultMinInterval = 80 * time.Millisecond
	defaultLineWidth   = 80
	defaultBarWidth    = 24
	clearLineSeq       = "\r\x1b[K"
	clearTwoLinesSeq   = "\x1b[1A\r\x1b[J"
	lineBreakSeq       = "\r\n"
)

type Clock func() time.Time

type Config struct {
	Out             io.Writer
	IsTTY           bool
	TermDumb        bool
	Enabled         bool
	Quiet           bool
	JSON            bool
	Loc             *i18n.Localizer
	Clock           Clock
	Label           string
	Style           termstyle.Styler
	Width           int
	WidthFunc       func() int
	BarWidth        int
	MinInterval     time.Duration
	BindPromptPause func(onStart, onEnd func()) (unregister func())
}

type transferEntry struct {
	bytesTransferred     uint64
	totalBytes           uint64
	rateBytesPerSec      uint64
	stage                string
	done                 bool
	filePath             string
	nodeLabel            string
	fileBytesTransferred uint64
	fileTotalBytes       uint64
	filesCompleted       uint32
	filesTotal           uint32
	updateSeq            uint64
}

type Renderer struct {
	out         io.Writer
	active      bool
	clock       Clock
	label       string
	style       termstyle.Styler
	width       int
	widthFunc   func() int
	barWidth    int
	minInterval time.Duration

	mu           sync.Mutex
	items        map[string]transferEntry
	lastRenderAt time.Time
	hasRendered  bool
	renderedRows int
	dirty        bool
	pauseDepth   int
	closed       bool
	unbindPrompt func()
	frameSeq     uint64
	updateSeq    uint64
}

func New(cfg Config) *Renderer {
	active := cfg.Out != nil && cfg.IsTTY && !cfg.TermDumb && cfg.Enabled && !cfg.Quiet && !cfg.JSON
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
	r := &Renderer{
		out:         cfg.Out,
		active:      active,
		clock:       clk,
		label:       sanitizeText(cfg.Label),
		style:       cfg.Style,
		width:       width,
		widthFunc:   cfg.WidthFunc,
		barWidth:    barWidth,
		minInterval: interval,
		items:       make(map[string]transferEntry),
	}
	if active && cfg.BindPromptPause != nil {
		r.unbindPrompt = cfg.BindPromptPause(r.Pause, r.Resume)
	}
	return r
}

func (r *Renderer) Active() bool {
	return r != nil && r.active
}

func (r *Renderer) HandleEvent(ev events.Event) {
	r.handleEventWithNode(ev, "")
}

func (r *Renderer) handleEventWithNode(ev events.Event, nodeLabel string) {
	if !r.Active() || ev == nil {
		return
	}
	tp, ok := ev.(*events.TransferProgressEvent)
	if !ok {
		return
	}
	r.handleProgressWithNode(tp, nodeLabel)
}

func (r *Renderer) HandleProgress(ev *events.TransferProgressEvent) {
	r.handleProgressWithNode(ev, "")
}

func (r *Renderer) handleProgressWithNode(ev *events.TransferProgressEvent, nodeLabel string) {
	if !r.Active() || ev == nil || !ev.IsValid() {
		return
	}
	now := r.clock()
	key := ev.TransferID().String()
	done := isTerminalProgress(ev)
	cleanStage := sanitizeText(ev.Stage())
	cleanFile := sanitizeText(ev.FilePath())
	cleanNode := sanitizeText(nodeLabel)

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return
	}

	r.updateSeq++
	entry := mergeTransferEntry(r.items[key], ev, cleanStage, cleanFile, cleanNode, done, r.updateSeq)
	r.items[key] = entry
	r.dirty = true
	if r.pauseDepth == 0 && (!r.hasRendered || entry.done || now.Sub(r.lastRenderAt) >= r.minInterval) {
		r.renderLocked(now)
	}
}

func (r *Renderer) Pause() {
	if !r.Active() {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pauseDepth++
	if r.pauseDepth == 1 {
		r.clearRenderedLocked()
	}
}

func (r *Renderer) Resume() {
	if !r.Active() {
		return
	}
	now := r.clock()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.pauseDepth == 0 {
		return
	}
	r.pauseDepth--
	if r.pauseDepth == 0 && !r.closed && len(r.items) > 0 {
		r.renderLocked(now)
	}
}

func (r *Renderer) Flush() {
	if !r.Active() {
		return
	}
	now := r.clock()
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.closed && r.pauseDepth == 0 && r.dirty && len(r.items) > 0 {
		r.renderLocked(now)
	}
}

func (r *Renderer) Clear() {
	if !r.Active() {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.clearRenderedLocked()
}

func (r *Renderer) Close() {
	r.shutdown(false, true)
}

func (r *Renderer) Finish() {
	r.shutdown(true, false)
}

func (r *Renderer) shutdown(flushFinal, markClosed bool) {
	if !r.Active() {
		return
	}
	now := r.clock()
	r.mu.Lock()
	if flushFinal && !r.closed && r.pauseDepth == 0 && r.dirty && len(r.items) > 0 {
		r.renderLocked(now)
	}
	r.clearRenderedLocked()
	clear(r.items)
	r.dirty = false
	if markClosed {
		r.closed = true
	}
	unbind := r.unbindPrompt
	r.unbindPrompt = nil
	r.mu.Unlock()
	if unbind != nil {
		unbind()
	}
}

func (r *Renderer) clearRenderedLocked() {
	if !r.hasRendered || r.renderedRows <= 0 {
		return
	}
	if r.renderedRows > 1 {
		_, _ = io.WriteString(r.out, clearTwoLinesSeq)
	} else {
		_, _ = io.WriteString(r.out, clearLineSeq)
	}
	r.renderedRows = 0
	r.hasRendered = false
}

func isTerminalProgress(ev *events.TransferProgressEvent) bool {
	switch ev.Stage() {
	case "done", "completed", "committed", "failed":
		return true
	}
	if ev.FilesTotal() > 1 {
		return ev.FilesCompleted() >= ev.FilesTotal() &&
			(ev.TotalBytes() == 0 || ev.BytesTransferred() >= ev.TotalBytes())
	}
	if ev.TotalBytes() > 0 && ev.BytesTransferred() >= ev.TotalBytes() {
		return true
	}
	return ev.FilesTotal() == 1 && ev.FilesCompleted() >= 1 && ev.TotalBytes() == 0
}

func mergeTransferEntry(
	prev transferEntry,
	ev *events.TransferProgressEvent,
	stage, filePath, nodeLabel string,
	done bool,
	seq uint64,
) transferEntry {
	if nodeLabel == "" {
		nodeLabel = prev.nodeLabel
	}
	entry := transferEntry{
		bytesTransferred:     ev.BytesTransferred(),
		totalBytes:           ev.TotalBytes(),
		rateBytesPerSec:      ev.RateBytesPerSec(),
		stage:                stage,
		done:                 done,
		filePath:             filePath,
		nodeLabel:            nodeLabel,
		fileBytesTransferred: ev.FileBytesTransferred(),
		fileTotalBytes:       ev.FileTotalBytes(),
		filesCompleted:       ev.FilesCompleted(),
		filesTotal:           ev.FilesTotal(),
		updateSeq:            seq,
	}
	if prev.updateSeq == 0 {
		return entry
	}
	if entry.totalBytes == prev.totalBytes {
		entry.bytesTransferred = max(entry.bytesTransferred, prev.bytesTransferred)
	}
	if entry.filesTotal > 0 && entry.filesTotal == prev.filesTotal {
		entry.filesCompleted = max(entry.filesCompleted, prev.filesCompleted)
	}
	if entry.filePath != "" && entry.filePath == prev.filePath && entry.fileTotalBytes == prev.fileTotalBytes {
		entry.fileBytesTransferred = max(entry.fileBytesTransferred, prev.fileBytesTransferred)
	}
	if prev.done && entry.totalBytes == prev.totalBytes && entry.filesTotal == prev.filesTotal {
		entry.done = true
	}
	if entry.rateBytesPerSec == 0 && ev.BytesTransferred() < prev.bytesTransferred {
		entry.rateBytesPerSec = prev.rateBytesPerSec
	}
	return entry
}

func (r *Renderer) effectiveCols() int {
	if r.widthFunc != nil {
		if cols := r.widthFunc(); cols > 0 {
			return cols
		}
	}
	if r.width > 0 {
		return r.width
	}
	return defaultLineWidth
}

func (r *Renderer) renderLocked(now time.Time) {
	snap := r.aggregateLocked()
	maxCols := max(r.effectiveCols()-1, 1)
	prefix := clearLineSeq
	if r.renderedRows > 1 {
		prefix = clearTwoLinesSeq
	}
	displayLabel := composeDisplayLabel(r.label, snap.activeNodeLabel)
	if snap.isDualLine() {
		line1, line2 := formatDualProgressLines(displayLabel, snap, maxCols, r.barWidth, r.frameSeq, r.style)
		_, _ = io.WriteString(r.out, prefix+line1+lineBreakSeq+line2)
		r.renderedRows = 2
	} else {
		line := formatProgressLine(displayLabel, snap, maxCols, r.barWidth, r.frameSeq, r.style)
		_, _ = io.WriteString(r.out, prefix+line)
		r.renderedRows = 1
	}
	r.lastRenderAt = now
	r.hasRendered = true
	r.dirty = false
	r.frameSeq++
}

func composeDisplayLabel(baseLabel, nodeLabel string) string {
	if nodeLabel == "" {
		return baseLabel
	}
	if baseLabel == "" {
		return "[" + nodeLabel + "]"
	}
	return "[" + nodeLabel + "] " + baseLabel
}

type progressSnapshot struct {
	bytesTransferred     uint64
	totalBytes           uint64
	rateBytesPerSec      uint64
	unknownTotal         bool
	itemCount            int
	doneCount            int
	filePath             string
	activeNodeLabel      string
	fileBytesTransferred uint64
	fileTotalBytes       uint64
	filesCompleted       uint32
	filesTotal           uint32
}

func (s progressSnapshot) isDualLine() bool {
	return s.filesTotal > 1 && s.filePath != ""
}

func (r *Renderer) aggregateLocked() progressSnapshot {
	var snap progressSnapshot
	snap.itemCount = len(r.items)
	var latestAny, latestActive transferEntry
	for _, it := range r.items {
		snap.bytesTransferred += it.bytesTransferred
		snap.totalBytes += it.totalBytes
		snap.filesCompleted += it.filesCompleted
		snap.filesTotal += it.filesTotal
		if it.totalBytes == 0 {
			snap.unknownTotal = true
		}
		if it.done {
			snap.doneCount++
		} else {
			snap.rateBytesPerSec += it.rateBytesPerSec
			latestActive = newerEntry(latestActive, it)
		}
		latestAny = newerEntry(latestAny, it)
	}
	if snap.rateBytesPerSec == 0 {
		snap.rateBytesPerSec = sumAllRates(r.items)
	}
	chosen := pickDisplayEntry(latestActive, latestAny)
	snap.filePath = chosen.filePath
	snap.activeNodeLabel = chosen.nodeLabel
	snap.fileBytesTransferred = chosen.fileBytesTransferred
	snap.fileTotalBytes = chosen.fileTotalBytes
	return snap
}

func newerEntry(cur, cand transferEntry) transferEntry {
	if cand.updateSeq > cur.updateSeq {
		return cand
	}
	return cur
}

func pickDisplayEntry(latestActive, latestAny transferEntry) transferEntry {
	if latestActive.updateSeq > 0 {
		return latestActive
	}
	return latestAny
}

func sumAllRates(items map[string]transferEntry) uint64 {
	var total uint64
	for _, it := range items {
		total += it.rateBytesPerSec
	}
	return total
}
