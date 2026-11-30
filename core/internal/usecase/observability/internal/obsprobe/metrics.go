package obsprobe

import (
	"bytes"
	"cmp"
	jsonv2 "encoding/json/v2"
	"math"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/ports"
)

// DiskMetric、ProcessMetric 与 HostMetricsFrame 是远端主机指标采样的纯数据 DTO（零裸 time.Duration）。
type (
	// DiskMetric 单个挂载点磁盘用量。
	DiskMetric struct {
		Mount       string  `json:"mount"`
		UsedBytes   uint64  `json:"used_bytes"`
		TotalBytes  uint64  `json:"total_bytes"`
		UsedPercent float64 `json:"used_percent"`
	}
	// ProcessMetric 单个进程资源占用快照。
	ProcessMetric struct {
		PID        int32   `json:"pid"`
		User       string  `json:"user"`
		CPUPercent float64 `json:"cpu_percent"`
		MemPercent float64 `json:"mem_percent"`
		Command    string  `json:"command"`
	}
	// HostMetricsFrame 单帧主机指标采样（盖本地采样时钟）。
	HostMetricsFrame struct {
		NodeID     string             `json:"node_id"`
		SampledAt  time.Time          `json:"sampled_at"`
		Hostname   string             `json:"hostname,omitzero"`
		CPUPercent float64            `json:"cpu_percent"`
		Load1      float64            `json:"load_1"`
		Load5      float64            `json:"load_5"`
		Load15     float64            `json:"load_15"`
		MemUsed    uint64             `json:"mem_used_bytes"`
		MemTotal   uint64             `json:"mem_total_bytes"`
		MemPercent float64            `json:"mem_percent"`
		Uptime     algebraic.Duration `json:"uptime"`
		Disks      []DiskMetric       `json:"disks,omitzero"`
		Processes  []ProcessMetric    `json:"processes,omitzero"`
	}
)

type rawMetricsSample struct {
	Hostname  string          `json:"hostname"`
	CPUTotal  uint64          `json:"cpu_total"`
	CPUIdle   uint64          `json:"cpu_idle"`
	CPUPct    float64         `json:"cpu_percent"`
	Load1     float64         `json:"load_1"`
	Load5     float64         `json:"load_5"`
	Load15    float64         `json:"load_15"`
	MemUsed   uint64          `json:"mem_used_bytes"`
	MemTotal  uint64          `json:"mem_total_bytes"`
	UptimeSec float64         `json:"uptime_sec"`
	Disks     []DiskMetric    `json:"disks"`
	Processes []ProcessMetric `json:"processes"`
}

// MetricsStreamWriter 实现有界单行缓冲的实时 NDJSON 流解析器：
// 每抵达一行立即盖采样时间戳、计算 CPU 增量并回调 onFrame（父包在其中依序发射 OperationStream 事件与用户 OnFrame），
// 超长单行安全丢弃防 OOM。
type MetricsStreamWriter struct {
	nodeID              string
	clock               ports.Clock
	maxSamples, topN    int
	sortBy              ProcessSortBy
	onFrame             func(HostMetricsFrame)
	mu                  sync.Mutex
	lineBuf             []byte
	prevTotal, prevIdl  uint64
	discarding, hasPrev bool
	frames              []HostMetricsFrame
}

// NewMetricsStreamWriter 构造指标流解析器；onFrame 可为 nil，于解析锁外同步回调。
func NewMetricsStreamWriter(nodeID string, clock ports.Clock, maxSamples, topN int, sortBy ProcessSortBy, onFrame func(HostMetricsFrame)) *MetricsStreamWriter {
	return &MetricsStreamWriter{nodeID: nodeID, clock: clock, maxSamples: maxSamples, topN: topN, sortBy: sortBy, onFrame: onFrame}
}

// Write 实现 io.Writer：按换行切分并逐行解析，恒返回 len(p) 与 nil。
func (w *MetricsStreamWriter) Write(p []byte) (int, error) {
	for rest := p; len(rest) > 0; {
		if nl := bytes.IndexByte(rest, '\n'); nl < 0 {
			w.takeLine(rest, false)
			break
		} else {
			if line, ok := w.takeLine(rest[:nl], true); ok {
				w.handleLine(line)
			}
			rest = rest[nl+1:]
		}
	}
	return len(p), nil
}
func (w *MetricsStreamWriter) takeLine(chunk []byte, eol bool) (string, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.discarding {
		if eol {
			w.discarding = false
		}
		return "", false
	}
	if len(w.lineBuf)+len(chunk) > maxMetricsLineBytes {
		w.lineBuf = w.lineBuf[:0]
		w.discarding = !eol
		return "", false
	}
	w.lineBuf = append(w.lineBuf, chunk...)
	if !eol {
		return "", false
	}
	line := strings.TrimSpace(string(w.lineBuf))
	w.lineBuf = w.lineBuf[:0]
	return line, line != "" && line[0] == '{'
}

// Flush 解析缓冲区中尚未以换行结尾的最后一行。
func (w *MetricsStreamWriter) Flush() {
	if line, ok := w.takeLine(nil, true); ok {
		w.handleLine(line)
	}
}

func (w *MetricsStreamWriter) handleLine(line string) {
	var sample rawMetricsSample
	if jsonv2.Unmarshal([]byte(line), &sample) != nil {
		return
	}
	sampledAt := w.clock.Now().UTC().Round(0)
	w.mu.Lock()
	cpuPct := computeCPUPercent(sample, w.prevTotal, w.prevIdl, w.hasPrev)
	if sample.CPUTotal > 0 {
		w.prevTotal, w.prevIdl, w.hasPrev = sample.CPUTotal, sample.CPUIdle, true
	}
	frame := buildHostMetricsFrame(w.nodeID, sampledAt, sample, cpuPct, w.topN, w.sortBy)
	if len(w.frames) < w.maxSamples {
		w.frames = append(w.frames, frame)
	}
	w.mu.Unlock()
	if w.onFrame != nil {
		w.onFrame(frame)
	}
}

// Snapshot 返回已保留帧（至多 maxSamples）的独立副本。
func (w *MetricsStreamWriter) Snapshot() []HostMetricsFrame {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.frames)
}

func computeCPUPercent(s rawMetricsSample, prevTotal, prevIdle uint64, hasPrev bool) float64 {
	if hasPrev && s.CPUTotal > prevTotal && s.CPUIdle >= prevIdle {
		dt, di := float64(s.CPUTotal-prevTotal), float64(s.CPUIdle-prevIdle)
		return clampPercent((dt - di) * 100.0 / dt)
	}
	return clampPercent(s.CPUPct)
}
func clampPercent(v float64) float64 {
	return pickIf(math.IsNaN(v) || math.IsInf(v, 0) || v < 0, 0.0, min(v, 100.0))
}
func clampUptime(sec float64) algebraic.Duration {
	if math.IsNaN(sec) || sec <= 0 {
		return algebraic.ZeroDuration()
	}
	return algebraic.FromStdDuration(time.Duration(min(sec, float64(maxUptimeSeconds)) * float64(time.Second)))
}
func buildHostMetricsFrame(nodeID string, sampledAt time.Time, s rawMetricsSample, cpuPct float64, topN int, sortBy ProcessSortBy) HostMetricsFrame {
	memPct := pickIf(s.MemTotal > 0, clampPercent(float64(s.MemUsed)*100.0/float64(max(s.MemTotal, 1))), 0.0)
	procs := slices.Clone(s.Processes)
	slices.SortFunc(procs, func(a, b ProcessMetric) int {
		if c := pickIf(sortBy == ProcessSortMem, cmp.Compare(b.MemPercent, a.MemPercent), cmp.Compare(b.CPUPercent, a.CPUPercent)); c != 0 {
			return c
		}
		return cmp.Compare(a.PID, b.PID)
	})
	if len(procs) > topN {
		procs = procs[:topN]
	}
	return HostMetricsFrame{NodeID: nodeID, SampledAt: sampledAt, Hostname: s.Hostname, CPUPercent: cpuPct, Load1: s.Load1, Load5: s.Load5, Load15: s.Load15, MemUsed: s.MemUsed, MemTotal: s.MemTotal, MemPercent: memPct, Uptime: clampUptime(s.UptimeSec), Disks: slices.Clone(s.Disks), Processes: procs}
}
