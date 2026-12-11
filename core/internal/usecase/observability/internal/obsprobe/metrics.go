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

type (
	DiskMetric struct {
		Mount       string  `json:"mount"`
		UsedBytes   uint64  `json:"used_bytes"`
		TotalBytes  uint64  `json:"total_bytes"`
		UsedPercent float64 `json:"used_percent"`
	}
	ProcessMetric struct {
		PID        int32   `json:"pid"`
		User       string  `json:"user"`
		CPUPercent float64 `json:"cpu_percent"`
		MemPercent float64 `json:"mem_percent"`
		Command    string  `json:"command"`
	}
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

func NewMetricsStreamWriter(nodeID string, clock ports.Clock, maxSamples, topN int, sortBy ProcessSortBy, onFrame func(HostMetricsFrame)) *MetricsStreamWriter {
	return &MetricsStreamWriter{nodeID: nodeID, clock: clock, maxSamples: maxSamples, topN: topN, sortBy: sortBy, onFrame: onFrame}
}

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
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0.0
	}
	return min(v, 100.0)
}
func clampUptime(sec float64) algebraic.Duration {
	if math.IsNaN(sec) || sec <= 0 {
		return algebraic.ZeroDuration()
	}
	return algebraic.FromStdDuration(time.Duration(min(sec, float64(maxUptimeSeconds)) * float64(time.Second)))
}
func buildHostMetricsFrame(nodeID string, sampledAt time.Time, s rawMetricsSample, cpuPct float64, topN int, sortBy ProcessSortBy) HostMetricsFrame {
	memPct := 0.0
	if s.MemTotal > 0 {
		memPct = clampPercent(float64(s.MemUsed) * 100.0 / float64(s.MemTotal))
	}
	procs := slices.Clone(s.Processes)
	slices.SortFunc(procs, func(a, b ProcessMetric) int {
		var c int
		if sortBy == ProcessSortMem {
			c = cmp.Compare(b.MemPercent, a.MemPercent)
		} else {
			c = cmp.Compare(b.CPUPercent, a.CPUPercent)
		}
		if c != 0 {
			return c
		}
		return cmp.Compare(a.PID, b.PID)
	})
	if len(procs) > topN {
		procs = procs[:topN]
	}
	return HostMetricsFrame{
		NodeID:     nodeID,
		SampledAt:  sampledAt,
		Hostname:   s.Hostname,
		CPUPercent: cpuPct,
		Load1:      s.Load1,
		Load5:      s.Load5,
		Load15:     s.Load15,
		MemUsed:    s.MemUsed,
		MemTotal:   s.MemTotal,
		MemPercent: memPct,
		Uptime:     clampUptime(s.UptimeSec),
		Disks:      slices.Clone(s.Disks),
		Processes:  procs,
	}
}
