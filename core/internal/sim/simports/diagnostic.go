package simports

import (
	"context"
	"slices"
	"sync/atomic"

	"github.com/wentf9/xops-cli/core/ports"
)

// DiagnosticSink 实现 ports.DiagnosticSink 的纯内存确定性诊断接收仿真器（ADR-019 C3），
// 支持级别过滤、有界容量丢弃计数与记录快照观测；零值恒安全静默忽略。
//
//xops:opaque
//xops:failclosed
type DiagnosticSink struct {
	simBase
	maxLevel   uint8
	maxRecords int
	records    []ports.DiagnosticRecord
	dropped    atomic.Uint64
}

// NewDiagnosticSink 创建默认接收全部 1..3 级有效诊断记录的纯内存仿真接收器。
func NewDiagnosticSink() *DiagnosticSink {
	return &DiagnosticSink{
		simBase:  newSimBase(),
		maxLevel: ports.DiagnosticLevelMax,
	}
}

// SetMaxLevel 设置接收的最大诊断级别（1..3，越界输入静默忽略）。
func (s *DiagnosticSink) SetMaxLevel(level uint8) {
	if level < ports.DiagnosticLevelMin || level > ports.DiagnosticLevelMax {
		return
	}
	s.withLock(func() { s.maxLevel = level })
}

// SetMaxRecords 设置最大缓冲记录条数（<= 0 表示无上限；超限时新记录丢弃并累加 Dropped）。
func (s *DiagnosticSink) SetMaxRecords(limit int) {
	s.withLock(func() { s.maxRecords = max(limit, 0) })
}

// Emit 接收单条脱敏诊断记录；未初始化接收器、nil/已取消 ctx、零值/无效 rec 或超级别记录均安全静默忽略。
func (s *DiagnosticSink) Emit(ctx context.Context, rec ports.DiagnosticRecord) {
	if !s.ok() || ctx == nil || ctx.Err() != nil || !rec.IsValid() {
		return
	}
	s.withLock(func() {
		if rec.Level() > s.maxLevel {
			return
		}
		if s.maxRecords > 0 && len(s.records) >= s.maxRecords {
			s.dropped.Add(1)
			return
		}
		s.records = append(s.records, rec)
	})
}

// Records 返回当前已记录的诊断快照防御性副本。
func (s *DiagnosticSink) Records() []ports.DiagnosticRecord {
	return withLockRet(&s.simBase, nil, func() []ports.DiagnosticRecord { return slices.Clone(s.records) })
}

// Count 返回当前缓冲中的诊断记录数量。
func (s *DiagnosticSink) Count() int {
	return withLockRet(&s.simBase, 0, func() int { return len(s.records) })
}

// Dropped 返回因有界缓冲满载而丢弃的诊断记录总数。
func (s *DiagnosticSink) Dropped() uint64 {
	if !s.ok() {
		return 0
	}
	return s.dropped.Load()
}

// Reset 清空已缓冲诊断记录与丢弃计数器。
func (s *DiagnosticSink) Reset() {
	s.withLock(func() {
		s.records = nil
		s.dropped.Store(0)
	})
}
