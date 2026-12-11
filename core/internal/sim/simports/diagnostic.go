package simports

import (
	"context"
	"slices"
	"sync/atomic"

	"github.com/wentf9/xops-cli/core/ports"
)

//xops:opaque
//xops:failclosed
type DiagnosticSink struct {
	simBase
	maxLevel   uint8
	maxRecords int
	records    []ports.DiagnosticRecord
	dropped    atomic.Uint64
}

func NewDiagnosticSink() *DiagnosticSink {
	return &DiagnosticSink{
		simBase:  newSimBase(),
		maxLevel: ports.DiagnosticLevelMax,
	}
}

func (s *DiagnosticSink) SetMaxLevel(level uint8) {
	if level < ports.DiagnosticLevelMin || level > ports.DiagnosticLevelMax {
		return
	}
	s.withLock(func() { s.maxLevel = level })
}

func (s *DiagnosticSink) SetMaxRecords(limit int) {
	s.withLock(func() { s.maxRecords = max(limit, 0) })
}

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

func (s *DiagnosticSink) Records() []ports.DiagnosticRecord {
	return withLockRet(&s.simBase, nil, func() []ports.DiagnosticRecord { return slices.Clone(s.records) })
}

func (s *DiagnosticSink) Count() int {
	return withLockRet(&s.simBase, 0, func() int { return len(s.records) })
}

func (s *DiagnosticSink) Dropped() uint64 {
	if !s.ok() {
		return 0
	}
	return s.dropped.Load()
}

func (s *DiagnosticSink) Reset() {
	s.withLock(func() {
		s.records = nil
		s.dropped.Store(0)
	})
}
