package simports

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/sim/simstate"
	"github.com/wentf9/xops-cli/core/ports"
)

// InventoryStore 实现 ports.InventoryStore，支持 CAS 并发冲突与不确定落盘结果注入。
//
//xops:opaque
//xops:failclosed
type InventoryStore struct {
	simBase
	ver            uint64
	rev            ports.Revision
	graph          inventory.Graph
	nextDurability algebraic.Option[ports.DurabilityOutcome]
}

// NewInventoryStore 以初始资产图（无效时自动构造空有效图）创建存储仿真器。
func NewInventoryStore(initial inventory.Graph) (*InventoryStore, error) {
	var err error
	if !initial.IsValid() {
		initial, err = inventory.NewGraph(inventory.GraphSpec{})
	}
	rev, rErr := ports.ParseRevision("rev-0")
	if err = firstErr(err, rErr); err != nil {
		return nil, err
	}
	return &InventoryStore{simBase: newSimBase(), rev: rev, graph: initial}, nil
}

// InjectNextDurability 注入下一次 CommitCAS 的持久化结果（如 Applied&&!Durable 或 Unknown）。
func (s *InventoryStore) InjectNextDurability(out ports.DurabilityOutcome) {
	if out.IsValid() {
		s.withLock(func() { s.nextDurability = algebraic.Some(out) })
	}
}

func (s *InventoryStore) Load(ctx context.Context) (out ports.InventorySnapshot, err error) {
	if err = s.check(ctx, "store.load"); err != nil {
		return out, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return ports.NewInventorySnapshot(s.rev, s.graph)
}

func (s *InventoryStore) CommitCAS(ctx context.Context, expected ports.Revision, next inventory.Graph) (out ports.DurabilityOutcome, err error) {
	if err = s.check(ctx, "store.commit", expected.IsValid(), next.IsValid()); err != nil {
		return out, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.rev.Equal(expected) {
		return out, ports.ErrRevisionConflict
	}
	if inj, ok := s.nextDurability.Get(); ok {
		s.nextDurability = algebraic.None[ports.DurabilityOutcome]()
		if inj.Applied() {
			_, err = s.advanceLocked(next, inj.Revision())
		}
		return inj, err
	}
	rev, err := s.advanceLocked(next, algebraic.None[ports.Revision]())
	if err != nil {
		return out, err
	}
	return ports.NewDurabilityCommitted(rev)
}

func (s *InventoryStore) advanceLocked(next inventory.Graph, optRev algebraic.Option[ports.Revision]) (rev ports.Revision, err error) {
	s.ver++
	if r, has := optRev.Get(); has {
		rev = r
	} else if rev, err = ports.ParseRevision(fmt.Sprintf("rev-%d", s.ver)); err != nil {
		return rev, err
	}
	s.rev, s.graph = rev, next
	return rev, nil
}

// JournalStore 实现 ports.JournalStore 的纯内存确定性双代传输 WAL 仿真器（支持按代隔离与单侧损坏注入）。
//
//xops:opaque
//xops:failclosed
type JournalStore struct {
	simBase
	jm *simstate.JournalMap
}

// NewJournalStore 创建空白双代传输 Journal 仿真器。
func NewJournalStore() *JournalStore {
	return &JournalStore{simBase: newSimBase(), jm: simstate.NewJournalMap()}
}

// CorruptGeneration 将指定 (transferID, generation) 标记为损坏态以供双代损坏隔离崩溃恢复测试。
func (s *JournalStore) CorruptGeneration(id security.OperationID, generation uint64, cause error) {
	s.withLock(func() { s.jm.CorruptGenerationLocked(id, generation, cause) })
}

func (s *JournalStore) Append(ctx context.Context, rec fsm.TransferJournalRecord) error {
	if err := s.check(ctx, "journal.append", rec.IsValid()); err != nil {
		return err
	}
	s.withLock(func() { s.jm.AppendLocked(rec) })
	return nil
}

func (s *JournalStore) Load(ctx context.Context, id security.OperationID) (out []fsm.TransferJournalRecord, err error) {
	if err = s.check(ctx, "journal.load", id.IsValid()); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.jm.LoadLocked(id)
}

func (s *JournalStore) LoadGenerations(ctx context.Context, id security.OperationID) ([]ports.JournalGenerationSnapshot, error) {
	if err := s.check(ctx, "journal.load_gens", id.IsValid()); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.jm.LoadGenerationsLocked(id)
}

func (s *JournalStore) PruneGeneration(ctx context.Context, id security.OperationID, generation uint64) error {
	if err := s.check(ctx, "journal.prune", id.IsValid(), generation > 0); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.jm.PruneGenerationLocked(id, generation)
}

func (s *JournalStore) ListActive(ctx context.Context) ([]security.OperationID, error) {
	if err := s.check(ctx, "journal.list"); err != nil {
		return nil, err
	}
	return withLockRet(&s.simBase, nil, func() []security.OperationID { return s.jm.ListActiveLocked() }), nil
}

func (s *JournalStore) Delete(ctx context.Context, id security.OperationID) error {
	if err := s.check(ctx, "journal.delete", id.IsValid()); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.jm.DeleteLocked(id)
}

// FormatImporter 实现 ports.FormatImporter，将 CSV 行（alias,addr,port,user）解析为 ImportBundle。
//
//xops:opaque
//xops:failclosed
type FormatImporter struct {
	simBase
	format string
}

// NewFormatImporter 创建格式导入仿真器（空格式名默认 "csv"）。
func NewFormatImporter(format string) *FormatImporter {
	return &FormatImporter{simBase: newSimBase(), format: cmp.Or(strings.ToLower(strings.TrimSpace(format)), "csv")}
}

func (i *FormatImporter) Format() string { return i.format }

func (i *FormatImporter) Import(ctx context.Context, _ string, r io.Reader) (out inventory.ImportBundle, err error) {
	if err = i.check(ctx, "importer.import", r != nil); err != nil {
		return out, err
	}
	raw, err := io.ReadAll(r)
	if err != nil {
		return out, err
	}
	return simstate.ParseCSVImportBundle(i.format, raw)
}
