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

//xops:opaque
//xops:failclosed
type InventoryStore struct {
	simBase
	ver            uint64
	rev            ports.Revision
	graph          inventory.Graph
	nextDurability algebraic.Option[ports.DurabilityOutcome]
}

func NewInventoryStore(initial inventory.Graph) (*InventoryStore, error) {
	var cloned inventory.Graph
	var err error
	if !initial.IsValid() {
		cloned, err = inventory.NewGraph(inventory.GraphSpec{})
	} else {
		cloned, err = simstate.CloneGraph(initial)
	}
	rev, rErr := ports.ParseRevision("rev-0")
	if err = cmp.Or(err, rErr); err != nil {
		return nil, err
	}
	return &InventoryStore{simBase: newSimBase(), rev: rev, graph: cloned}, nil
}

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
	rev, g := s.rev, s.graph
	s.mu.Unlock()
	cloned, err := simstate.CloneGraph(g)
	if err != nil {
		return out, err
	}
	return ports.NewInventorySnapshot(rev, cloned)
}

func (s *InventoryStore) CommitCAS(ctx context.Context, expected ports.Revision, next inventory.Graph) (out ports.DurabilityOutcome, err error) {
	if err = s.check(ctx, "store.commit", expected.IsValid(), next.IsValid()); err != nil {
		return out, err
	}
	cloned, err := simstate.CloneGraph(next)
	if err != nil {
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
			_, err = s.advanceLocked(cloned, inj.Revision())
		}
		return inj, err
	}
	rev, err := s.advanceLocked(cloned, algebraic.None[ports.Revision]())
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

//xops:opaque
//xops:failclosed
type JournalStore struct {
	simBase
	jm *simstate.JournalMap
}

func NewJournalStore() *JournalStore {
	return &JournalStore{simBase: newSimBase(), jm: simstate.NewJournalMap()}
}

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

//xops:opaque
//xops:failclosed
type FormatImporter struct {
	simBase
	format        string
	syncSourceKey string
}

func NewFormatImporter(format string) *FormatImporter {
	return &FormatImporter{simBase: newSimBase(), format: cmp.Or(strings.ToLower(strings.TrimSpace(format)), "csv")}
}

func (i *FormatImporter) SetSyncSourceKey(sourceKey string) {
	i.withLock(func() { i.syncSourceKey = strings.TrimSpace(sourceKey) })
}

func (i *FormatImporter) Format() string { return i.format }

func (i *FormatImporter) Import(ctx context.Context, sourceName string, r io.Reader) (out inventory.ImportBundle, err error) {
	if err = i.check(ctx, "importer.import", r != nil); err != nil {
		return out, err
	}
	raw, err := io.ReadAll(r)
	if err != nil {
		return out, err
	}
	srcName := strings.TrimSpace(sourceName)
	syncKey := withLockRet(&i.simBase, "", func() string { return i.syncSourceKey })
	effectiveKey := cmp.Or(syncKey, srcName)
	return simstate.ParseCSVImportBundleWithSource(i.format, effectiveKey, srcName, raw)
}
