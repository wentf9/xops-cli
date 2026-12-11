package tck

import (
	"context"
	"errors"
	"io"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck/internal/tckutil"
)

type FormatImporterFixture struct {
	NewImporter  func(t *testing.T) ports.FormatImporter
	ValidInput   func() io.Reader
	InvalidInput func() io.Reader
	SourceName   string
}

type FileFormatImporterFixture struct {
	NewImporter        func(t *testing.T) ports.FileFormatImporter
	ValidPath          pathalg.LocalSourcePath
	InvalidPath        algebraic.Option[pathalg.LocalSourcePath]
	FollowIncludesPath algebraic.Option[pathalg.LocalSourcePath]
	SymlinkPath        algebraic.Option[pathalg.LocalSourcePath]
	SyncSourceKey      string
}

func RunInventoryStoreSuite(t *testing.T, newStore func(t *testing.T) ports.InventoryStore) {
	t.Helper()
	requireTrue(t, newStore != nil, "newStore 工厂不能为 nil")
	t.Run("InvalidInputsFailClosed", func(t *testing.T) {
		store := newStore(t)
		var zeroRev ports.Revision
		var zeroGraph inventory.Graph
		var nilCtx context.Context
		_, err := store.Load(nilCtx)
		requireErrIs(t, err, ports.ErrNilContext, "Load(nil)")
		snap, err := store.Load(context.Background())
		requireNoErr(t, err, "Load(initial)")
		requireTrue(t, snap.IsValid(), "初始快照必须有效")
		_, err = store.CommitCAS(nilCtx, snap.Revision(), MustGraph(t, "a"))
		requireErrIs(t, err, ports.ErrNilContext, "CommitCAS(nil)")
		_, err = store.CommitCAS(context.Background(), zeroRev, MustGraph(t, "a"))
		requireErr(t, err, "CommitCAS(zeroRev)")
		_, err = store.CommitCAS(context.Background(), snap.Revision(), zeroGraph)
		requireErr(t, err, "CommitCAS(zeroGraph)")
	})
	t.Run("CommitCASAndConflict", func(t *testing.T) {
		ctx := context.Background()
		store := newStore(t)
		snap0, err := store.Load(ctx)
		requireNoErr(t, err, "Load(0)")
		g1 := MustGraph(t, "v1")
		out, err := store.CommitCAS(ctx, snap0.Revision(), g1)
		requireNoErr(t, err, "CommitCAS(v1)")
		requireTrue(t, out.IsValid() && out.Applied() && out.Durable(), "成功提交必须返回 Committed 结果")
		rev1, ok := out.Revision().Get()
		requireTrue(t, ok && rev1.IsValid() && !rev1.Equal(snap0.Revision()), "提交后必须推进 Revision")
		snap1, err := store.Load(ctx)
		requireNoErr(t, err, "Load(1)")
		requireTrue(t, snap1.Revision().Equal(rev1) && graphsEqual(snap1.Graph(), g1), "重新加载必须严格反映已提交快照")
		_, err = store.CommitCAS(ctx, snap0.Revision(), MustGraph(t, "stale"))
		requireErrIs(t, err, ports.ErrRevisionConflict, "使用过期 Revision 必须返回 ErrRevisionConflict")
	})
	t.Run("RoundTripProfilesDefaultIdentityAndSyncSource", func(t *testing.T) {
		ctx := context.Background()
		store := newStore(t)
		snap0, err := store.Load(ctx)
		requireNoErr(t, err, "Load(rich-0)")
		rich := MustRichGraph(t, "rich")
		out, err := store.CommitCAS(ctx, snap0.Revision(), rich)
		requireNoErr(t, err, "CommitCAS(rich)")
		requireTrue(t, out.IsValid() && out.Applied() && out.Durable(), "富资产图提交必须返回 Committed 结果")
		rev1, ok := out.Revision().Get()
		requireTrue(t, ok && rev1.IsValid() && !rev1.Equal(snap0.Revision()), "富资产图提交后必须推进 Revision")
		snap1, err := store.Load(ctx)
		requireNoErr(t, err, "Load(rich-1)")
		requireTrue(t, snap1.Revision().Equal(rev1) && graphsEqual(snap1.Graph(), rich), "重新加载必须完整保留 Profiles、DefaultIdentity、Node.IdentityRef/Profiles 与 SyncSource")
	})
	t.Run("ConcurrentCASOnlyOneWinner", func(t *testing.T) {
		verifyConcurrentCAS(t, newStore)
	})
}
func verifyConcurrentCAS(t *testing.T, newStore func(t *testing.T) ports.InventoryStore) {
	t.Helper()
	defer VerifyNoLeaks(t)
	ctx := context.Background()
	store := newStore(t)
	snap, err := store.Load(ctx)
	requireNoErr(t, err, "Load(base)")
	candidates := make([]inventory.Graph, 6)
	for i := range candidates {
		candidates[i] = MustGraph(t, string(rune('a'+i)))
	}
	var wins, conflicts atomic.Int32
	err = conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		for _, g := range candidates {
			if gErr := n.Go(func(c context.Context) error {
				return attemptCASCommit(c, store, snap.Revision(), g, &wins, &conflicts)
			}); gErr != nil {
				return gErr
			}
		}
		return nil
	})
	requireNoErr(t, err, "并发 CAS 执行")
	requireTrue(t, wins.Load() == 1 && conflicts.Load() == 5, "同 Revision 并发 CAS 必须恰好 1 胜 5 冲突")
}
func attemptCASCommit(ctx context.Context, store ports.InventoryStore, rev ports.Revision, g inventory.Graph, wins, conflicts *atomic.Int32) error {
	out, err := store.CommitCAS(ctx, rev, g)
	if err == nil && out.Applied() && out.Durable() {
		wins.Add(1)
		return nil
	}
	if errors.Is(err, ports.ErrRevisionConflict) {
		conflicts.Add(1)
		return nil
	}
	return err
}

type JournalStoreFixture struct {
	NewStore          func(t *testing.T) ports.JournalStore
	CorruptGeneration func(t *testing.T, store ports.JournalStore, id security.OperationID, generation uint64)
}

func RunJournalStoreSuite(t *testing.T, fx JournalStoreFixture) {
	t.Helper()
	requireTrue(t, fx.NewStore != nil, "JournalStoreFixture.NewStore 不能为 nil")
	t.Run("InvalidInputsAndNotFound", func(t *testing.T) {
		store := fx.NewStore(t)
		var nilCtx context.Context
		var zeroID security.OperationID
		var zeroRec fsm.TransferJournalRecord
		requireErrIs(t, store.Append(nilCtx, zeroRec), ports.ErrNilContext, "Append(nil)")
		requireErr(t, store.Append(context.Background(), zeroRec), "Append(zeroRec)")
		_, err := store.Load(nilCtx, zeroID)
		requireErrIs(t, err, ports.ErrNilContext, "Load(nil)")
		_, err = store.Load(context.Background(), zeroID)
		requireErr(t, err, "Load(zeroID)")
		_, err = store.LoadGenerations(nilCtx, zeroID)
		requireErrIs(t, err, ports.ErrNilContext, "LoadGenerations(nil)")
		_, err = store.LoadGenerations(context.Background(), zeroID)
		requireErr(t, err, "LoadGenerations(zeroID)")
		requireErrIs(t, store.PruneGeneration(nilCtx, zeroID, 1), ports.ErrNilContext, "PruneGeneration(nil)")
		requireErr(t, store.PruneGeneration(context.Background(), zeroID, 1), "PruneGeneration(zeroID)")
		_, err = store.ListActive(nilCtx)
		requireErrIs(t, err, ports.ErrNilContext, "ListActive(nil)")
		requireErrIs(t, store.Delete(nilCtx, zeroID), ports.ErrNilContext, "Delete(nil)")
		requireErr(t, store.Delete(context.Background(), zeroID), "Delete(zeroID)")
		missingID, err := security.NewOperationIDFrom(NewDeterministicEntropy(9))
		requireNoErr(t, err, "NewOperationIDFrom")
		_, err = store.Load(context.Background(), missingID)
		requireErrIs(t, err, ports.ErrNotFound, "Load(missing)")
		_, err = store.LoadGenerations(context.Background(), missingID)
		requireErrIs(t, err, ports.ErrNotFound, "LoadGenerations(missing)")
		requireErrIs(t, store.PruneGeneration(context.Background(), missingID, 0), ports.ErrInvalidArgument, "PruneGeneration(gen=0)")
		requireErrIs(t, store.PruneGeneration(context.Background(), missingID, 1), ports.ErrNotFound, "PruneGeneration(missing)")
		requireErrIs(t, store.Delete(context.Background(), missingID), ports.ErrNotFound, "Delete(missing)")
	})
	t.Run("AppendLoadRecoverAndDelete", func(t *testing.T) {
		tckutil.VerifyJournalSingleGen(t, fx.NewStore(t))
	})
	t.Run("DualGenerationRecoveryAndPrune", func(t *testing.T) {
		tckutil.VerifyJournalDualGenAndPrune(t, fx.NewStore(t))
	})
	if fx.CorruptGeneration != nil {
		t.Run("SingleSideCorruptionIsolation", func(t *testing.T) {
			tckutil.VerifyJournalCorruptionIsolation(t, fx.NewStore(t), fx.CorruptGeneration)
		})
	}
}

func RunFormatImporterSuite(t *testing.T, fx FormatImporterFixture) {
	t.Helper()
	requireTrue(t, fx.NewImporter != nil && fx.ValidInput != nil, "FormatImporterFixture 必须提供 NewImporter 与 ValidInput")
	srcName := fx.SourceName
	if srcName == "" {
		srcName = "tck-source"
	}
	t.Run("FormatAndValidation", func(t *testing.T) {
		imp := fx.NewImporter(t)
		fmtName := imp.Format()
		requireTrue(t, fmtName != "" && fmtName == strings.ToLower(strings.TrimSpace(fmtName)), "Format() 须返回规范小写非空格式名")
		var nilCtx context.Context
		_, err := imp.Import(nilCtx, srcName, fx.ValidInput())
		requireErrIs(t, err, ports.ErrNilContext, "Import(nil ctx)")
		_, err = imp.Import(context.Background(), srcName, nil)
		requireErr(t, err, "Import(nil reader)")
		bundle, err := imp.Import(context.Background(), srcName, fx.ValidInput())
		requireNoErr(t, err, "Import(valid)")
		requireTrue(t, bundle.IsValid() && bundle.SourceFormat() == fmtName, "导入结果须有效且 SourceFormat 与 Format() 一致")
		if fx.InvalidInput != nil {
			_, err = imp.Import(context.Background(), srcName, fx.InvalidInput())
			requireErr(t, err, "Import(invalid)")
		}
	})
}

func RunFileFormatImporterSuite(t *testing.T, fx FileFormatImporterFixture) {
	t.Helper()
	requireTrue(t, fx.NewImporter != nil && fx.ValidPath.IsValid(), "FileFormatImporterFixture 必须提供 NewImporter 与有效 ValidPath")
	syncKey := fx.SyncSourceKey
	if syncKey == "" {
		syncKey = "tck-sync-source"
	}
	t.Run("ValidationAndImportFile", func(t *testing.T) {
		imp := fx.NewImporter(t)
		fmtName := imp.Format()
		requireTrue(t, fmtName != "" && fmtName == strings.ToLower(strings.TrimSpace(fmtName)), "Format() 须返回规范小写非空格式名")
		var (
			nilCtx   context.Context
			zeroPath pathalg.LocalSourcePath
			zeroOpts ports.FileImportOptions
		)
		defOpts := ports.DefaultFileImportOptions()
		_, err := imp.ImportFile(nilCtx, fx.ValidPath, defOpts)
		requireErrIs(t, err, ports.ErrNilContext, "ImportFile(nil ctx)")
		_, err = imp.ImportFile(context.Background(), zeroPath, defOpts)
		requireErr(t, err, "ImportFile(zero path)")
		_, err = imp.ImportFile(context.Background(), fx.ValidPath, zeroOpts)
		requireErr(t, err, "ImportFile(zero opts)")
		bundle, err := ports.ImportFromFile(context.Background(), imp, fx.ValidPath, defOpts)
		requireNoErr(t, err, "ImportFromFile(default opts)")
		requireTrue(t, bundle.IsValid() && bundle.SourceFormat() == fmtName, "ImportFromFile 结果须有效且 SourceFormat 与 Format() 一致")
		incPath := fx.FollowIncludesPath.OrElse(fx.ValidPath)
		requireTrue(t, incPath.IsValid(), "FollowIncludesPath 必须有效")
		incOpts, oErr := ports.NewFileImportOptions(ports.FileImportOptionsSpec{
			FollowIncludes: true,
			SyncSourceKey:  syncKey,
		})
		requireNoErr(t, oErr, "NewFileImportOptions")
		incBundle, err := imp.ImportFile(context.Background(), incPath, incOpts)
		requireNoErr(t, err, "ImportFile(follow_includes + sync_source_key)")
		requireTrue(t, incBundle.IsValid() && incBundle.SourceFormat() == fmtName, "FollowIncludes 导入结果须有效且 SourceFormat 一致")
		if badPath, ok := fx.InvalidPath.Get(); ok {
			_, err = imp.ImportFile(context.Background(), badPath, defOpts)
			requireErr(t, err, "ImportFile(invalid path)")
		}
	})
	if symPath, ok := fx.SymlinkPath.Get(); ok {
		t.Run("SymlinkPolicyEnforcement", func(t *testing.T) {
			requireTrue(t, symPath.IsValid(), "SymlinkPath 必须有效")
			imp := fx.NewImporter(t)
			fmtName := imp.Format()
			_, err := imp.ImportFile(context.Background(), symPath, ports.DefaultFileImportOptions())
			requireErrIs(t, err, ports.ErrSymlinkRejected, "DefaultFileImportOptions(SymlinkReject) 必须拒绝符号链接")
			followOpts, oErr := ports.NewFileImportOptions(ports.FileImportOptionsSpec{
				SymlinkPolicy: pathalg.SymlinkFollowOperatorSource,
			})
			requireNoErr(t, oErr, "NewFileImportOptions(SymlinkFollowOperatorSource)")
			bundle, err := imp.ImportFile(context.Background(), symPath, followOpts)
			requireNoErr(t, err, "ImportFile(SymlinkFollowOperatorSource)")
			requireTrue(t, bundle.IsValid() && bundle.SourceFormat() == fmtName, "SymlinkFollowOperatorSource 导入结果须有效且 SourceFormat 一致")
		})
	}
}
func graphsEqual(a, b inventory.Graph) bool { return tckutil.GraphsEqual(a, b) }
