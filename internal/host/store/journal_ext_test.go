package store_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck"
	"github.com/wentf9/xops-cli/internal/host/store"
	"go.uber.org/goleak"
)

func TestTCKJournalStoreWithRealDiskCorruption(t *testing.T) {
	defer goleak.VerifyNone(t)
	var curDir string
	var curStore *store.WALJournalStore

	tck.RunJournalStoreSuite(t, tck.JournalStoreFixture{
		NewStore: func(t *testing.T) ports.JournalStore {
			dir, rootDir := newPrivateStoreRoot(t)
			st, err := store.NewWALJournalStore(store.JournalStoreSpec{
				ScopedFS: osfs.NewScopedRootFS(),
				RootDir:  rootDir,
			})
			if err != nil {
				t.Fatalf("NewWALJournalStore 失败: %v", err)
			}
			curDir = dir
			curStore = st
			return st
		},
		CorruptGeneration: func(t *testing.T, _ ports.JournalStore, id security.OperationID, gen uint64) {
			t.Helper()
			rel, err := curStore.JournalGenerationFile(id, gen)
			if err != nil {
				t.Fatalf("JournalGenerationFile 失败: %v", err)
			}
			full := filepath.Join(curDir, filepath.FromSlash(rel.String()))
			raw, err := os.ReadFile(full)
			if err != nil {
				t.Fatalf("读取 WAL 文件失败: %v", err)
			}
			corrupted := append(bytes.Clone(raw), []byte("v1:deadbeef:{\"corrupt\":true}\n")...)
			if err := os.WriteFile(full, corrupted, 0o600); err != nil {
				t.Fatalf("写入损坏 WAL 文件失败: %v", err)
			}
		},
	})
}

func TestWALPartialRecordsAndCorruptionModes(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	dir, rootDir := newPrivateStoreRoot(t)
	st, err := store.NewWALJournalStore(store.JournalStoreSpec{
		ScopedFS: osfs.NewScopedRootFS(),
		RootDir:  rootDir,
	})
	if err != nil {
		t.Fatalf("NewWALJournalStore 失败: %v", err)
	}

	t.Run("TailTruncationAfterCommitStartedPreservesPartialRecords", func(t *testing.T) {
		verifyTailTruncationPartialPrefix(t, ctx, dir, st)
	})
	t.Run("HeadCorruptionEmptyFileAndCrossGenSwap", func(t *testing.T) {
		verifyHeadEmptyAndCrossGenCorruption(t, ctx, dir, st)
	})
	t.Run("SpecialAndCaseVariantOperationIDsAreBijective", func(t *testing.T) {
		verifyBijectiveWALKeys(t, ctx, st)
	})
	t.Run("ConcurrentAppendAndPrune", func(t *testing.T) {
		verifyConcurrentWALOperations(t, ctx, st)
	})
}

func verifyTailTruncationPartialPrefix(t *testing.T, ctx context.Context, dir string, st *store.WALJournalStore) {
	t.Helper()
	id, err := security.NewOperationIDFrom(tck.NewDeterministicEntropy(101))
	if err != nil {
		t.Fatal(err)
	}
	gen1 := tck.MustV2JournalChainGen(t, id, 1)[:2]
	gen2 := tck.MustV2JournalChainGen(t, id, 2)
	if err := appendAllWALRecords(ctx, st, append(slices.Clone(gen1), gen2...)); err != nil {
		t.Fatalf("Append 失败: %v", err)
	}
	truncateWALTail(t, dir, st, id, 2, 12)

	if _, err := st.Load(ctx, id); !errors.Is(err, ports.ErrCorruptData) {
		t.Fatalf("存在尾截断时合并 Load 返回 %v, 期望 ErrCorruptData", err)
	}
	snaps, err := st.LoadGenerations(ctx, id)
	if err != nil || len(snaps) != 2 {
		t.Fatalf("LoadGenerations 失败: len=%d err=%v", len(snaps), err)
	}
	if snaps[0].Corrupt() || !slices.EqualFunc(snaps[0].Records(), gen1, fsm.TransferJournalRecord.Equal) {
		t.Fatalf("健康 Gen 1 不得受 Gen 2 截断影响: corrupt=%v", snaps[0].Corrupt())
	}
	wantPrefix := gen2[:4]
	if !snaps[1].Corrupt() || snaps[1].Records() != nil || !slices.EqualFunc(snaps[1].PartialRecords(), wantPrefix, fsm.TransferJournalRecord.Equal) {
		t.Fatalf("Gen 2 PartialRecords 未精确保留 CommitStarted 前缀: corrupt=%v got=%d want=%d", snaps[1].Corrupt(), len(snaps[1].PartialRecords()), len(wantPrefix))
	}
	recovered, _, _, rErr := fsm.RecoverTransferFromJournal(snaps[1].PartialRecords())
	if rErr != nil || recovered.Kind() != fsm.TransferKindUncertainCommit {
		t.Fatalf("PartialRecords 恢复结果 = (%v, %v), 期望 TransferKindUncertainCommit", recovered, rErr)
	}
}

func truncateWALTail(t *testing.T, dir string, st *store.WALJournalStore, id security.OperationID, gen uint64, dropBytes int) {
	t.Helper()
	rel, err := st.JournalGenerationFile(id, gen)
	if err != nil {
		t.Fatal(err)
	}
	full := filepath.Join(dir, filepath.FromSlash(rel.String()))
	raw, err := os.ReadFile(full)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, raw[:len(raw)-dropBytes], 0o600); err != nil {
		t.Fatal(err)
	}
}

func appendAllWALRecords(ctx context.Context, st *store.WALJournalStore, recs []fsm.TransferJournalRecord) error {
	for _, r := range recs {
		if err := st.Append(ctx, r); err != nil {
			return err
		}
	}
	return nil
}

func verifyHeadEmptyAndCrossGenCorruption(t *testing.T, ctx context.Context, dir string, st *store.WALJournalStore) {
	t.Helper()
	ent := tck.NewDeterministicEntropy(115)
	idHead, _ := security.NewOperationIDFrom(ent)
	chain := tck.MustV2JournalChainGen(t, idHead, 1)
	if err := st.Append(ctx, chain[0]); err != nil {
		t.Fatal(err)
	}
	rel1, _ := st.JournalGenerationFile(idHead, 1)
	full1 := filepath.Join(dir, filepath.FromSlash(rel1.String()))
	raw, _ := os.ReadFile(full1)
	tampered := bytes.Clone(raw)
	if tampered[3] == '0' {
		tampered[3] = '1'
	} else {
		tampered[3] = '0'
	}
	if err := os.WriteFile(full1, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	snaps, err := st.LoadGenerations(ctx, idHead)
	if err != nil || len(snaps) != 1 || !snaps[0].Corrupt() || snaps[0].PartialRecords() != nil || !errors.Is(snaps[0].Err(), store.ErrCorruptJournalFrame) {
		t.Fatalf("首行 CRC 翻转期望空前缀损坏: snaps=%v err=%v", snaps, err)
	}

	if err := os.WriteFile(full1, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	snapsEmpty, err := st.LoadGenerations(ctx, idHead)
	if err != nil || len(snapsEmpty) != 1 || !snapsEmpty[0].Corrupt() || snapsEmpty[0].PartialRecords() != nil {
		t.Fatalf("空 WAL 文件期望空前缀损坏: snaps=%v err=%v", snapsEmpty, err)
	}

	rel2, _ := st.JournalGenerationFile(idHead, 2)
	full2 := filepath.Join(dir, filepath.FromSlash(rel2.String()))
	if err := os.WriteFile(full2, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	snapsSwap, err := st.LoadGenerations(ctx, idHead)
	if err != nil || len(snapsSwap) != 2 || !snapsSwap[1].Corrupt() || snapsSwap[1].PartialRecords() != nil {
		t.Fatalf("跨世代搬运帧必须被归属校验拦截: snaps=%v err=%v", snapsSwap, err)
	}
}

func verifyBijectiveWALKeys(t *testing.T, ctx context.Context, st *store.WALJournalStore) {
	t.Helper()
	idUpper, err := security.ParseOperationID("op/a:b*C?1")
	if err != nil {
		t.Fatal(err)
	}
	idLower, err := security.ParseOperationID("op/a:b*c?1")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Append(ctx, tck.MustV2JournalChain(t, idUpper)[0]); err != nil {
		t.Fatalf("Append(idUpper) 失败: %v", err)
	}
	if err := st.Append(ctx, tck.MustV2JournalChain(t, idLower)[0]); err != nil {
		t.Fatalf("Append(idLower) 失败: %v", err)
	}
	active, err := st.ListActive(ctx)
	if err != nil {
		t.Fatalf("ListActive 失败: %v", err)
	}
	if !slices.ContainsFunc(active, idUpper.Equal) || !slices.ContainsFunc(active, idLower.Equal) {
		t.Fatalf("大小写变体与特殊字符 OperationID 须三平台无碰撞双射恢复: active=%v", active)
	}
}

func verifyConcurrentWALOperations(t *testing.T, ctx context.Context, st *store.WALJournalStore) {
	t.Helper()
	id, _ := security.NewOperationIDFrom(tck.NewDeterministicEntropy(141))
	g1 := tck.MustV2JournalChainGen(t, id, 1)[:3]
	g2 := tck.MustV2JournalChainGen(t, id, 2)
	// Seed g1 Seq==1 before g2 starts; WALJournalStore rejects creating a lower-gen Seq==1 once g2 exists.
	if err := st.Append(ctx, g1[0]); err != nil {
		t.Fatalf("Append(g1[0]) 失败: %v", err)
	}
	err := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(c context.Context) error { return appendAllWALRecords(c, st, g1[1:]) }); gErr != nil {
			return gErr
		}
		return n.Go(func(c context.Context) error { return appendAllWALRecords(c, st, g2) })
	})
	if err != nil {
		t.Fatalf("并发双代 Append 失败: %v", err)
	}
	snaps, err := st.LoadGenerations(ctx, id)
	if err != nil || len(snaps) != 2 || len(snaps[0].Records()) != len(g1) || len(snaps[1].Records()) != len(g2) {
		t.Fatalf("并发双代加载结果不符: snaps=%v err=%v", snaps, err)
	}
	if err := st.PruneGeneration(ctx, id, 1); err != nil {
		t.Fatalf("PruneGeneration(1) 失败: %v", err)
	}
	if err := st.Delete(ctx, id); err != nil {
		t.Fatalf("Delete 失败: %v", err)
	}
}

func TestWALMidFileCorruptionPreservesCommitMarkers(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	dir, rootDir := newPrivateStoreRoot(t)
	st, err := store.NewWALJournalStore(store.JournalStoreSpec{
		ScopedFS: osfs.NewScopedRootFS(),
		RootDir:  rootDir,
	})
	if err != nil {
		t.Fatalf("NewWALJournalStore: %v", err)
	}
	t.Run("mid_file_bad_line_still_surfaces_commit_started_and_committed", func(t *testing.T) {
		verifyMidFileBadLineSurfacesCommit(t, ctx, dir, st)
	})
	t.Run("torn_line_concatenated_with_commit_started_rescues_marker", func(t *testing.T) {
		verifyTornConcatLineRescuesCommitStarted(t, ctx, dir, st)
	})
	t.Run("missing_trailing_newline_on_commit_started_still_preserves_marker", func(t *testing.T) {
		verifyMissingTrailingNLPreservesCommitStarted(t, ctx, dir, st)
	})
}

func verifyMidFileBadLineSurfacesCommit(t *testing.T, ctx context.Context, dir string, st *store.WALJournalStore) {
	t.Helper()
	id, _ := security.NewOperationIDFrom(tck.NewDeterministicEntropy(201))
	chain := tck.MustV2JournalChainGen(t, id, 1)
	if err := appendAllWALRecords(ctx, st, chain); err != nil {
		t.Fatal(err)
	}
	rel, _ := st.JournalGenerationFile(id, 1)
	full := filepath.Join(dir, filepath.FromSlash(rel.String()))
	raw, err := os.ReadFile(full)
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.Split(bytes.TrimSuffix(raw, []byte{'\n'}), []byte{'\n'})
	if len(lines) < 5 {
		t.Fatalf("unexpected WAL line count: %d", len(lines))
	}
	lines[1] = []byte("v1:deadbeef:{\"corrupt_mid_line\":true}")
	mutated := append(bytes.Join(lines, []byte{'\n'}), '\n')
	if err := os.WriteFile(full, mutated, 0o600); err != nil {
		t.Fatal(err)
	}
	snaps, err := st.LoadGenerations(ctx, id)
	if err != nil || len(snaps) != 1 || !snaps[0].Corrupt() {
		t.Fatalf("LoadGenerations = (%+v, %v), want 1 corrupt snap", snaps, err)
	}
	partial := snaps[0].PartialRecords()
	hasCS := slices.ContainsFunc(partial, func(r fsm.TransferJournalRecord) bool { return r.Kind() == fsm.JournalRecordCommitStarted })
	hasCom := slices.ContainsFunc(partial, func(r fsm.TransferJournalRecord) bool { return r.Kind() == fsm.JournalRecordCommitted })
	if !hasCS || !hasCom {
		t.Fatalf("mid-file corruption hid commit markers: partial=%d hasCS=%v hasCom=%v", len(partial), hasCS, hasCom)
	}
}

func verifyTornConcatLineRescuesCommitStarted(t *testing.T, ctx context.Context, dir string, st *store.WALJournalStore) {
	t.Helper()
	id, _ := security.NewOperationIDFrom(tck.NewDeterministicEntropy(202))
	chain := tck.MustV2JournalChainGen(t, id, 1)[:4]
	if err := appendAllWALRecords(ctx, st, chain); err != nil {
		t.Fatal(err)
	}
	rel, _ := st.JournalGenerationFile(id, 1)
	full := filepath.Join(dir, filepath.FromSlash(rel.String()))
	raw, err := os.ReadFile(full)
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.Split(bytes.TrimSuffix(raw, []byte{'\n'}), []byte{'\n'})
	fused := append(bytes.Clone([]byte("v1:bad00000:{\"torn\":")), lines[3]...)
	mutated := append(bytes.Join([][]byte{lines[0], fused}, []byte{'\n'}), '\n')
	if err := os.WriteFile(full, mutated, 0o600); err != nil {
		t.Fatal(err)
	}
	snaps, err := st.LoadGenerations(ctx, id)
	if err != nil || len(snaps) != 1 || !snaps[0].Corrupt() {
		t.Fatalf("LoadGenerations = (%+v, %v), want 1 corrupt snap", snaps, err)
	}
	if !slices.ContainsFunc(snaps[0].PartialRecords(), func(r fsm.TransferJournalRecord) bool {
		return r.Kind() == fsm.JournalRecordCommitStarted
	}) {
		t.Fatalf("torn concatenated line hid CommitStarted: partial=%v", snaps[0].PartialRecords())
	}
}

func verifyMissingTrailingNLPreservesCommitStarted(t *testing.T, ctx context.Context, dir string, st *store.WALJournalStore) {
	t.Helper()
	id, _ := security.NewOperationIDFrom(tck.NewDeterministicEntropy(203))
	chain := tck.MustV2JournalChainGen(t, id, 1)[:4]
	if err := appendAllWALRecords(ctx, st, chain); err != nil {
		t.Fatal(err)
	}
	truncateWALTail(t, dir, st, id, 1, 1)
	snaps, err := st.LoadGenerations(ctx, id)
	if err != nil || len(snaps) != 1 || !snaps[0].Corrupt() {
		t.Fatalf("LoadGenerations = (%+v, %v)", snaps, err)
	}
	if !slices.ContainsFunc(snaps[0].PartialRecords(), func(r fsm.TransferJournalRecord) bool {
		return r.Kind() == fsm.JournalRecordCommitStarted
	}) {
		t.Fatalf("missing trailing newline hid CommitStarted: partial=%v", snaps[0].PartialRecords())
	}
}

func TestWALCommitMarkerRescueModesABC(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	dir, rootDir := newPrivateStoreRoot(t)
	st, err := store.NewWALJournalStore(store.JournalStoreSpec{
		ScopedFS: osfs.NewScopedRootFS(),
		RootDir:  rootDir,
	})
	if err != nil {
		t.Fatalf("NewWALJournalStore: %v", err)
	}
	t.Run("mode_a_offset_0_commit_started_with_trailing_junk_or_glued_committed", func(t *testing.T) {
		id, _ := security.NewOperationIDFrom(tck.NewDeterministicEntropy(241))
		full, lines := seedWALChainLines(t, ctx, dir, st, id)
		glued := append(append(bytes.Clone(lines[3]), 'X'), lines[4]...)
		mutated := append(bytes.Join([][]byte{lines[0], glued}, []byte{'\n'}), []byte("JUNK")...)
		assertRescuedCommitMarkers(t, ctx, st, id, full, mutated, true, true, "Mode A")
	})
	t.Run("mode_b_torn_prefix_and_trailing_junk_without_v1", func(t *testing.T) {
		id, _ := security.NewOperationIDFrom(tck.NewDeterministicEntropy(242))
		full, lines := seedWALChainLines(t, ctx, dir, st, id)
		fused := append(append(bytes.Clone([]byte("torn-prefix-junk")), lines[3]...), []byte("trailing-junk-no-marker")...)
		mutated := append(bytes.Join([][]byte{lines[0], fused}, []byte{'\n'}), '\n')
		assertRescuedCommitMarkers(t, ctx, st, id, full, mutated, true, false, "Mode B")
	})
	t.Run("mode_c_operation_id_containing_v1_prefix_and_braces_in_json_string", func(t *testing.T) {
		id, err := security.ParseOperationID(`op-v1:12345678:{nested}\"v1:end`)
		if err != nil {
			t.Fatalf("ParseOperationID: %v", err)
		}
		full, lines := seedWALChainLines(t, ctx, dir, st, id)
		fused := append(append(bytes.Clone([]byte(`v1:00000000:{"torn":"`)), lines[3]...), lines[4]...)
		mutated := append(bytes.Join([][]byte{lines[0], fused}, []byte{'\n'}), '\n')
		assertRescuedCommitMarkers(t, ctx, st, id, full, mutated, true, true, "Mode C")
	})
}

func seedWALChainLines(t *testing.T, ctx context.Context, dir string, st *store.WALJournalStore, id security.OperationID) (string, [][]byte) {
	t.Helper()
	chain := tck.MustV2JournalChainGen(t, id, 1)
	if err := appendAllWALRecords(ctx, st, chain); err != nil {
		t.Fatal(err)
	}
	rel, _ := st.JournalGenerationFile(id, 1)
	full := filepath.Join(dir, filepath.FromSlash(rel.String()))
	raw := mustReadFileBytes(t, full)
	return full, bytes.Split(bytes.TrimSuffix(raw, []byte{'\n'}), []byte{'\n'})
}

func assertRescuedCommitMarkers(
	t *testing.T,
	ctx context.Context,
	st *store.WALJournalStore,
	id security.OperationID,
	full string,
	mutated []byte,
	wantCS, wantCom bool,
	label string,
) {
	t.Helper()
	if err := os.WriteFile(full, mutated, 0o600); err != nil {
		t.Fatal(err)
	}
	snaps, err := st.LoadGenerations(ctx, id)
	if err != nil || len(snaps) != 1 || !snaps[0].Corrupt() {
		t.Fatalf("%s LoadGenerations = (%+v, %v)", label, snaps, err)
	}
	partial := snaps[0].PartialRecords()
	hasCS := slices.ContainsFunc(partial, func(r fsm.TransferJournalRecord) bool { return r.Kind() == fsm.JournalRecordCommitStarted })
	hasCom := slices.ContainsFunc(partial, func(r fsm.TransferJournalRecord) bool { return r.Kind() == fsm.JournalRecordCommitted })
	if (wantCS && !hasCS) || (wantCom && !hasCom) {
		t.Fatalf("%s lost commit markers: hasCS=%v(want %v) hasCom=%v(want %v) partial=%d", label, hasCS, wantCS, hasCom, wantCom, len(partial))
	}
}

func TestWALAppendPreWriteSizeHeadroom(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	dir, rootDir := newPrivateStoreRoot(t)
	id, _ := security.NewOperationIDFrom(tck.NewDeterministicEntropy(243))
	chain := tck.MustV2JournalChainGen(t, id, 1) // Init(0), Chunk(1), Verified(2), CommitStarted(3), Committed(4)

	// Measure exact sizes using an unrestricted store first.
	measureStore, err := store.NewWALJournalStore(store.JournalStoreSpec{ScopedFS: osfs.NewScopedRootFS(), RootDir: rootDir})
	if err != nil {
		t.Fatal(err)
	}
	if err := appendAllWALRecords(ctx, measureStore, chain[:4]); err != nil {
		t.Fatal(err)
	}
	rel, _ := measureStore.JournalGenerationFile(id, 1)
	sizeThroughCS := int64(len(mustReadFileBytes(t, filepath.Join(dir, filepath.FromSlash(rel.String())))))
	if err := measureStore.Append(ctx, chain[4]); err != nil {
		t.Fatal(err)
	}
	sizeFull := int64(len(mustReadFileBytes(t, filepath.Join(dir, filepath.FromSlash(rel.String())))))
	if err := measureStore.Delete(ctx, id); err != nil {
		t.Fatal(err)
	}

	// Set MaxFileBytes between sizeThroughCS and sizeFull-1: CommitStarted MUST be rejected BEFORE write
	// because Committed would not fit, while Aborted MUST still fit in the reserved headroom.
	tightMax := sizeFull - 1
	if tightMax < sizeThroughCS {
		t.Fatalf("unexpected WAL sizes: throughCS=%d full=%d", sizeThroughCS, sizeFull)
	}
	_, tightRoot := newPrivateStoreRoot(t)
	tightStore, err := store.NewWALJournalStore(store.JournalStoreSpec{
		ScopedFS:     osfs.NewScopedRootFS(),
		RootDir:      tightRoot,
		MaxFileBytes: tightMax,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := tightStore.Append(ctx, chain[0]); err != nil {
		t.Fatalf("Append(Init): %v", err)
	}
	if err := tightStore.Append(ctx, chain[1]); err != nil {
		t.Fatalf("Append(Chunk): %v", err)
	}
	if err := tightStore.Append(ctx, chain[2]); err != nil {
		t.Fatalf("Append(Verified): %v", err)
	}
	if err := tightStore.Append(ctx, chain[3]); !errors.Is(err, ports.ErrLimitExceeded) {
		t.Fatalf("Append(CommitStarted) without room for Committed = %v, want ErrLimitExceeded", err)
	}
	// Pre-commit Aborted MUST consume reserved headroom cleanly and keep the WAL readable.
	abRec, err := fsm.NewTransferJournalRecord(fsm.TransferJournalRecordSpec{
		Version: chain[2].Version(), Generation: 1, Seq: chain[2].Seq() + 1,
		Kind: fsm.JournalRecordAborted, TransferID: id, TotalBytes: chain[2].TotalBytes(),
		PrevDigest: algebraic.Some(chain[2].RecordDigest()),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := tightStore.Append(ctx, abRec); err != nil {
		t.Fatalf("Append(Aborted) after pre-commit limit hit failed: %v", err)
	}
	snaps, err := tightStore.LoadGenerations(ctx, id)
	if err != nil || len(snaps) != 1 || snaps[0].Corrupt() {
		t.Fatalf("LoadGenerations after clean headroom abort = (%+v, %v)", snaps, err)
	}

	// Once MaxFileBytes permits CommitStarted with its 1x tail reserve, Committed MUST always fit cleanly.
	exactCommitMax := sizeFull + 16
	_, okRoot := newPrivateStoreRoot(t)
	okStore, err := store.NewWALJournalStore(store.JournalStoreSpec{
		ScopedFS:     osfs.NewScopedRootFS(),
		RootDir:      okRoot,
		MaxFileBytes: exactCommitMax,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := appendAllWALRecords(ctx, okStore, chain); err != nil {
		t.Fatalf("full chain with reserved headroom must succeed through Committed: %v", err)
	}
	if snapsOK, lErr := okStore.LoadGenerations(ctx, id); lErr != nil || len(snapsOK) != 1 || snapsOK[0].Corrupt() {
		t.Fatalf("LoadGenerations after headroom commit = (%+v, %v)", snapsOK, lErr)
	}
}

func mustReadFileBytes(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile(%s): %v", path, err)
	}
	return b
}

func TestWALPruneSupersededGenerationGuardrails(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	dir, rootDir := newPrivateStoreRoot(t)
	st, err := store.NewWALJournalStore(store.JournalStoreSpec{
		ScopedFS:     osfs.NewScopedRootFS(),
		RootDir:      rootDir,
		MaxFileBytes: 4096,
	})
	if err != nil {
		t.Fatalf("NewWALJournalStore: %v", err)
	}
	ent := tck.NewDeterministicEntropy(204)
	t.Run("refuses_to_prune_gen_with_commit_started_or_committed_or_highest", func(t *testing.T) {
		verifyPruneRefusesCommitAndHighest(t, ctx, st, ent)
	})
	t.Run("refuses_to_prune_lower_gen_exceeding_max_file_bytes", func(t *testing.T) {
		verifyPruneRefusesOversizedLower(t, ctx, dir, st, ent)
	})
	t.Run("prunes_clean_lower_gen_when_strictly_superseded_by_healthy_highest", func(t *testing.T) {
		verifyPruneAllowsCleanLower(t, ctx, st, ent)
	})
	t.Run("post_prune_seq_gt_1_refuses_recreate_without_o_creat", func(t *testing.T) {
		verifyPostPruneSeqGt1RefusesRecreate(t, ctx, dir, st, ent)
	})
	t.Run("corrupt_lower_bitrot_on_commit_started_or_streaming_refuses_prune_but_aborted_prefix_prunes", func(t *testing.T) {
		verifyCorruptLowerFailClosedAndAbortedPrefixPrune(t, ctx, dir, st, ent)
	})
	t.Run("commit_barrier_mutex_blocks_dual_commit_started_and_allows_clean_aborted_peer", func(t *testing.T) {
		verifyCommitBarrierMutualExclusion(t, ctx, st, ent)
	})
	t.Run("concurrent_prune_superseded_vs_commit_started", func(t *testing.T) {
		verifyConcurrentPruneVsCommitStarted(t, ctx, st, ent)
	})
}

func verifyConcurrentPruneVsCommitStarted(t *testing.T, ctx context.Context, st *store.WALJournalStore, ent ports.Entropy) {
	t.Helper()
	for range 16 {
		id, _ := security.NewOperationIDFrom(ent)
		g1 := tck.MustV2JournalChainGen(t, id, 1)
		g2 := tck.MustV2JournalChainGen(t, id, 2)
		if err := appendAllWALRecords(ctx, st, append(slices.Clone(g1[:3]), g2[:2]...)); err != nil {
			t.Fatal(err)
		}
		var pruneErr, commitErr error
		_ = conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
			if gErr := n.Go(func(c context.Context) error { pruneErr = st.PruneSupersededGeneration(c, id, 1); return nil }); gErr != nil {
				return gErr
			}
			return n.Go(func(c context.Context) error { commitErr = st.Append(c, g1[3]); return nil })
		})
		if pruneErr == nil && commitErr == nil {
			t.Fatal("PruneSupersededGeneration and stale CommitStarted both succeeded under stripe lock")
		}
		if pruneErr == nil && !errors.Is(commitErr, ports.ErrRevisionConflict) {
			t.Fatalf("after prune succeeded, CommitStarted = %v, want ErrRevisionConflict", commitErr)
		}
		if commitErr == nil && !errors.Is(pruneErr, ports.ErrRevisionConflict) {
			t.Fatalf("after CommitStarted succeeded, PruneSupersededGeneration = %v, want ErrRevisionConflict", pruneErr)
		}
	}
}

func verifyPruneRefusesCommitAndHighest(t *testing.T, ctx context.Context, st *store.WALJournalStore, ent ports.Entropy) {
	t.Helper()
	id, _ := security.NewOperationIDFrom(ent)
	g1 := tck.MustV2JournalChainGen(t, id, 1)
	g2 := tck.MustV2JournalChainGen(t, id, 2)[:2]
	// g2 starts while g1 is Verifying, then stale g1 wins CommitStarted before pruning.
	seq := append(append(slices.Clone(g1[:3]), g2...), g1[3])
	if err := appendAllWALRecords(ctx, st, seq); err != nil {
		t.Fatal(err)
	}
	if err := st.PruneSupersededGeneration(ctx, id, 1); !errors.Is(err, ports.ErrRevisionConflict) {
		t.Fatalf("PruneSupersededGeneration(CommitStarted lo) = %v, want ErrRevisionConflict", err)
	}
	if err := st.PruneSupersededGeneration(ctx, id, 2); !errors.Is(err, ports.ErrRevisionConflict) {
		t.Fatalf("PruneSupersededGeneration(highest) = %v, want ErrRevisionConflict", err)
	}
	snaps, err := st.LoadGenerations(ctx, id)
	if err != nil || len(snaps) != 2 {
		t.Fatalf("refused prunes must leave both generations intact: snaps=%d err=%v", len(snaps), err)
	}
}

func verifyPruneRefusesOversizedLower(t *testing.T, ctx context.Context, dir string, st *store.WALJournalStore, ent ports.Entropy) {
	t.Helper()
	id, _ := security.NewOperationIDFrom(ent)
	g1 := tck.MustV2JournalChainGen(t, id, 1)[:2]
	g2 := tck.MustV2JournalChainGen(t, id, 2)
	if err := appendAllWALRecords(ctx, st, append(slices.Clone(g1), g2...)); err != nil {
		t.Fatal(err)
	}
	rel1, _ := st.JournalGenerationFile(id, 1)
	full1 := filepath.Join(dir, filepath.FromSlash(rel1.String()))
	if err := os.WriteFile(full1, bytes.Repeat([]byte("A"), 8192), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := st.PruneSupersededGeneration(ctx, id, 1); !errors.Is(err, ports.ErrRevisionConflict) {
		t.Fatalf("PruneSupersededGeneration(oversized lo) = %v, want ErrRevisionConflict", err)
	}
	if _, stErr := os.Stat(full1); stErr != nil {
		t.Fatalf("oversized lower gen must NOT be deleted: %v", stErr)
	}
}

func verifyPruneAllowsCleanLower(t *testing.T, ctx context.Context, st *store.WALJournalStore, ent ports.Entropy) {
	t.Helper()
	id, _ := security.NewOperationIDFrom(ent)
	g1 := tck.MustV2JournalChainGen(t, id, 1)[:2]
	g2 := tck.MustV2JournalChainGen(t, id, 2)
	if err := appendAllWALRecords(ctx, st, append(slices.Clone(g1), g2...)); err != nil {
		t.Fatal(err)
	}
	if err := st.PruneSupersededGeneration(ctx, id, 1); err != nil {
		t.Fatalf("PruneSupersededGeneration(clean lo) = %v, want nil", err)
	}
	if err := st.PruneSupersededGeneration(ctx, id, 1); !errors.Is(err, ports.ErrNotFound) {
		t.Fatalf("repeat PruneSupersededGeneration(1) = %v, want ErrNotFound", err)
	}
	if err := st.PruneSupersededGeneration(ctx, id, 2); !errors.Is(err, ports.ErrRevisionConflict) {
		t.Fatalf("PruneSupersededGeneration(only remaining highest) = %v, want ErrRevisionConflict", err)
	}
}

func verifyPostPruneSeqGt1RefusesRecreate(t *testing.T, ctx context.Context, dir string, st *store.WALJournalStore, ent ports.Entropy) {
	t.Helper()
	id, _ := security.NewOperationIDFrom(ent)
	g1 := tck.MustV2JournalChainGen(t, id, 1)
	g2 := tck.MustV2JournalChainGen(t, id, 2)
	if err := appendAllWALRecords(ctx, st, append(slices.Clone(g1[:2]), g2...)); err != nil {
		t.Fatal(err)
	}
	if err := st.Append(ctx, g1[0]); !errors.Is(err, ports.ErrRevisionConflict) {
		t.Fatalf("duplicate Seq==1 Append = %v, want ErrRevisionConflict", err)
	}
	if err := st.PruneSupersededGeneration(ctx, id, 1); err != nil {
		t.Fatalf("PruneSupersededGeneration(1): %v", err)
	}
	// Stale lower-gen peer attempting Seq > 1 after prune MUST fail closed and NEVER recreate g1.wal.
	for _, staleRec := range g1[2:] {
		if err := st.Append(ctx, staleRec); !errors.Is(err, ports.ErrRevisionConflict) {
			t.Fatalf("post-prune Append(seq=%d kind=%s) = %v, want ErrRevisionConflict", staleRec.Seq(), staleRec.Kind(), err)
		}
	}
	rel1, _ := st.JournalGenerationFile(id, 1)
	if _, stErr := os.Stat(filepath.Join(dir, filepath.FromSlash(rel1.String()))); !errors.Is(stErr, os.ErrNotExist) {
		t.Fatalf("pruned g1.wal must NOT be recreated: stat err=%v", stErr)
	}
}

func verifyCorruptLowerFailClosedAndAbortedPrefixPrune(t *testing.T, ctx context.Context, dir string, st *store.WALJournalStore, ent ports.Entropy) {
	t.Helper()
	// Case A: g1 has Init + Chunk + Verified + bit-rotted CommitStarted -> MUST refuse prune.
	idBitRot, _ := security.NewOperationIDFrom(ent)
	g1 := tck.MustV2JournalChainGen(t, idBitRot, 1)
	g2 := tck.MustV2JournalChainGen(t, idBitRot, 2)[:2]
	seq := append(append(slices.Clone(g1[:3]), g2...), g1[3])
	if err := appendAllWALRecords(ctx, st, seq); err != nil {
		t.Fatal(err)
	}
	rel1, _ := st.JournalGenerationFile(idBitRot, 1)
	full1 := filepath.Join(dir, filepath.FromSlash(rel1.String()))
	raw, err := os.ReadFile(full1)
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.Split(bytes.TrimSuffix(raw, []byte{'\n'}), []byte{'\n'})
	lines[3] = []byte("v1:deadbeef:{\"bitrot_commit_started\":true}")
	if err := os.WriteFile(full1, append(bytes.Join(lines, []byte{'\n'}), '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := st.PruneSupersededGeneration(ctx, idBitRot, 1); !errors.Is(err, ports.ErrRevisionConflict) {
		t.Fatalf("bit-rotted lower CommitStarted must NOT prune: got %v, want ErrRevisionConflict", err)
	}

	// Case B: g1 has Init + trailing corrupt bytes (non-Aborted prefix) -> MUST refuse prune.
	idStreamCorrupt, _ := security.NewOperationIDFrom(ent)
	g1s := tck.MustV2JournalChainGen(t, idStreamCorrupt, 1)[:1]
	g2s := tck.MustV2JournalChainGen(t, idStreamCorrupt, 2)
	if err := appendAllWALRecords(ctx, st, append(slices.Clone(g1s), g2s...)); err != nil {
		t.Fatal(err)
	}
	rel1s, _ := st.JournalGenerationFile(idStreamCorrupt, 1)
	full1s := filepath.Join(dir, filepath.FromSlash(rel1s.String()))
	raw1s, _ := os.ReadFile(full1s)
	if err := os.WriteFile(full1s, append(raw1s, []byte("v1:badc0ffe:{\"torn\":true}\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := st.PruneSupersededGeneration(ctx, idStreamCorrupt, 1); !errors.Is(err, ports.ErrRevisionConflict) {
		t.Fatalf("non-Aborted corrupt lower gen must NOT prune: got %v, want ErrRevisionConflict", err)
	}

	// Case C: g1 has Init + pre-commit Aborted + trailing corrupt garbage -> provably pre-commit Aborted, safely prunable.
	idAbortedCorrupt, _ := security.NewOperationIDFrom(ent)
	g2a := tck.MustV2JournalChainGen(t, idAbortedCorrupt, 2)
	g1Init := tck.MustV2JournalChainGen(t, idAbortedCorrupt, 1)[0]
	initSt, _, _, err := fsm.RecoverTransferFromJournal([]fsm.TransferJournalRecord{g1Init})
	if err != nil {
		t.Fatal(err)
	}
	_, abEffs, _, err := fsm.TransitionTransfer(initSt, fsm.TransferInputAbort("user_abort"))
	if err != nil {
		t.Fatal(err)
	}
	abRec, ok := abEffs[0].Record().Get()
	if !ok {
		t.Fatal("missing Aborted record")
	}
	if err := appendAllWALRecords(ctx, st, append([]fsm.TransferJournalRecord{g1Init, abRec}, g2a...)); err != nil {
		t.Fatal(err)
	}
	rel1a, _ := st.JournalGenerationFile(idAbortedCorrupt, 1)
	full1a := filepath.Join(dir, filepath.FromSlash(rel1a.String()))
	raw1a, _ := os.ReadFile(full1a)
	if err := os.WriteFile(full1a, append(raw1a, []byte("v1:badc0ffe:{\"post_abort_junk\":true}\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := st.PruneSupersededGeneration(ctx, idAbortedCorrupt, 1); err != nil {
		t.Fatalf("corrupt lower gen with proven pre-commit Aborted prefix should prune cleanly: %v", err)
	}
}

func verifyCommitBarrierMutualExclusion(t *testing.T, ctx context.Context, st *store.WALJournalStore, ent ports.Entropy) {
	t.Helper()
	// Concurrent g1 and g2 racing on CommitStarted: at most ONE may succeed.
	idRace, _ := security.NewOperationIDFrom(ent)
	g1 := tck.MustV2JournalChainGen(t, idRace, 1)
	g2 := tck.MustV2JournalChainGen(t, idRace, 2)
	if err := appendAllWALRecords(ctx, st, append(slices.Clone(g1[:3]), g2[:3]...)); err != nil {
		t.Fatal(err)
	}
	var err1, err2 error
	_ = conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(c context.Context) error { err1 = st.Append(c, g1[3]); return nil }); gErr != nil {
			return gErr
		}
		return n.Go(func(c context.Context) error { err2 = st.Append(c, g2[3]); return nil })
	})
	if (err1 == nil) == (err2 == nil) {
		t.Fatalf("exactly one CommitStarted must succeed under exclusive lock: err1=%v err2=%v", err1, err2)
	}
	if err1 != nil && !errors.Is(err1, ports.ErrRevisionConflict) {
		t.Fatalf("rejected g1 CommitStarted = %v, want ErrRevisionConflict", err1)
	}
	if err2 != nil && !errors.Is(err2, ports.ErrRevisionConflict) {
		t.Fatalf("rejected g2 CommitStarted = %v, want ErrRevisionConflict", err2)
	}

	// Cleanly aborted after CommitStarted ([..., CommitStarted, Aborted]) allows g2 CommitStarted,
	// while g1 itself remains unprunable as forensic commit-attempt evidence.
	idNotApp, _ := security.NewOperationIDFrom(ent)
	n1 := tck.MustV2JournalChainGen(t, idNotApp, 1)
	n2 := tck.MustV2JournalChainGen(t, idNotApp, 2)
	if err := appendAllWALRecords(ctx, st, n1[:4]); err != nil {
		t.Fatal(err)
	}
	abAfterNotApp, err := fsm.NewTransferJournalRecord(fsm.TransferJournalRecordSpec{
		Version: n1[3].Version(), Generation: n1[3].Generation(), Seq: n1[3].Seq() + 1,
		Kind: fsm.JournalRecordAborted, TransferID: n1[3].TransferID(), TotalBytes: n1[3].TotalBytes(),
		PrevDigest: algebraic.Some(n1[3].RecordDigest()),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Append(ctx, abAfterNotApp); err != nil {
		t.Fatal(err)
	}
	if err := appendAllWALRecords(ctx, st, n2); err != nil {
		t.Fatalf("g2 CommitStarted after g1 [CommitStarted, Aborted] should succeed: %v", err)
	}
	if err := st.PruneSupersededGeneration(ctx, idNotApp, 1); !errors.Is(err, ports.ErrRevisionConflict) {
		t.Fatalf("PruneSupersededGeneration(g1 with CommitStarted->Aborted) = %v, want ErrRevisionConflict", err)
	}
}

func TestWALSameGenConflictAndSeq1NoResurrection(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	_, rootDir := newPrivateStoreRoot(t)
	st, err := store.NewWALJournalStore(store.JournalStoreSpec{
		ScopedFS: osfs.NewScopedRootFS(),
		RootDir:  rootDir,
	})
	if err != nil {
		t.Fatalf("NewWALJournalStore: %v", err)
	}
	ent := tck.NewDeterministicEntropy(211)

	// 1. Same-generation concurrent CommitStarted/Verified/Aborted are rejected under the stripe lock.
	id, _ := security.NewOperationIDFrom(ent)
	chain := tck.MustV2JournalChainGen(t, id, 1) // Init(1), Chunk(2), Verified(3), CommitStarted(4), Committed(5)
	if err := appendAllWALRecords(ctx, st, chain); err != nil {
		t.Fatalf("Append(chain): %v", err)
	}
	if err := st.Append(ctx, chain[2]); !errors.Is(err, ports.ErrRevisionConflict) {
		t.Fatalf("duplicate Verified after Committed = %v, want ErrRevisionConflict", err)
	}
	if err := st.Append(ctx, chain[3]); !errors.Is(err, ports.ErrRevisionConflict) {
		t.Fatalf("duplicate CommitStarted after Committed = %v, want ErrRevisionConflict", err)
	}

	// Same-gen stale pre-commit Aborted (same Seq as CommitStarted) must be rejected while committing.
	idAbort, _ := security.NewOperationIDFrom(ent)
	cAbort := tck.MustV2JournalChainGen(t, idAbort, 1)
	if err := appendAllWALRecords(ctx, st, cAbort[:4]); err != nil {
		t.Fatalf("Append(cAbort[:4]): %v", err)
	}
	staleAbort, err := fsm.NewTransferJournalRecord(fsm.TransferJournalRecordSpec{
		Version: cAbort[2].Version(), Generation: 1, Seq: cAbort[2].Seq() + 1,
		Kind: fsm.JournalRecordAborted, TransferID: idAbort, TotalBytes: cAbort[2].TotalBytes(),
		PrevDigest: algebraic.Some(cAbort[2].RecordDigest()),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Append(ctx, staleAbort); !errors.Is(err, ports.ErrRevisionConflict) {
		t.Fatalf("stale same-gen Aborted during CommitStarted = %v, want ErrRevisionConflict", err)
	}

	// 2. Concurrent same-gen CommitStarted: strictly one wins, and the WAL stays logically valid.
	idRace, _ := security.NewOperationIDFrom(ent)
	cRace := tck.MustV2JournalChainGen(t, idRace, 1)
	if err := appendAllWALRecords(ctx, st, cRace[:3]); err != nil {
		t.Fatal(err)
	}
	var e1, e2 error
	_ = conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(c context.Context) error { e1 = st.Append(c, cRace[3]); return nil }); gErr != nil {
			return gErr
		}
		return n.Go(func(c context.Context) error { e2 = st.Append(c, cRace[3]); return nil })
	})
	if (e1 == nil) == (e2 == nil) {
		t.Fatalf("same-gen CommitStarted race: e1=%v e2=%v, want strictly one winner", e1, e2)
	}
	if recs, lErr := st.Load(ctx, idRace); lErr != nil {
		t.Fatalf("Load after same-gen race = %v", lErr)
	} else if _, _, _, rErr := fsm.RecoverTransferFromJournal(recs); rErr != nil {
		t.Fatalf("WAL corrupted after same-gen race: %v", rErr)
	}

	// 3. Delayed Seq==1 Init cannot resurrect a pruned/lower generation once a higher generation exists.
	idRes, _ := security.NewOperationIDFrom(ent)
	g1 := tck.MustV2JournalChainGen(t, idRes, 1)
	g2 := tck.MustV2JournalChainGen(t, idRes, 2)
	if err := st.Append(ctx, g1[0]); err != nil {
		t.Fatal(err)
	}
	if err := st.Append(ctx, g2[0]); err != nil {
		t.Fatal(err)
	}
	if err := st.PruneSupersededGeneration(ctx, idRes, 1); err != nil {
		t.Fatalf("PruneSupersededGeneration(1): %v", err)
	}
	if err := st.Append(ctx, g1[0]); !errors.Is(err, ports.ErrRevisionConflict) {
		t.Fatalf("delayed Seq==1 resurrection of pruned g1 = %v, want ErrRevisionConflict", err)
	}

	// 4. Seq==1 Init for a higher generation must be rejected when an existing generation is
	// Committed, UncertainCommit, or unsafe-corrupt (preventing dual-gen split-brain poisoning).
	verifySeq1RejectsUnsafeExistingGen(t, ctx, rootDir.String(), st, ent)
}

func verifySeq1RejectsUnsafeExistingGen(t *testing.T, ctx context.Context, rootDir string, st *store.WALJournalStore, ent ports.Entropy) {
	t.Helper()
	for _, tc := range []struct {
		name    string
		prefix  int
		corrupt bool
	}{
		{name: "committed_g1", prefix: 5},
		{name: "uncertain_commit_g1", prefix: 4},
		{name: "unsafe_corrupt_g1", prefix: 1, corrupt: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			idSB, _ := security.NewOperationIDFrom(ent)
			c1 := tck.MustV2JournalChainGen(t, idSB, 1)
			c2 := tck.MustV2JournalChainGen(t, idSB, 2)
			if err := appendAllWALRecords(ctx, st, c1[:tc.prefix]); err != nil {
				t.Fatal(err)
			}
			if tc.corrupt {
				rel1, _ := st.JournalGenerationFile(idSB, 1)
				full1 := filepath.Join(rootDir, filepath.FromSlash(rel1.String()))
				raw, rErr := os.ReadFile(full1)
				if rErr != nil {
					t.Fatal(rErr)
				}
				if wErr := os.WriteFile(full1, append(raw, []byte("v1:badc0ffe:{\"torn\":true}\n")...), 0o600); wErr != nil {
					t.Fatal(wErr)
				}
			}
			if err := st.Append(ctx, c2[0]); !errors.Is(err, ports.ErrRevisionConflict) {
				t.Fatalf("Append(g2 Init) over %s = %v, want ErrRevisionConflict", tc.name, err)
			}
			snaps, lErr := st.LoadGenerations(ctx, idSB)
			if lErr != nil || len(snaps) != 1 || snaps[0].Generation() != 1 {
				t.Fatalf("rejected g2 Init must not create g2.wal: snaps=%d err=%v", len(snaps), lErr)
			}
		})
	}
}
