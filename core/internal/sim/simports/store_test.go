package simports

import (
	"context"
	"errors"
	"slices"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
)

func mustTestUploadDest(t *testing.T, raw string) fsm.TransferDest {
	t.Helper()
	rp, err := pathalg.ParseRemotePath(raw)
	if err != nil {
		t.Fatalf("ParseRemotePath(%q): %v", raw, err)
	}
	dest, err := fsm.NewUploadDest(rp)
	if err != nil {
		t.Fatalf("NewUploadDest(%q): %v", raw, err)
	}
	return dest
}

func buildTestJournalRecords(t *testing.T, spec fsm.TransferMetaSpec, abort bool) []fsm.TransferJournalRecord {
	t.Helper()
	meta, err := fsm.NewTransferMeta(spec)
	if err != nil {
		t.Fatalf("NewTransferMeta: %v", err)
	}
	initSt, err := fsm.NewTransferState(meta)
	if err != nil {
		t.Fatalf("NewTransferState: %v", err)
	}
	st, effs, _, err := fsm.TransitionTransfer(initSt, fsm.TransferInputStart())
	if err != nil {
		t.Fatalf("TransitionTransfer(start): %v", err)
	}
	recs := collectEffectRecords(effs)
	if abort {
		_, aEffs, _, err := fsm.TransitionTransfer(st, fsm.TransferInputAbort("pre-commit abort"))
		if err != nil {
			t.Fatalf("TransitionTransfer(abort): %v", err)
		}
		recs = append(recs, collectEffectRecords(aEffs)...)
	}
	return recs
}

func collectEffectRecords(effs []fsm.TransferEffect) []fsm.TransferJournalRecord {
	out := make([]fsm.TransferJournalRecord, 0, len(effs))
	for _, ef := range effs {
		if rec, ok := ef.Record().Get(); ok {
			out = append(out, rec)
		}
	}
	return out
}

func appendTestRecords(t *testing.T, ctx context.Context, js *JournalStore, recs []fsm.TransferJournalRecord) {
	t.Helper()
	for _, rec := range recs {
		if err := js.Append(ctx, rec); err != nil {
			t.Fatalf("Append: %v", err)
		}
	}
}

func assertJournalGenerations(t *testing.T, ctx context.Context, js *JournalStore, id security.OperationID, want []uint64) {
	t.Helper()
	snaps, err := js.LoadGenerations(ctx, id)
	if err != nil {
		t.Fatalf("LoadGenerations: %v", err)
	}
	got := make([]uint64, len(snaps))
	for i, s := range snaps {
		got[i] = s.Generation()
	}
	if !slices.Equal(got, want) {
		t.Fatalf("generations = %v, want %v", got, want)
	}
}

func TestJournalStore_PruneSupersededCorruptLowerIdentityChecks(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	id, err := security.ParseOperationID("op-sim-prune-id-1")
	if err != nil {
		t.Fatalf("ParseOperationID: %v", err)
	}
	destA := mustTestUploadDest(t, "/srv/a.bin")
	destB := mustTestUploadDest(t, "/srv/b.bin")
	dig1 := algebraic.Some(security.DigestBytes([]byte("digest-1")))
	dig2 := algebraic.Some(security.DigestBytes([]byte("digest-2")))
	noDig := algebraic.None[security.Digest]()

	baseSpec := func(gen uint64, dest fsm.TransferDest, total uint64, dig algebraic.Option[security.Digest]) fsm.TransferMetaSpec {
		return fsm.TransferMetaSpec{
			TransferID:     id,
			Dest:           dest,
			TotalBytes:     total,
			ExpectedDigest: dig,
			JournalVersion: fsm.JournalVersionV2,
			Generation:     gen,
		}
	}

	mismatchCases := []struct {
		name   string
		loSpec fsm.TransferMetaSpec
		hiSpec fsm.TransferMetaSpec
	}{
		{"mismatched_dest", baseSpec(1, destB, 8, noDig), baseSpec(2, destA, 8, noDig)},
		{"mismatched_total_bytes", baseSpec(1, destA, 16, noDig), baseSpec(2, destA, 8, noDig)},
		{"mismatched_expected_digest_some_vs_some", baseSpec(1, destA, 8, dig1), baseSpec(2, destA, 8, dig2)},
		{"mismatched_expected_digest_some_vs_none", baseSpec(1, destA, 8, dig1), baseSpec(2, destA, 8, noDig)},
		{"mismatched_expected_digest_none_vs_some", baseSpec(1, destA, 8, noDig), baseSpec(2, destA, 8, dig1)},
	}
	for _, tc := range mismatchCases {
		t.Run(tc.name, func(t *testing.T) {
			js := NewJournalStore()
			appendTestRecords(t, ctx, js, buildTestJournalRecords(t, tc.loSpec, true))
			js.CorruptGeneration(id, 1, errors.New("corrupt tail"))
			appendTestRecords(t, ctx, js, buildTestJournalRecords(t, tc.hiSpec, false))

			if pErr := js.PruneSupersededGeneration(ctx, id, 1); !errors.Is(pErr, ports.ErrRevisionConflict) {
				t.Fatalf("PruneSupersededGeneration(1) = %v, want ErrRevisionConflict", pErr)
			}
			assertJournalGenerations(t, ctx, js, id, []uint64{1, 2})
		})
	}

	t.Run("non_target_corrupt_g1_mismatch_blocks_healthy_g2", func(t *testing.T) {
		js := NewJournalStore()
		appendTestRecords(t, ctx, js, buildTestJournalRecords(t, baseSpec(1, destB, 8, noDig), true))
		js.CorruptGeneration(id, 1, errors.New("corrupt tail"))
		appendTestRecords(t, ctx, js, buildTestJournalRecords(t, baseSpec(2, destA, 8, noDig), false))
		appendTestRecords(t, ctx, js, buildTestJournalRecords(t, baseSpec(3, destA, 8, noDig), false))

		if pErr := js.PruneSupersededGeneration(ctx, id, 2); !errors.Is(pErr, ports.ErrRevisionConflict) {
			t.Fatalf("PruneSupersededGeneration(2) = %v, want ErrRevisionConflict", pErr)
		}
		assertJournalGenerations(t, ctx, js, id, []uint64{1, 2, 3})
	})

	for _, tc := range []struct {
		name string
		dig  algebraic.Option[security.Digest]
	}{
		{"matching_identity_no_digest", noDig},
		{"matching_identity_with_digest", dig1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			js := NewJournalStore()
			appendTestRecords(t, ctx, js, buildTestJournalRecords(t, baseSpec(1, destA, 8, tc.dig), true))
			js.CorruptGeneration(id, 1, errors.New("corrupt tail"))
			appendTestRecords(t, ctx, js, buildTestJournalRecords(t, baseSpec(2, destA, 8, tc.dig), false))

			if pErr := js.PruneSupersededGeneration(ctx, id, 1); pErr != nil {
				t.Fatalf("PruneSupersededGeneration(1) = %v, want nil", pErr)
			}
			assertJournalGenerations(t, ctx, js, id, []uint64{2})
		})
	}
}
