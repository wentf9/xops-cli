package actor

import (
	"math"
	"testing"
)

func TestRingQueueNextCapAndGrowOverflowGuard(t *testing.T) {
	// Simulate 32-bit signed int boundary (maxCap = math.MaxInt32 = 2^31 - 1).
	const maxInt32 = math.MaxInt32
	cases := []struct {
		cur    int
		maxCap int
		want   int
		wantOK bool
	}{
		{0, maxInt32, ringInitCap, true},
		{4, maxInt32, ringInitCap, true},
		{ringInitCap, maxInt32, 16, true},
		{1 << 29, maxInt32, 1 << 30, true},
		{1 << 30, maxInt32, maxInt32, true}, // pre-fix: (1<<30)*2 overflowed Int32 -> -2^31 -> shrunk to 8!
		{maxInt32 - 1, maxInt32, maxInt32, true},
		{maxInt32, maxInt32, 0, false},
		{-1, maxInt32, 0, false},
		{0, ringInitCap - 1, 0, false},
	}
	for _, tc := range cases {
		got, ok := nextRingCap(tc.cur, tc.maxCap)
		if ok != tc.wantOK || got != tc.want {
			t.Fatalf("nextRingCap(%d, %d) = (%d, %v), want (%d, %v)", tc.cur, tc.maxCap, got, ok, tc.want, tc.wantOK)
		}
		if ok && (got <= tc.cur || got > tc.maxCap) {
			t.Fatalf("nextRingCap(%d, %d) = %d violated cur < next <= maxCap", tc.cur, tc.maxCap, got)
		}
	}

	// Zero-sized struct{} ringQueue grows cleanly up to capped maxCap and panics cleanly on exhaustion.
	var q ringQueue[struct{}]
	q.buf = make([]struct{}, 1<<30)
	q.count = 1 << 30
	q.growWithMax(maxInt32)
	if len(q.buf) != maxInt32 || q.count != 1<<30 {
		t.Fatalf("growWithMax(MaxInt32) produced len=%d count=%d, want len=%d count=%d", len(q.buf), q.count, maxInt32, 1<<30)
	}

	q.count = maxInt32
	panicked := false
	func() {
		defer func() {
			if recover() != nil {
				panicked = true
			}
		}()
		q.growWithMax(maxInt32)
	}()
	if !panicked {
		t.Fatal("growWithMax at cap == maxCap must panic instead of shrinking or corrupting ringQueue")
	}

	// Overflow-free tailIndex near MaxInt32 wrap boundary.
	head := maxInt32 - 5
	count := maxInt32 - 3
	gotTail := tailIndex(head, count, maxInt32)
	wantTail := int((int64(head) + int64(count)) % int64(maxInt32))
	if gotTail != wantTail {
		t.Fatalf("tailIndex(%d, %d, %d) = %d, want %d", head, count, maxInt32, gotTail, wantTail)
	}
}

func TestRingQueuePopAllClearsUnusedDstTail(t *testing.T) {
	var q ringQueue[*panicCtrlPayload]
	for range 5 {
		q.push(&panicCtrlPayload{tag: "batch1"})
	}
	dst := q.popAll(nil)
	if len(dst) != 5 || cap(dst) < 5 {
		t.Fatalf("batch1 len=%d cap=%d, want 5", len(dst), cap(dst))
	}

	// Reuse dst with smaller batch: unused tail dst[1:cap(dst)] must be zeroed.
	q.push(&panicCtrlPayload{tag: "batch2"})
	dst = q.popAll(dst)
	if len(dst) != 1 || dst[0].tag != "batch2" {
		t.Fatalf("batch2 = %v, want [batch2]", dst)
	}
	if hasNonNilCtrlSlot(dst[len(dst):cap(dst)]) {
		t.Fatal("popAll retained stale pointers in reused dst[len(out):cap(dst)]")
	}

	// Reuse dst[:0] on empty queue: entire backing array must be zeroed.
	dst = q.popAll(dst[:0])
	if len(dst) != 0 {
		t.Fatalf("empty popAll len = %d, want 0", len(dst))
	}
	if hasNonNilCtrlSlot(dst[:cap(dst)]) {
		t.Fatal("empty popAll retained stale pointers in dst[:cap(dst)]")
	}

	// Reallocation path (cap(dst) < q.count): old dst backing array must be cleared.
	q.push(&panicCtrlPayload{tag: "seed"})
	dst = q.popAll(dst)
	oldBacking := dst[:cap(dst)]
	for range cap(dst) + 4 {
		q.push(&panicCtrlPayload{tag: "grow"})
	}
	dst = q.popAll(dst)
	if len(dst) != len(oldBacking)+4 {
		t.Fatalf("grown popAll len = %d, want %d", len(dst), len(oldBacking)+4)
	}
	if hasNonNilCtrlSlot(oldBacking) {
		t.Fatal("popAll retained stale pointers in superseded dst backing array")
	}
}
