package agent_test

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/vault/agent"
	"github.com/wentf9/xops-cli/internal/host/vault/offline"
	"go.uber.org/goleak"
)

func fillInactiveFreshBarriers(t *testing.T, ctx context.Context, cli *agent.Client, count int, tag byte) {
	t.Helper()
	for i := range count {
		var id [32]byte
		id[0] = tag
		binary.BigEndian.PutUint32(id[1:5], uint32(i+1))
		if err := cli.EvictAtEpoch(ctx, id, 2); err != nil {
			t.Fatalf("EvictAtEpoch(%d): %v", i, err)
		}
	}
}

func TestAgent_EvictAllTransientBarrierBlocksDelayedStoreWithoutWedgingReunlock(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	clk := newDetClock(time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC))
	const ioTimeout = 5 * time.Second

	var emptyCalls atomic.Int32
	srv, err := agent.NewServer(agent.ServerSpec{
		Clock:     clk,
		IOTimeout: ioTimeout,
		OnEmpty:   func() { emptyCalls.Add(1) },
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer func() { _ = srv.Close() }()

	dialer := newPipeDialer(t, srv, true)
	defer dialer.Wait()
	cli, err := agent.NewClient(dialer, 2*time.Second)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	keyA := offline.SessionKey{VaultID: testVaultID("evictall-a"), DEKKeyID: "dek-a", Epoch: 1}
	keyB := offline.SessionKey{VaultID: testVaultID("evictall-b"), DEKKeyID: "dek-b", Epoch: 1}
	keyC := offline.SessionKey{VaultID: testVaultID("evictall-c"), DEKKeyID: "dek-c", Epoch: 0}
	if err := cli.Store(ctx, keyA, testDEK(0xA1), []string{"offline"}, time.Hour); err != nil {
		t.Fatalf("Store(A): %v", err)
	}
	if err := cli.Store(ctx, keyC, testDEK(0xC1), []string{"offline"}, time.Hour); err != nil {
		t.Fatalf("Store(C): %v", err)
	}

	// Execute EvictAll over an unbuffered pipe and insert concurrent Store(B) before tryNotifyEmpty()
	// so the daemon stays alive (simulating real multi-vault daemon survival after EvictAll).
	cEnd, sEnd := newPipePair()
	n, err := conc.NewNursery(context.Background())
	if err != nil {
		t.Fatalf("NewNursery: %v", err)
	}
	evictDone := make(chan struct{})
	if err := n.Go(func(context.Context) error {
		defer close(evictDone)
		srv.HandleConn(ctx, sEnd)
		return nil
	}); err != nil {
		t.Fatalf("Nursery.Go: %v", err)
	}
	if _, err := cEnd.Write(buildRawFrame(agent.ProtocolMagic, agent.ProtocolVersion, 5, nil)); err != nil {
		t.Fatalf("Write(EvictAll): %v", err)
	}
	waitUntilEntryCount(t, srv, 0)
	if err := cli.Store(ctx, keyB, testDEK(0xB1), []string{"offline"}, time.Hour); err != nil {
		t.Fatalf("concurrent Store(B): %v", err)
	}
	resp, rErr := io.ReadAll(cEnd)
	_ = cEnd.Close()
	<-evictDone
	if err := n.Wait(); err != nil {
		t.Fatalf("Nursery.Wait: %v", err)
	}
	if rErr != nil || len(resp) != 15 || resp[10] != 1 {
		t.Fatalf("EvictAll response = (len=%d err=%v), want statusOK(1)", len(resp), rErr)
	}
	if emptyCalls.Load() != 0 {
		t.Fatalf("daemon must stay alive after concurrent Store(B), emptyCalls=%d", emptyCalls.Load())
	}

	// Within ioTimeout, delayed opStore at the evicted epochs (both 1 and 0) MUST be rejected as stale.
	clk.Advance(time.Millisecond)
	if err := cli.Store(ctx, keyA, testDEK(0xA1), []string{"offline"}, time.Hour); !errors.Is(err, ports.ErrVaultLocked) || !errors.Is(err, ports.ErrRevisionConflict) {
		t.Fatalf("delayed Store(A, epoch=1) within ioTimeout = %v, want ErrVaultLocked+ErrRevisionConflict", err)
	}
	if err := cli.Store(ctx, keyC, testDEK(0xC1), []string{"offline"}, time.Hour); !errors.Is(err, ports.ErrVaultLocked) || !errors.Is(err, ports.ErrRevisionConflict) {
		t.Fatalf("delayed Store(C, epoch=0) within ioTimeout = %v, want ErrVaultLocked+ErrRevisionConflict", err)
	}

	// Rejected statusStale MUST NOT extend the transient expiry window.
	clk.Advance(ioTimeout - 2*time.Millisecond)
	if err := cli.Store(ctx, keyA, testDEK(0xA1), []string{"offline"}, time.Hour); !errors.Is(err, ports.ErrRevisionConflict) {
		t.Fatalf("Store(A, epoch=1) at ioTimeout-1ms = %v, want ErrRevisionConflict", err)
	}

	// Once ioTimeout elapses from EvictAll, re-unlocking A at diskSessionEpoch=1 and C at epoch=0 MUST succeed.
	clk.Advance(time.Millisecond)
	if err := cli.Store(ctx, keyA, testDEK(0xA2), []string{"offline"}, time.Hour); err != nil {
		t.Fatalf("re-unlock Store(A, epoch=1) after ioTimeout wedged: %v", err)
	}
	if err := cli.Store(ctx, keyC, testDEK(0xC2), []string{"offline"}, time.Hour); err != nil {
		t.Fatalf("re-unlock Store(C, epoch=0) after ioTimeout wedged: %v", err)
	}

	// Higher-epoch EvictAtEpoch(2) immediately subsumes an active transient block for epoch <= 1.
	if err := cli.EvictAll(ctx); err != nil {
		t.Fatalf("EvictAll(2): %v", err)
	}
	// Note: daemon stayed alive on second EvictAll only if onEmpty==nil; here onEmpty fires,
	// so test higher-epoch subsumption on a daemon with onEmpty == nil.
	srv2, err := agent.NewServer(agent.ServerSpec{Clock: clk, IOTimeout: ioTimeout})
	if err != nil {
		t.Fatalf("NewServer(2): %v", err)
	}
	defer func() { _ = srv2.Close() }()
	d2 := newPipeDialer(t, srv2, true)
	defer d2.Wait()
	cli2, _ := agent.NewClient(d2, 2*time.Second)
	if err := cli2.Store(ctx, keyA, testDEK(0xA1), []string{"offline"}, time.Hour); err != nil {
		t.Fatalf("srv2 Store(A): %v", err)
	}
	if err := cli2.EvictAll(ctx); err != nil {
		t.Fatalf("srv2 EvictAll: %v", err)
	}
	if err := cli2.EvictAtEpoch(ctx, keyA.VaultID, 2); err != nil {
		t.Fatalf("srv2 EvictAtEpoch(2): %v", err)
	}
	keyAE2 := keyA
	keyAE2.Epoch = 2
	if err := cli2.Store(ctx, keyAE2, testDEK(0xA3), []string{"offline"}, time.Hour); err != nil {
		t.Fatalf("Store(A, epoch=2) after EvictAtEpoch(2) = %v, want immediate nil", err)
	}
}

func TestAgent_EvictAllMaxUint64BlocksDelayedResurrectionAndUnblocksAfterTimeout(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	clk := newDetClock(time.Date(2026, 12, 25, 11, 0, 0, 0, time.UTC))
	const ioTimeout = 5 * time.Second

	srv, err := agent.NewServer(agent.ServerSpec{Clock: clk, IOTimeout: ioTimeout})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer func() { _ = srv.Close() }()
	dialer := newPipeDialer(t, srv, true)
	defer dialer.Wait()
	cli, err := agent.NewClient(dialer, 2*time.Second)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	keyMax := offline.SessionKey{VaultID: testVaultID("max-u64"), DEKKeyID: "dek-max", Epoch: math.MaxUint64}
	if err := cli.Store(ctx, keyMax, testDEK(0xFF), []string{"offline"}, time.Hour); err != nil {
		t.Fatalf("Store(MaxUint64): %v", err)
	}
	if err := cli.EvictAll(ctx); err != nil {
		t.Fatalf("EvictAll(MaxUint64): %v", err)
	}
	if srv.EntryCount() != 0 {
		t.Fatalf("EntryCount after EvictAll = %d, want 0", srv.EntryCount())
	}

	// Delayed opStore(MaxUint64) within ioTimeout MUST be rejected as stale (no silent bypass!).
	clk.Advance(time.Millisecond)
	if err := cli.Store(ctx, keyMax, testDEK(0xFF), []string{"offline"}, time.Hour); !errors.Is(err, ports.ErrVaultLocked) || !errors.Is(err, ports.ErrRevisionConflict) {
		t.Fatalf("delayed Store(MaxUint64) within ioTimeout = %v, want ErrVaultLocked+ErrRevisionConflict", err)
	}
	if srv.EntryCount() != 0 {
		t.Fatalf("delayed Store(MaxUint64) resurrected entry, EntryCount=%d", srv.EntryCount())
	}

	// After ioTimeout elapses, legitimate re-unlock at MaxUint64 MUST succeed.
	clk.Advance(ioTimeout)
	if err := cli.Store(ctx, keyMax, testDEK(0xFE), []string{"offline"}, time.Hour); err != nil {
		t.Fatalf("re-unlock Store(MaxUint64) after ioTimeout = %v, want nil", err)
	}
}

func TestAgent_Epoch0ReservesBarrierSlotAndSurvivesFullBarrierEvictAll(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	clk := newDetClock(time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC))
	const ioTimeout = 5 * time.Second

	srv, err := agent.NewServer(agent.ServerSpec{Clock: clk, IOTimeout: ioTimeout})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer func() { _ = srv.Close() }()
	dialer := newPipeDialer(t, srv, true)
	defer dialer.Wait()
	cli, err := agent.NewClient(dialer, 2*time.Second)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	// Fill 255 fresh barriers + 1 active epoch=0 vault (occupying the 256th barrier slot).
	fillInactiveFreshBarriers(t, ctx, cli, 255, 0xC1)
	zeroKey := offline.SessionKey{VaultID: testVaultID("epoch0-reserved"), DEKKeyID: "dek-z", Epoch: 0}
	if err := cli.Store(ctx, zeroKey, testDEK(0x31), []string{"offline"}, time.Hour); err != nil {
		t.Fatalf("Store(epoch=0) into 256th slot failed: %v", err)
	}

	// A 257th epoch=0 Store MUST fail closed because all 256 barrier slots are occupied.
	overflowKey := offline.SessionKey{VaultID: testVaultID("epoch0-overflow"), DEKKeyID: "dek-o", Epoch: 0}
	if err := cli.Store(ctx, overflowKey, testDEK(0x32), []string{"offline"}, time.Hour); err == nil {
		t.Fatal("257th Store(epoch=0) succeeded with 256 fresh barriers, want fail-closed error")
	}

	// EvictAll MUST succeed in-place (zero partial wipe) and protect zeroKey for ioTimeout.
	if err := cli.EvictAll(ctx); err != nil {
		t.Fatalf("EvictAll with reserved epoch=0 entry failed: %v", err)
	}
	if err := cli.Store(ctx, zeroKey, testDEK(0x31), []string{"offline"}, time.Hour); !errors.Is(err, ports.ErrRevisionConflict) {
		t.Fatalf("delayed Store(zeroKey, epoch=0) after EvictAll = %v, want ErrRevisionConflict", err)
	}

	// Once ioTimeout elapses, zeroKey's expired vacuous epoch=0 barrier is reclaimable AND re-unlockable.
	clk.Advance(ioTimeout)
	if err := cli.Store(ctx, zeroKey, testDEK(0x33), []string{"offline"}, time.Hour); err != nil {
		t.Fatalf("re-unlock Store(zeroKey, epoch=0) after ioTimeout = %v, want nil", err)
	}
}

func TestAgent_InactiveBarrierRetentionRefreshesOnExpiryFetchAndEvictZero(t *testing.T) {
	defer goleak.VerifyNone(t)
	const ioTimeout = 5 * time.Second
	const idleTTL = 10 * time.Minute

	cases := []struct {
		name       string
		deactivate func(t *testing.T, ctx context.Context, clk *detClock, srv *agent.Server, cli *agent.Client, key offline.SessionKey)
	}{
		{
			name: "SweepExpired",
			deactivate: func(t *testing.T, _ context.Context, clk *detClock, srv *agent.Server, _ *agent.Client, _ offline.SessionKey) {
				clk.Advance(idleTTL)
				if evicted := srv.SweepExpired(); evicted != 1 {
					t.Fatalf("SweepExpired = %d, want 1", evicted)
				}
			},
		},
		{
			name: "FetchRefreshThenLookupExpire",
			deactivate: func(t *testing.T, ctx context.Context, clk *detClock, _ *agent.Server, cli *agent.Client, key offline.SessionKey) {
				clk.Advance(idleTTL - time.Minute)
				dek, _, hit, err := cli.Fetch(ctx, key)
				clear(dek)
				if err != nil || !hit {
					t.Fatalf("Fetch refresh = (hit=%v, err=%v), want hit", hit, err)
				}
				clk.Advance(idleTTL)
				if unlocked, err := cli.Status(ctx, key); err != nil || unlocked {
					t.Fatalf("Status after refreshed TTL expiry = (%v, %v), want (false, nil)", unlocked, err)
				}
			},
		},
		{
			name: "EvictMinEpochZero",
			deactivate: func(t *testing.T, ctx context.Context, clk *detClock, _ *agent.Server, cli *agent.Client, key offline.SessionKey) {
				clk.Advance(idleTTL - time.Minute)
				if err := cli.Evict(ctx, key.VaultID); err != nil {
					t.Fatalf("Evict(minEpoch=0): %v", err)
				}
			},
		},
		{
			name: "EvictAtEpochLowerThanExisting",
			deactivate: func(t *testing.T, ctx context.Context, clk *detClock, _ *agent.Server, cli *agent.Client, key offline.SessionKey) {
				clk.Advance(idleTTL - time.Minute)
				if err := cli.EvictAtEpoch(ctx, key.VaultID, 3); err != nil {
					t.Fatalf("EvictAtEpoch(3): %v", err)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertInactiveBarrierRetained(t, tc.name, ioTimeout, idleTTL, tc.deactivate)
		})
	}
}

func assertInactiveBarrierRetained(
	t *testing.T,
	name string,
	ioTimeout, idleTTL time.Duration,
	deactivate func(t *testing.T, ctx context.Context, clk *detClock, srv *agent.Server, cli *agent.Client, key offline.SessionKey),
) {
	t.Helper()
	ctx := context.Background()
	clk := newDetClock(time.Date(2026, 12, 25, 13, 0, 0, 0, time.UTC))
	srv, err := agent.NewServer(agent.ServerSpec{Clock: clk, IOTimeout: ioTimeout})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer func() { _ = srv.Close() }()
	dialer := newPipeDialer(t, srv, true)
	defer dialer.Wait()
	cli, err := agent.NewClient(dialer, 2*time.Second)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	keyA := offline.SessionKey{VaultID: testVaultID("ret-" + name), DEKKeyID: "dek-a", Epoch: 5}
	if err := cli.Store(ctx, keyA, testDEK(0x5A), []string{"offline"}, idleTTL); err != nil {
		t.Fatalf("Store(A): %v", err)
	}

	deactivate(t, ctx, clk, srv, cli, keyA)
	if srv.EntryCount() != 0 {
		t.Fatalf("EntryCount after deactivate = %d, want 0", srv.EntryCount())
	}

	// Fill the remaining 255 barrier slots right at deactivation time.
	fillInactiveFreshBarriers(t, ctx, cli, 255, 0xD1)

	// Immediately (1ms after deactivation, < ioTimeout), A's barrier MUST NOT be evictable!
	clk.Advance(time.Millisecond)
	overflowID := testVaultID("ret-overflow-" + name)
	if err := cli.EvictAtEpoch(ctx, overflowID, 2); err == nil {
		t.Fatalf("overflow EvictAtEpoch evicted %s barrier 1ms after deactivation (stale updatedAt!)", name)
	}

	// Delayed stale Store(A, epoch=4) MUST still be rejected.
	staleA := keyA
	staleA.Epoch = 4
	if err := cli.Store(ctx, staleA, testDEK(0x5B), []string{"offline"}, time.Minute); !errors.Is(err, ports.ErrRevisionConflict) {
		t.Fatalf("stale Store(A, epoch=4) = %v, want ErrRevisionConflict", err)
	}

	// Once ioTimeout elapses after deactivation, overflow EvictAtEpoch succeeds.
	clk.Advance(ioTimeout)
	if err := cli.EvictAtEpoch(ctx, overflowID, 2); err != nil {
		t.Fatalf("overflow EvictAtEpoch after ioTimeout = %v, want nil", err)
	}
}
