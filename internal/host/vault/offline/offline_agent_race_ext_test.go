package offline_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck"
	"github.com/wentf9/xops-cli/internal/host/sys"
	"github.com/wentf9/xops-cli/internal/host/vault/agent"
	"github.com/wentf9/xops-cli/internal/host/vault/helper"
	"github.com/wentf9/xops-cli/internal/host/vault/offline"
	"go.uber.org/goleak"
)

type hookSessionCache struct {
	inner     *agent.Client
	onStore   func(ctx context.Context, key offline.SessionKey, dek []byte, stores []string, idleTTL time.Duration) error
	onFetch   func(ctx context.Context, key offline.SessionKey) ([]byte, []string, bool, error)
	onEvict   func(ctx context.Context, vaultID [32]byte) error
	onEvictEp func(ctx context.Context, vaultID [32]byte, minEpoch uint64) error
}

func (h *hookSessionCache) Store(ctx context.Context, key offline.SessionKey, dek []byte, stores []string, idleTTL time.Duration) error {
	if h.onStore != nil {
		return h.onStore(ctx, key, dek, stores, idleTTL)
	}
	return h.inner.Store(ctx, key, dek, stores, idleTTL)
}

func (h *hookSessionCache) Fetch(ctx context.Context, key offline.SessionKey) ([]byte, []string, bool, error) {
	if h.onFetch != nil {
		return h.onFetch(ctx, key)
	}
	return h.inner.Fetch(ctx, key)
}

func (h *hookSessionCache) Status(ctx context.Context, key offline.SessionKey) (bool, error) {
	return h.inner.Status(ctx, key)
}

func (h *hookSessionCache) Evict(ctx context.Context, vaultID [32]byte) error {
	if h.onEvict != nil {
		return h.onEvict(ctx, vaultID)
	}
	return h.inner.Evict(ctx, vaultID)
}

func (h *hookSessionCache) EvictAtEpoch(ctx context.Context, vaultID [32]byte, minEpoch uint64) error {
	if h.onEvictEp != nil {
		return h.onEvictEp(ctx, vaultID, minEpoch)
	}
	return h.inner.EvictAtEpoch(ctx, vaultID, minEpoch)
}

func TestOfflineVault_LockSerializesWithInFlightUnlockNoResurrection(t *testing.T) {
	defer goleak.VerifyNone(t)
	t.Run("LockWaitsForInFlightVerifyAndCacheStore", testLockWaitsForInFlightUnlockStore)
	t.Run("LockDuringSlowKDFFencesUnlock", testLockDuringSlowKDFFencesUnlock)
}

func testLockWaitsForInFlightUnlockStore(t *testing.T) {
	ctx := context.Background()
	clk := newFakeClock(time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC))
	ttl := 10 * time.Minute
	const pass = "lock-unlock-race-pass!"
	ref := tck.MustRef(t, "offline", "lock-race")

	srv, dialer, cli := newRaceTestAgent(t, clk)
	defer func() { _ = srv.Close() }()
	defer dialer.Wait()

	dir := newFreshVaultDir(t)
	vSeed := newTestOfflineVault(t, dir, false)
	mustInitVault(t, vSeed, pass)
	putSecret(t, vSeed, ref, "lock-protected")

	storeEntered := make(chan struct{})
	releaseStore := make(chan struct{})
	var storeOnce sync.Once
	pausedCache := &hookSessionCache{
		inner: cli,
		onStore: func(c context.Context, key offline.SessionKey, dek []byte, stores []string, idleTTL time.Duration) error {
			storeOnce.Do(func() { close(storeEntered) })
			<-releaseStore
			return cli.Store(c, key, dek, stores, idleTTL)
		},
	}

	vUnlock := newAgentVault(t, dir, clk, ttl, pausedCache)
	vLock := newAgentVault(t, dir, clk, ttl, cli)

	n, err := conc.NewNursery(context.Background())
	if err != nil {
		t.Fatalf("NewNursery: %v", err)
	}
	unlockErrCh := make(chan error, 1)
	lockDoneCh := make(chan error, 1)
	if err := n.Go(func(gCtx context.Context) error {
		unlockErrCh <- secret.WithBytes([]byte(pass), func(p *secret.SecretBox) error {
			return vUnlock.Unlock(gCtx, p)
		})
		return nil
	}); err != nil {
		t.Fatalf("Nursery.Go(unlock): %v", err)
	}
	<-storeEntered

	// Start Vault.Lock while Unlock holds LockShared inside verifyAndCachePassphraseUnlock.
	if err := n.Go(func(gCtx context.Context) error {
		lockDoneCh <- vLock.Lock(gCtx)
		return nil
	}); err != nil {
		t.Fatalf("Nursery.Go(lock): %v", err)
	}

	select {
	case lErr := <-lockDoneCh:
		close(releaseStore)
		_ = n.Wait()
		t.Fatalf("Vault.Lock returned (%v) BEFORE in-flight verifyAndCachePassphraseUnlock released LockShared", lErr)
	case <-time.After(40 * time.Millisecond):
	}

	close(releaseStore)
	if err := n.Wait(); err != nil {
		t.Fatalf("Nursery.Wait: %v", err)
	}
	if uErr := <-unlockErrCh; uErr != nil {
		t.Fatalf("vUnlock.Unlock: %v", uErr)
	}
	if lErr := <-lockDoneCh; lErr != nil {
		t.Fatalf("vLock.Lock: %v", lErr)
	}
	if srv.EntryCount() != 0 {
		t.Fatalf("Agent MUST be empty after Lock completes following in-flight Unlock, got entries=%d", srv.EntryCount())
	}
	vCold := newAgentVault(t, dir, clk, ttl, cli)
	assertVaultState(t, ctx, vCold, ports.VaultStateLocked, "cold-after-lock")
	if err := vCold.WithSecret(ctx, ref, func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrVaultLocked) {
		t.Fatalf("cold WithSecret after Lock = %v, want ErrVaultLocked", err)
	}
}

func testLockDuringSlowKDFFencesUnlock(t *testing.T) {
	ctx := context.Background()
	clk := newFakeClock(time.Date(2026, 12, 16, 10, 5, 0, 0, time.UTC))
	ttl := 10 * time.Minute
	const pass = "lock-kdf-fence-pass!"
	ref := tck.MustRef(t, "offline", "kdf-fence")

	srv, dialer, cli := newRaceTestAgent(t, clk)
	defer func() { _ = srv.Close() }()
	defer dialer.Wait()

	dir := newFreshVaultDir(t)
	vSeed := newTestOfflineVault(t, dir, false)
	mustInitVault(t, vSeed, pass)
	putSecret(t, vSeed, ref, "kdf-protected")

	vSlow, blocker := newBlockingKDFVault(t, dir, clk, ttl, cli)
	n, err := conc.NewNursery(context.Background())
	if err != nil {
		t.Fatalf("NewNursery: %v", err)
	}
	unlockErrCh := make(chan error, 1)
	if err := n.Go(func(gCtx context.Context) error {
		unlockErrCh <- secret.WithBytes([]byte(pass), func(p *secret.SecretBox) error {
			return vSlow.Unlock(gCtx, p)
		})
		return nil
	}); err != nil {
		t.Fatalf("Nursery.Go: %v", err)
	}
	<-blocker.entered

	vLock := newAgentVault(t, dir, clk, ttl, cli)
	if err := vLock.Lock(ctx); err != nil {
		close(blocker.release)
		_ = n.Wait()
		t.Fatalf("vLock.Lock: %v", err)
	}
	close(blocker.release)
	if err := n.Wait(); err != nil {
		t.Fatalf("Nursery.Wait: %v", err)
	}
	uErr := <-unlockErrCh
	if !errors.Is(uErr, ports.ErrVaultLocked) || !errors.Is(uErr, ports.ErrRevisionConflict) {
		t.Fatalf("slow Unlock after concurrent Lock = %v, want ErrVaultLocked+ErrRevisionConflict", uErr)
	}
	if srv.EntryCount() != 0 {
		t.Fatalf("fenced Unlock must not populate Agent, entries=%d", srv.EntryCount())
	}
	if err := vSlow.WithSecret(ctx, ref, func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrVaultLocked) {
		t.Fatalf("vSlow WithSecret after fenced Unlock = %v, want ErrVaultLocked", err)
	}
}

// bufferedDelayConn models a Unix socket kernel receive buffer: client Write succeeds immediately
// into an in-memory buffer even while the server has not yet read the frame, and client Close/timeout
// leaves the already-written bytes readable by the server.
type bufferedDelayConn struct {
	mu           sync.Mutex
	buf          bytes.Buffer
	clientClosed bool
	writtenCh    chan struct{}
	writeOnce    sync.Once
	readClosedCh chan struct{}
	closeOnce    sync.Once
}

func newBufferedDelayConn() *bufferedDelayConn {
	return &bufferedDelayConn{
		writtenCh:    make(chan struct{}),
		readClosedCh: make(chan struct{}),
	}
}

func (c *bufferedDelayConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.clientClosed {
		return 0, io.ErrClosedPipe
	}
	n, _ := c.buf.Write(p)
	c.writeOnce.Do(func() { close(c.writtenCh) })
	return n, nil
}

func (c *bufferedDelayConn) Read([]byte) (int, error) {
	<-c.readClosedCh
	return 0, io.EOF
}

func (c *bufferedDelayConn) Close() error {
	c.mu.Lock()
	c.clientClosed = true
	c.mu.Unlock()
	c.closeOnce.Do(func() { close(c.readClosedCh) })
	return nil
}

func (c *bufferedDelayConn) capturedBytes() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return bytes.Clone(c.buf.Bytes())
}

type serverReplayConn struct {
	r *bytes.Reader
}

func (c *serverReplayConn) Read(p []byte) (int, error)  { return c.r.Read(p) }
func (c *serverReplayConn) Write(p []byte) (int, error) { return 0, io.ErrClosedPipe }
func (c *serverReplayConn) Close() error                { return nil }

type captureFirstStoreDialer struct {
	base      *inMemAgentDialer
	intercept atomic.Bool
	captured  *bufferedDelayConn
}

func (d *captureFirstStoreDialer) EnsureStarted(ctx context.Context) error {
	return d.base.EnsureStarted(ctx)
}

func (d *captureFirstStoreDialer) Dial(ctx context.Context) (io.ReadWriteCloser, error) {
	if d.intercept.CompareAndSwap(true, false) {
		return d.captured, nil
	}
	return d.base.Dial(ctx)
}

func TestOfflineVault_AsyncDelayedStoreFrameBlockedByEpochBarrier(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	clk := newFakeClock(time.Date(2026, 12, 16, 10, 10, 0, 0, time.UTC))
	ttl := 10 * time.Minute
	const pass = "async-frame-barrier-pass!"
	ref := tck.MustRef(t, "offline", "async-item")

	srv, dialer, cli := newRaceTestAgent(t, clk)
	defer func() { _ = srv.Close() }()
	defer dialer.Wait()

	// Seed a second vault so Agent stays running after our vault is evicted.
	keepDir := newFreshVaultDir(t)
	vKeep := newAgentVault(t, keepDir, clk, ttl, cli)
	mustInitVault(t, vKeep, "keep-alive-pass!")
	_ = vKeep.Close()

	dir := newFreshVaultDir(t)
	vSeed := newTestOfflineVault(t, dir, false)
	mustInitVault(t, vSeed, pass)
	putSecret(t, vSeed, ref, "secret-async")

	captured := newBufferedDelayConn()
	capDialer := &captureFirstStoreDialer{
		base:     dialer,
		captured: captured,
	}
	capDialer.intercept.Store(true)
	capCli, err := agent.NewClient(capDialer, 2*time.Second)
	if err != nil {
		t.Fatalf("NewClient(cap): %v", err)
	}

	// Process A starts Unlock, writes the full opStore(epoch=0) frame into kernel buffer, then ctx cancels!
	unlockCtx, cancelUnlock := context.WithCancel(ctx)
	vA := newAgentVault(t, dir, clk, ttl, capCli)
	n, err := conc.NewNursery(context.Background())
	if err != nil {
		t.Fatalf("NewNursery: %v", err)
	}
	unlockErrCh := make(chan error, 1)
	if err := n.Go(func(context.Context) error {
		unlockErrCh <- secret.WithBytes([]byte(pass), func(p *secret.SecretBox) error {
			return vA.Unlock(unlockCtx, p)
		})
		return nil
	}); err != nil {
		t.Fatalf("Nursery.Go: %v", err)
	}
	<-captured.writtenCh
	cancelUnlock()
	if err := n.Wait(); err != nil {
		t.Fatalf("Nursery.Wait: %v", err)
	}
	if uErr := <-unlockErrCh; !errors.Is(uErr, context.Canceled) {
		t.Fatalf("canceled Unlock = %v, want context.Canceled", uErr)
	}

	// Process B runs Vault.Lock (bumps epoch 0 -> 1, calls EvictAtEpoch(1)) and returns nil.
	vB := newAgentVault(t, dir, clk, ttl, cli)
	if err := vB.Lock(ctx); err != nil {
		t.Fatalf("vB.Lock: %v", err)
	}
	if srv.EntryCount() != 1 {
		t.Fatalf("expected only keep-alive entry (1) after Lock, got %d", srv.EntryCount())
	}

	// Now Agent Server finally processes Process A's delayed buffered opStore(epoch=0) frame!
	srv.HandleConn(ctx, &serverReplayConn{r: bytes.NewReader(captured.capturedBytes())})

	if srv.EntryCount() != 1 {
		t.Fatalf("delayed opStore(epoch=0) MUST NOT resurrect evicted vault in Agent RAM, entries=%d", srv.EntryCount())
	}
	vCold := newAgentVault(t, dir, clk, ttl, cli)
	assertVaultState(t, ctx, vCold, ports.VaultStateLocked, "cold-after-delayed-store")
	if err := vCold.WithSecret(ctx, ref, func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrVaultLocked) {
		t.Fatalf("cold WithSecret after delayed store = %v, want ErrVaultLocked", err)
	}
}

func TestOfflineVault_AutoUnlockFromSessionCacheTOCTOUFenced(t *testing.T) {
	defer goleak.VerifyNone(t)
	t.Run("ConcurrentLock", func(t *testing.T) {
		runAutoUnlockTOCTOURace(t, false)
	})
	t.Run("ConcurrentRewrap", func(t *testing.T) {
		runAutoUnlockTOCTOURace(t, true)
	})
}

func runAutoUnlockTOCTOURace(t *testing.T, doRewrap bool) {
	t.Helper()
	ctx := context.Background()
	clk := newFakeClock(time.Date(2026, 12, 16, 10, 15, 0, 0, time.UTC))
	ttl := 10 * time.Minute
	const pass1 = "toctou-pass-1!"
	const pass2 = "toctou-pass-2!"
	ref := tck.MustRef(t, "offline", "toctou-secret")

	srv, dialer, cli := newRaceTestAgent(t, clk)
	defer func() { _ = srv.Close() }()
	defer dialer.Wait()

	dir := newFreshVaultDir(t)
	vSeed := newAgentVault(t, dir, clk, ttl, cli)
	mustInitVault(t, vSeed, pass1)
	putSecret(t, vSeed, ref, "toctou-val")
	_ = vSeed.Close()

	fetchEntered := make(chan struct{})
	releaseFetch := make(chan struct{})
	var once sync.Once
	pausedFetch := &hookSessionCache{
		inner: cli,
		onFetch: func(c context.Context, key offline.SessionKey) ([]byte, []string, bool, error) {
			dek, stores, ok, fErr := cli.Fetch(c, key)
			once.Do(func() { close(fetchEntered) })
			<-releaseFetch
			return dek, stores, ok, fErr
		},
	}

	vAuto := newAgentVault(t, dir, clk, ttl, pausedFetch)
	n, err := conc.NewNursery(context.Background())
	if err != nil {
		t.Fatalf("NewNursery: %v", err)
	}
	readErrCh := make(chan error, 1)
	if err := n.Go(func(gCtx context.Context) error {
		readErrCh <- vAuto.WithSecret(gCtx, ref, func(*secret.SecretBox) error { return nil })
		return nil
	}); err != nil {
		t.Fatalf("Nursery.Go: %v", err)
	}
	<-fetchEntered

	vOther := newAgentVault(t, dir, clk, ttl, cli)
	if doRewrap {
		req, _ := ports.NewVaultRewrapRequest(ports.VaultRewrapRequestSpec{TargetUnlockMode: ports.VaultUnlockModePassphrase})
		if err := secret.WithBytes([]byte(pass1), func(oldP *secret.SecretBox) error {
			return secret.WithBytes([]byte(pass2), func(newP *secret.SecretBox) error {
				_, rErr := vOther.Rewrap(ctx, req, oldP, newP)
				return rErr
			})
		}); err != nil {
			close(releaseFetch)
			_ = n.Wait()
			t.Fatalf("vOther.Rewrap: %v", err)
		}
	} else if err := vOther.Lock(ctx); err != nil {
		close(releaseFetch)
		_ = n.Wait()
		t.Fatalf("vOther.Lock: %v", err)
	}

	close(releaseFetch)
	if err := n.Wait(); err != nil {
		t.Fatalf("Nursery.Wait: %v", err)
	}
	rErr := <-readErrCh
	if !errors.Is(rErr, ports.ErrVaultLocked) || !errors.Is(rErr, ports.ErrRevisionConflict) {
		t.Fatalf("autoUnlock WithSecret after concurrent Lock/Rewrap = %v, want ErrVaultLocked+ErrRevisionConflict", rErr)
	}
	assertVaultState(t, ctx, vAuto, ports.VaultStateLocked, "vAuto-must-stay-locked")
}

func TestOfflineVault_NonInteractiveAndKeyFileEvictAndEpochFence(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	clk := newFakeClock(time.Date(2026, 12, 16, 10, 20, 0, 0, time.UTC))
	ttl := 10 * time.Minute
	const pass = "evictor-fence-pass!"
	ref := tck.MustRef(t, "offline", "evictor-item")

	srv, dialer, cli := newRaceTestAgent(t, clk)
	defer func() { _ = srv.Close() }()
	defer dialer.Wait()

	dir := newFreshVaultDir(t)
	vPass := newAgentVault(t, dir, clk, ttl, cli)
	mustInitVault(t, vPass, pass)
	putSecret(t, vPass, ref, "evictor-val")
	_ = vPass.Close()
	if srv.EntryCount() != 1 {
		t.Fatalf("expected 1 cached entry after Init, got %d", srv.EntryCount())
	}

	// 1. NonInteractive vault with SessionEvictor MUST NOT have SessionCache, MUST evict Agent on Lock.
	rootDir, _ := pathalg.ParseLocalDir(dir)
	params, _ := helper.NewArgon2idParams(1, 1024, 1)
	vNonInter, err := offline.NewVault(offline.Spec{
		ScopedFS:       osfs.NewScopedRootFS(),
		RootDir:        rootDir,
		Entropy:        sys.NewCryptoEntropy(),
		Clock:          clk,
		KDFParams:      params,
		NonInteractive: true,
		SessionEvictor: cli,
	})
	if err != nil {
		t.Fatalf("NewVault(non-interactive+evictor): %v", err)
	}
	if vNonInter.HasSessionCache() {
		t.Fatal("non-interactive vault with SessionEvictor must still report HasSessionCache()=false")
	}
	if err := vNonInter.WithSecret(ctx, ref, func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrVaultLocked) {
		t.Fatalf("non-interactive WithSecret must never read Agent, got %v", err)
	}
	if err := vNonInter.Lock(ctx); err != nil {
		t.Fatalf("vNonInter.Lock: %v", err)
	}
	if srv.EntryCount() != 0 {
		t.Fatalf("non-interactive Lock with SessionEvictor must evict Agent RAM, entries=%d", srv.EntryCount())
	}

	// 2. External process with SessionCache=nil AND SessionEvictor=nil runs Lock:
	//    disk sessionEpoch STILL bumps, so cold interactive vault misses Agent even without IPC evict!
	srv2, dialer2, cli2 := newRaceTestAgent(t, clk)
	defer func() { _ = srv2.Close() }()
	defer dialer2.Wait()
	vPass2 := newAgentVault(t, dir, clk, ttl, cli2)
	mustUnlockVault(t, vPass2, pass)
	_ = vPass2.Close()
	if srv2.EntryCount() != 1 {
		t.Fatalf("expected 1 cached entry in srv2, got %d", srv2.EntryCount())
	}
	vExtNoEvict := newTestOfflineVault(t, dir, false)
	if err := vExtNoEvict.Lock(ctx); err != nil {
		t.Fatalf("vExtNoEvict.Lock: %v", err)
	}
	vCold := newAgentVault(t, dir, clk, ttl, cli2)
	assertVaultState(t, ctx, vCold, ports.VaultStateLocked, "epoch-bumped-no-evictor")
	if err := vCold.WithSecret(ctx, ref, func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrVaultLocked) {
		t.Fatalf("WithSecret after epoch bump without evictor = %v, want ErrVaultLocked", err)
	}
}

func TestOfflineVault_ConcurrentUnlockLockStatusNoRace(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	clk := newFakeClock(time.Date(2026, 12, 16, 10, 25, 0, 0, time.UTC))
	ttl := 10 * time.Minute
	const pass = "stress-lock-unlock-pass!"
	ref := tck.MustRef(t, "offline", "stress-item")

	srv, dialer, cli := newRaceTestAgent(t, clk)
	defer func() { _ = srv.Close() }()
	defer dialer.Wait()

	dir := newFreshVaultDir(t)
	vShared := newAgentVault(t, dir, clk, ttl, cli)
	mustInitVault(t, vShared, pass)
	putSecret(t, vShared, ref, "stress-val")

	err := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		for i := range 3 {
			idx := i
			if gErr := n.Go(func(gCtx context.Context) error {
				return runUnlockLockStressWorker(gCtx, dir, clk, ttl, cli, vShared, pass, ref, idx)
			}); gErr != nil {
				return gErr
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("concurrent Unlock/Lock/Status stress failed: %v", err)
	}
}

func runUnlockLockStressWorker(
	ctx context.Context,
	dir string,
	clk ports.Clock,
	ttl time.Duration,
	cli *agent.Client,
	vShared *offline.Vault,
	pass string,
	ref secret.Ref,
	idx int,
) error {
	vOwn := newAgentVaultNoTest(dir, clk, ttl, cli)
	if vOwn == nil {
		return errors.New("newAgentVaultNoTest failed")
	}
	for round := range 5 {
		switch (idx + round) % 4 {
		case 0:
			err := secret.WithBytes([]byte(pass), func(p *secret.SecretBox) error {
				return vShared.Unlock(ctx, p)
			})
			if err != nil && !errors.Is(err, ports.ErrVaultLocked) {
				return err
			}
		case 1:
			if err := vOwn.Lock(ctx); err != nil {
				return err
			}
		case 2:
			err := vOwn.WithSecret(ctx, ref, func(*secret.SecretBox) error { return nil })
			if err != nil && !errors.Is(err, ports.ErrVaultLocked) {
				return err
			}
		default:
			if _, err := vShared.Status(ctx); err != nil {
				return err
			}
		}
	}
	return nil
}

func newAgentVaultNoTest(dir string, clk ports.Clock, ttl time.Duration, cache offline.DEKSessionCache) *offline.Vault {
	rootDir, err := pathalg.ParseLocalDir(dir)
	if err != nil {
		return nil
	}
	params, err := helper.NewArgon2idParams(1, 1024, 1)
	if err != nil {
		return nil
	}
	v, err := offline.NewVault(offline.Spec{
		ScopedFS:      osfs.NewScopedRootFS(),
		RootDir:       rootDir,
		Entropy:       sys.NewCryptoEntropy(),
		Clock:         clk,
		KDFParams:     params,
		UnlockIdleTTL: ttl,
		SessionCache:  cache,
	})
	if err != nil {
		return nil
	}
	return v
}

func newRaceTestAgent(t *testing.T, clk ports.Clock) (*agent.Server, *inMemAgentDialer, *agent.Client) {
	t.Helper()
	srv, err := agent.NewServer(agent.ServerSpec{Clock: clk})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	dialer := newInMemAgentDialer(t, srv)
	cli, err := agent.NewClient(dialer, 2*time.Second)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return srv, dialer, cli
}

func newBlockingKDFVault(
	t *testing.T,
	dir string,
	clk ports.Clock,
	ttl time.Duration,
	cache offline.DEKSessionCache,
) (*offline.Vault, *blockingKDFProcess) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	kdfSpec, err := ports.NewProcessSpec(ports.ProcessSpecInput{
		Command:        exe,
		Args:           []string{"-test.run=^TestOfflineVaultKDFWorker$"},
		Env:            map[string]string{offlineKDFWorkerEnv: "1"},
		MaxOutputBytes: algebraic.Some(uint64(256)),
	})
	if err != nil {
		t.Fatalf("NewProcessSpec: %v", err)
	}
	blocker := &blockingKDFProcess{
		ProcessPort: sys.NewSystemProcess(),
		entered:     make(chan struct{}),
		release:     make(chan struct{}),
	}
	rootDir, _ := pathalg.ParseLocalDir(dir)
	params, _ := helper.NewArgon2idParams(1, 1024, 1)
	v, err := offline.NewVault(offline.Spec{
		ScopedFS:      osfs.NewScopedRootFS(),
		RootDir:       rootDir,
		Entropy:       sys.NewCryptoEntropy(),
		Clock:         clk,
		KDFParams:     params,
		KDFProcess:    blocker,
		KDFSpec:       kdfSpec,
		UnlockIdleTTL: ttl,
		SessionCache:  cache,
	})
	if err != nil {
		t.Fatalf("NewVault(blockingKDF): %v", err)
	}
	return v, blocker
}

func TestOfflineVault_CorruptSessionEpochFailsClosedAndLockStillEvicts(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	clk := newFakeClock(time.Date(2026, 12, 16, 11, 30, 0, 0, time.UTC))
	const pass = "corrupt-epoch-pass!"
	srv, dialer, cli := newRaceTestAgent(t, clk)
	defer func() { _ = srv.Close() }()
	defer dialer.Wait()

	dir := newFreshVaultDir(t)
	v := newAgentVault(t, dir, clk, 10*time.Minute, cli)
	mustInitVault(t, v, pass)
	if srv.EntryCount() != 1 {
		t.Fatalf("expected 1 cached entry after Init, got %d", srv.EntryCount())
	}

	// Truncate vault.meta.json.lock to 4 bytes (partial write): must fail closed with ErrCorruptData.
	lockPath := filepath.Join(dir, "vault.meta.json.lock")
	if err := os.WriteFile(lockPath, []byte("XOPS"), 0o600); err != nil {
		t.Fatalf("WriteFile(lock): %v", err)
	}
	lockErr := v.Lock(ctx)
	if !errors.Is(lockErr, ports.ErrCorruptData) {
		t.Fatalf("Lock with truncated session epoch = %v, want ErrCorruptData", lockErr)
	}
	if srv.EntryCount() != 0 {
		t.Fatalf("expected Agent cache evicted even on epoch bump failure, got %d", srv.EntryCount())
	}

	// Bad magic must also fail closed on Unlock (never reset epoch to 0).
	if err := os.WriteFile(lockPath, []byte("BADMAGIC00000001"), 0o600); err != nil {
		t.Fatalf("WriteFile(lock bad magic): %v", err)
	}
	v2 := newAgentVault(t, dir, clk, 10*time.Minute, cli)
	uErr := secret.WithBytes([]byte(pass), func(box *secret.SecretBox) error {
		return v2.Unlock(ctx, box)
	})
	if !errors.Is(uErr, ports.ErrCorruptData) {
		t.Fatalf("Unlock with corrupt session epoch magic = %v, want ErrCorruptData", uErr)
	}
}

type pauseOnceScopedFS struct {
	ports.ScopedRootFS
	armed   atomic.Bool
	entered chan struct{}
	release chan struct{}
}

//xops:syncclosure
//xops:borrowed
func (f *pauseOnceScopedFS) WithRoot(dir pathalg.LocalDir, fn func(root ports.RootHandle) error) error {
	if f.armed.CompareAndSwap(true, false) {
		close(f.entered)
		<-f.release
	}
	return f.ScopedRootFS.WithRoot(dir, func(root ports.RootHandle) error {
		return fn(root)
	})
}

func TestOfflineVault_SameProcessLockInvalidatesInFlightSession(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	clk := newFakeClock(time.Date(2026, 12, 16, 11, 35, 0, 0, time.UTC))
	const pass = "same-proc-lock-pass!"
	ref := tck.MustRef(t, "offline", "item-1")
	dir := newFreshVaultDir(t)
	rootDir, _ := pathalg.ParseLocalDir(dir)
	params, _ := helper.NewArgon2idParams(1, 1024, 1)
	pfs := &pauseOnceScopedFS{
		ScopedRootFS: osfs.NewScopedRootFS(),
		entered:      make(chan struct{}),
		release:      make(chan struct{}),
	}
	v, err := offline.NewVault(offline.Spec{
		ScopedFS:      pfs,
		RootDir:       rootDir,
		Entropy:       sys.NewCryptoEntropy(),
		Clock:         clk,
		KDFParams:     params,
		UnlockIdleTTL: 10 * time.Minute,
	})
	if err != nil {
		t.Fatalf("NewVault: %v", err)
	}
	mustInitVault(t, v, pass)
	putSecret(t, v, ref, "secret-val")

	// Pause WithSecret right after currentSession() returns, before acquiring meta.json.lock.
	pfs.armed.Store(true)
	readErrCh := make(chan error, 1)
	n, err := conc.NewNursery(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := n.Go(func(context.Context) error {
		readErrCh <- v.WithSecret(ctx, ref, func(*secret.SecretBox) error { return nil })
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	<-pfs.entered
	if err := v.Lock(ctx); err != nil {
		close(pfs.release)
		t.Fatalf("Lock: %v", err)
	}
	close(pfs.release)
	if err := n.Wait(); err != nil {
		t.Fatal(err)
	}
	if got := <-readErrCh; !errors.Is(got, ports.ErrVaultLocked) {
		t.Fatalf("in-flight WithSecret after same-process Lock = %v, want ErrVaultLocked", got)
	}
}

type constErrAgentDialer struct {
	err error
}

func (d constErrAgentDialer) Dial(context.Context) (io.ReadWriteCloser, error) { return nil, d.err }
func (d constErrAgentDialer) EnsureStarted(context.Context) error              { return nil }

func TestOfflineVault_LockFailsClosedOnWrappedErrNotFoundECONNRESET(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	clk := newFakeClock(time.Date(2026, 12, 17, 12, 15, 0, 0, time.UTC))
	ttl := 10 * time.Minute
	const pass = "evict-rst-fail-closed!"
	wrapped := errors.Join(ports.ErrNotFound, sys.ConnResetErr())

	t.Run("via_agent_client", func(t *testing.T) {
		dir := newFreshVaultDir(t)
		vSeed := newTestOfflineVault(t, dir, false)
		mustInitVault(t, vSeed, pass)
		_ = vSeed.Close()

		cli, err := agent.NewClient(constErrAgentDialer{err: wrapped}, time.Second)
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		v := newAgentVault(t, dir, clk, ttl, cli)
		if err := v.Lock(ctx); err == nil {
			t.Fatal("Vault.Lock via agent.Client on wrapped ErrNotFound+ECONNRESET returned nil, want fail-closed error")
		} else if errors.Is(err, ports.ErrNotFound) {
			t.Fatalf("Vault.Lock error must not match ports.ErrNotFound: %v", err)
		}
	})

	t.Run("via_direct_evictor", func(t *testing.T) {
		testLockDirectEvictorWrappedErrNotFound(t, ctx, clk, ttl, pass, wrapped)
	})
	t.Run("meta_removed_under_lock_no_redundant_evict", func(t *testing.T) {
		testLockMetaRemovedUnderLockNoRedundantEvict(t, ctx, clk, ttl, pass)
	})
	t.Run("epoch_bump_notfound_unlocked_fails_closed", func(t *testing.T) {
		testLockEpochBumpNotFoundUnlockedFailsClosed(t, ctx, clk, ttl, pass)
	})
}

func testLockDirectEvictorWrappedErrNotFound(t *testing.T, ctx context.Context, clk ports.Clock, ttl time.Duration, pass string, wrapped error) {
	for _, unlocked := range []bool{false, true} {
		name := "locked"
		if unlocked {
			name = "unlocked"
		}
		t.Run(name, func(t *testing.T) {
			testLockDirectEvictorWrappedErrNotFoundCase(t, ctx, clk, ttl, pass, wrapped, unlocked)
		})
	}
}

func testLockDirectEvictorWrappedErrNotFoundCase(t *testing.T, ctx context.Context, clk ports.Clock, ttl time.Duration, pass string, wrapped error, unlocked bool) {
	dir := newFreshVaultDir(t)
	vSeed := newTestOfflineVault(t, dir, false)
	mustInitVault(t, vSeed, pass)
	_ = vSeed.Close()

	var evictCalls atomic.Int32
	ev := &hookSessionCache{
		onStore: func(context.Context, offline.SessionKey, []byte, []string, time.Duration) error {
			return nil
		},
		onEvict: func(context.Context, [32]byte) error {
			evictCalls.Add(1)
			return nil
		},
		onEvictEp: func(context.Context, [32]byte, uint64) error { return wrapped },
	}
	v := newAgentVault(t, dir, clk, ttl, ev)
	if unlocked {
		if err := secret.WithBytes([]byte(pass), func(p *secret.SecretBox) error {
			return v.Unlock(ctx, p)
		}); err != nil {
			t.Fatalf("Unlock: %v", err)
		}
	}
	err := v.Lock(ctx)
	if evictCalls.Load() != 0 {
		t.Fatalf("Vault.Lock fell through to unlocked Evict (%d calls)", evictCalls.Load())
	}
	if err == nil {
		t.Fatal("Vault.Lock via direct evictor on wrapped ErrNotFound+ECONNRESET returned nil, want fail-closed error")
	}
	if errors.Is(err, ports.ErrNotFound) {
		t.Fatalf("Vault.Lock error must not match ports.ErrNotFound: %v", err)
	}
	if !sys.IsConnResetErr(err) {
		t.Fatalf("Vault.Lock error must preserve conn-reset cause: %v", err)
	}
}

func testLockMetaRemovedUnderLockNoRedundantEvict(t *testing.T, ctx context.Context, clk ports.Clock, ttl time.Duration, pass string) {
	dir := newFreshVaultDir(t)
	vSeed := newTestOfflineVault(t, dir, false)
	mustInitVault(t, vSeed, pass)
	_ = vSeed.Close()

	var evictCalls atomic.Int32
	ev := &hookSessionCache{
		onEvict: func(context.Context, [32]byte) error {
			evictCalls.Add(1)
			return nil
		},
		onEvictEp: func(context.Context, [32]byte, uint64) error {
			return os.Remove(filepath.Join(dir, "vault.meta.json"))
		},
	}
	v := newAgentVault(t, dir, clk, ttl, ev)
	err := v.Lock(ctx)
	if !errors.Is(err, ports.ErrNotFound) {
		t.Fatalf("Vault.Lock after meta removed under lock = %v, want ErrNotFound", err)
	}
	if evictCalls.Load() != 0 {
		t.Fatalf("Vault.Lock called redundant unlocked Evict %d times after locked EvictAtEpoch succeeded", evictCalls.Load())
	}
}

func testLockEpochBumpNotFoundUnlockedFailsClosed(t *testing.T, ctx context.Context, clk ports.Clock, ttl time.Duration, pass string) {
	dir := newFreshVaultDir(t)
	rootDir, err := pathalg.ParseLocalDir(dir)
	if err != nil {
		t.Fatalf("ParseLocalDir: %v", err)
	}
	params, err := helper.NewArgon2idParams(1, 1024, 1)
	if err != nil {
		t.Fatalf("NewArgon2idParams: %v", err)
	}
	bfs := &lockSeekErrFS{base: osfs.NewScopedRootFS(), err: ports.ErrNotFound}
	var evictCalls atomic.Int32
	ev := &hookSessionCache{
		onStore: func(context.Context, offline.SessionKey, []byte, []string, time.Duration) error { return nil },
		onEvict: func(context.Context, [32]byte) error {
			evictCalls.Add(1)
			return nil
		},
	}
	v, err := offline.NewVault(offline.Spec{
		ScopedFS:      bfs,
		RootDir:       rootDir,
		Entropy:       sys.NewCryptoEntropy(),
		Clock:         clk,
		KDFParams:     params,
		UnlockIdleTTL: ttl,
		SessionCache:  ev,
	})
	if err != nil {
		t.Fatalf("NewVault: %v", err)
	}
	mustInitVault(t, v, pass)
	bfs.armed.Store(true)
	err = v.Lock(ctx)
	if !errors.Is(err, ports.ErrNotFound) {
		t.Fatalf("Vault.Lock with epoch bump ErrNotFound while unlocked = %v, want ErrNotFound", err)
	}
	if evictCalls.Load() != 1 {
		t.Fatalf("Vault.Lock called Evict %d times on epoch bump failure, want 1 (inside lock only)", evictCalls.Load())
	}
}

type lockSeekErrFS struct {
	ports.ScopedRootFS
	base     ports.ScopedRootFS
	err      error
	writeErr error
	armed    atomic.Bool
}

func (f *lockSeekErrFS) EnsureRoot(dir pathalg.LocalDir, perm os.FileMode) error {
	return f.base.EnsureRoot(dir, perm)
}

//xops:syncclosure
//xops:borrowed
func (f *lockSeekErrFS) WithRoot(dir pathalg.LocalDir, fn func(root ports.RootHandle) error) error {
	if f.armed.Load() {
		return fn(&lockSeekErrRoot{fs: f.base, dir: dir, err: f.err, writeErr: f.writeErr})
	}
	return f.base.WithRoot(dir, func(root ports.RootHandle) error { return fn(root) })
}

type lockSeekErrRoot struct {
	ports.RootHandle
	fs       ports.ScopedRootFS
	dir      pathalg.LocalDir
	err      error
	writeErr error
}

func (h *lockSeekErrRoot) Stat(dest pathalg.LocalRootedDest) (ports.LocalFileInfo, error) {
	var out ports.LocalFileInfo
	err := h.fs.WithRoot(h.dir, func(r ports.RootHandle) error {
		var sErr error
		out, sErr = r.Stat(dest)
		return sErr
	})
	return out, err
}

//xops:syncclosure
//xops:borrowed
func (h *lockSeekErrRoot) AtomicReplace(dest pathalg.LocalRootedDest, perm os.FileMode, fn func(w io.Writer) error) error {
	return h.fs.WithRoot(h.dir, func(r ports.RootHandle) error {
		return r.AtomicReplace(dest, perm, func(w io.Writer) error { return fn(w) })
	})
}

func (h *lockSeekErrRoot) Remove(dest pathalg.LocalRootedDest) error {
	return h.fs.WithRoot(h.dir, func(r ports.RootHandle) error { return r.Remove(dest) })
}

//xops:syncclosure
//xops:borrowed
func (h *lockSeekErrRoot) WithLockedFile(ctx context.Context, dest pathalg.LocalRootedDest, mode ports.LockMode, create bool, perm os.FileMode, fn func(f ports.LockedFile) error) error {
	return h.fs.WithRoot(h.dir, func(r ports.RootHandle) error {
		return r.WithLockedFile(ctx, dest, mode, create, perm, func(lf ports.LockedFile) error {
			if h.writeErr != nil {
				if _, err := lf.Seek(0, io.SeekStart); err != nil {
					return err
				}
				raw, err := io.ReadAll(lf)
				if err != nil {
					return err
				}
				return fn(errSeekLockedFile{reader: bytes.NewReader(raw), writeErr: h.writeErr})
			}
			return fn(errSeekLockedFile{err: h.err})
		})
	})
}

type errSeekLockedFile struct {
	ports.LockedFile
	reader   *bytes.Reader
	err      error
	writeErr error
}

func (f errSeekLockedFile) Seek(offset int64, whence int) (int64, error) {
	if f.reader != nil {
		return f.reader.Seek(offset, whence)
	}
	return 0, f.err
}

func (f errSeekLockedFile) Read(p []byte) (int, error) { return f.reader.Read(p) }
func (f errSeekLockedFile) Write([]byte) (int, error)  { return 0, f.writeErr }

func TestOfflineVault_CloseInvalidatesInFlightSessionAndExpiredCtxEvictsOnLock(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	clk := newFakeClock(time.Date(2026, 12, 17, 13, 0, 0, 0, time.UTC))
	const pass = "close-lockgen-pass!"
	ref := tck.MustRef(t, "offline", "item-close")

	dir := newFreshVaultDir(t)
	rootDir, _ := pathalg.ParseLocalDir(dir)
	params, _ := helper.NewArgon2idParams(1, 1024, 1)
	pfs := &pauseOnceScopedFS{
		ScopedRootFS: osfs.NewScopedRootFS(),
		entered:      make(chan struct{}),
		release:      make(chan struct{}),
	}
	v, err := offline.NewVault(offline.Spec{
		ScopedFS: pfs, RootDir: rootDir, Entropy: sys.NewCryptoEntropy(),
		Clock: clk, KDFParams: params, UnlockIdleTTL: 10 * time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	mustInitVault(t, v, pass)
	putSecret(t, v, ref, "val")

	pfs.armed.Store(true)
	readErrCh := make(chan error, 1)
	n, _ := conc.NewNursery(context.Background())
	_ = n.Go(func(context.Context) error {
		readErrCh <- v.WithSecret(ctx, ref, func(*secret.SecretBox) error { return nil })
		return nil
	})
	<-pfs.entered
	if err := v.Close(); err != nil {
		close(pfs.release)
		t.Fatal(err)
	}
	close(pfs.release)
	_ = n.Wait()
	if got := <-readErrCh; !errors.Is(got, ports.ErrVaultLocked) {
		t.Fatalf("in-flight WithSecret after Close = %v, want ErrVaultLocked", got)
	}

	// Verify Init storeSessionCache failure advances epoch barrier and detaches canceled ctx for cleanup evict.
	dir2 := newFreshVaultDir(t)
	initCtx, initCancel := context.WithCancel(ctx)
	var seenEpoch atomic.Uint64
	var seenCtxErr atomic.Bool
	ev := &hookSessionCache{
		onStore: func(context.Context, offline.SessionKey, []byte, []string, time.Duration) error {
			initCancel()
			return context.Canceled
		},
		onEvictEp: func(c context.Context, _ [32]byte, minEpoch uint64) error {
			seenEpoch.Store(minEpoch)
			seenCtxErr.Store(c.Err() != nil)
			return nil
		},
	}
	v2 := newAgentVault(t, dir2, clk, 10*time.Minute, ev)
	err = secret.WithBytes([]byte(pass), func(p *secret.SecretBox) error { return v2.Init(initCtx, p) })
	if err == nil {
		t.Fatal("Init expected storeSessionCache error")
	}
	if seenEpoch.Load() == 0 {
		t.Fatal("Init cleanup eviction must pass bumped minEpoch > 0")
	}
	if seenCtxErr.Load() {
		t.Fatal("Init cleanup eviction must detach canceled caller ctx")
	}
}

func TestOfflineVault_LockCleanupEvictDetachesMidFlightCancel(t *testing.T) {
	defer goleak.VerifyNone(t)
	clk := newFakeClock(time.Date(2026, 12, 17, 13, 30, 0, 0, time.UTC))
	const pass = "evict-midflight-cancel!"

	dir := newFreshVaultDir(t)
	vSeed := newTestOfflineVault(t, dir, false)
	mustInitVault(t, vSeed, pass)
	_ = vSeed.Close()

	lockCtx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var (
		evictCalled     bool
		evictErrAfter   error
		evictDoneClosed bool
		evictHasDL      bool
		evictDeadline   time.Time
		capturedCtx     context.Context
	)
	ev := &hookSessionCache{
		onEvictEp: func(evCtx context.Context, _ [32]byte, _ uint64) error {
			evictCalled = true
			capturedCtx = evCtx
			cancel()
			evictErrAfter = evCtx.Err()
			select {
			case <-evCtx.Done():
				evictDoneClosed = true
			default:
			}
			evictDeadline, evictHasDL = evCtx.Deadline()
			return nil
		},
	}
	v := newAgentVault(t, dir, clk, 10*time.Minute, ev)
	var nilCtx context.Context
	if err := v.Lock(nilCtx); !errors.Is(err, ports.ErrNilContext) {
		t.Fatalf("Lock(nil) = %v, want ErrNilContext", err)
	}
	before := time.Now()
	if err := v.Lock(lockCtx); err != nil {
		t.Fatalf("Lock(lockCtx): %v", err)
	}
	after := time.Now()
	if !evictCalled {
		t.Fatal("expected EvictAtEpoch to be called")
	}
	if evictErrAfter != nil {
		t.Fatalf("EvictAtEpoch ctx canceled when parent ctx canceled mid-evict: %v", evictErrAfter)
	}
	if evictDoneClosed {
		t.Fatal("EvictAtEpoch ctx.Done() closed when parent ctx canceled mid-evict")
	}
	if !evictHasDL {
		t.Fatal("EvictAtEpoch ctx must carry a bounded cleanup deadline")
	}
	if !evictDeadline.After(before) || evictDeadline.After(after.Add(6*time.Second)) {
		t.Fatalf("EvictAtEpoch ctx deadline = %v, want within (%v, %v]", evictDeadline, before, after.Add(6*time.Second))
	}
	if capturedCtx.Err() == nil {
		t.Fatal("EvictAtEpoch ctx must be canceled via defer after cleanup returns")
	}
}

func TestOfflineVault_InitPreservesBumpErrAndEvictsAtEpochZero(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	clk := newFakeClock(time.Date(2026, 12, 17, 14, 0, 0, 0, time.UTC))
	const pass = "init-bump-err-pass!"

	dir := newFreshVaultDir(t)
	vSeed := newTestOfflineVault(t, dir, false)
	mustInitVault(t, vSeed, pass)
	if err := vSeed.Lock(ctx); err != nil {
		t.Fatalf("seed Lock: %v", err)
	}
	_ = vSeed.Close()
	if err := os.Remove(filepath.Join(dir, "vault.meta.json")); err != nil {
		t.Fatalf("remove seed meta: %v", err)
	}

	rootDir, err := pathalg.ParseLocalDir(dir)
	if err != nil {
		t.Fatalf("ParseLocalDir: %v", err)
	}
	params, err := helper.NewArgon2idParams(1, 1024, 1)
	if err != nil {
		t.Fatalf("NewArgon2idParams: %v", err)
	}

	wantStoreErr := errors.New("injected store failure")
	wantBumpErr := errors.New("injected epoch bump write failure")
	wantEvictErr := errors.New("injected evict failure")

	bfs := &lockSeekErrFS{base: osfs.NewScopedRootFS(), writeErr: wantBumpErr}
	bfs.armed.Store(true)

	var (
		seenStoreEpoch uint64
		evictCalls     int
		evictEpCalls   int
	)
	ev := &hookSessionCache{
		onStore: func(_ context.Context, key offline.SessionKey, _ []byte, _ []string, _ time.Duration) error {
			seenStoreEpoch = key.Epoch
			return wantStoreErr
		},
		onEvict: func(context.Context, [32]byte) error {
			evictCalls++
			return wantEvictErr
		},
		onEvictEp: func(context.Context, [32]byte, uint64) error {
			evictEpCalls++
			return wantEvictErr
		},
	}
	v, err := offline.NewVault(offline.Spec{
		ScopedFS:      bfs,
		RootDir:       rootDir,
		Entropy:       sys.NewCryptoEntropy(),
		Clock:         clk,
		KDFParams:     params,
		UnlockIdleTTL: 10 * time.Minute,
		SessionCache:  ev,
	})
	if err != nil {
		t.Fatalf("NewVault: %v", err)
	}
	err = secret.WithBytes([]byte(pass), func(p *secret.SecretBox) error { return v.Init(ctx, p) })
	if seenStoreEpoch == 0 {
		t.Fatal("expected pre-existing lock file epoch > 0 in storeSessionCache")
	}
	if !errors.Is(err, wantStoreErr) {
		t.Fatalf("Init error = %v, want store error %v", err, wantStoreErr)
	}
	if !errors.Is(err, wantBumpErr) {
		t.Fatalf("Init error = %v, want bump error %v", err, wantBumpErr)
	}
	if !errors.Is(err, wantEvictErr) {
		t.Fatalf("Init error = %v, want evict error %v", err, wantEvictErr)
	}
	if evictCalls != 1 || evictEpCalls != 0 {
		t.Fatalf("Init eviction calls = (Evict=%d, EvictAtEpoch=%d), want (1, 0)", evictCalls, evictEpCalls)
	}
	if _, statErr := os.Stat(filepath.Join(dir, "vault.meta.json")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected failed Init to remove vault.meta.json, statErr = %v", statErr)
	}
}
