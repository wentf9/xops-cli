package offline_test

import (
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck"
	"github.com/wentf9/xops-cli/internal/host/vault/agent"
	"github.com/wentf9/xops-cli/internal/host/vault/offline"
	"go.uber.org/goleak"
)

func mutateVaultMetaJSON(t *testing.T, dir string, mutate func(m map[string]any)) {
	t.Helper()
	metaPath := filepath.Join(dir, "vault.meta.json")
	raw, err := os.ReadFile(metaPath)
	if err != nil {
		t.Fatalf("ReadFile(meta): %v", err)
	}
	var m map[string]any
	if err := jsonv2.Unmarshal(raw, &m); err != nil {
		t.Fatalf("Unmarshal(meta): %v", err)
	}
	mutate(m)
	updated, err := jsonv2.Marshal(m, jsonv2.Deterministic(true))
	if err != nil {
		t.Fatalf("Marshal(meta): %v", err)
	}
	if err := os.WriteFile(metaPath, updated, 0o600); err != nil {
		t.Fatalf("WriteFile(meta): %v", err)
	}
}

func TestOfflineVault_EvictAllWithConcurrentOtherVaultDoesNotWedgeUnlock(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	clk := newFakeClock(time.Date(2026, 12, 25, 14, 0, 0, 0, time.UTC))
	const ioTimeout = 5 * time.Second
	const ttl = 10 * time.Minute
	const passA = "vault-a-evictall-pass!"
	const passB = "vault-b-evictall-pass!"

	srv, err := agent.NewServer(agent.ServerSpec{Clock: clk, IOTimeout: ioTimeout})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer func() { _ = srv.Close() }()
	dialer := newInMemAgentDialer(t, srv)
	defer dialer.Wait()
	cli, err := agent.NewClient(dialer, 2*time.Second)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	dirA := newFreshVaultDir(t)
	dirB := newFreshVaultDir(t)
	refA := tck.MustRef(t, "offline", "item-a")

	vA := newAgentVault(t, dirA, clk, ttl, cli)
	mustInitVault(t, vA, passA)
	putSecret(t, vA, refA, "secret-a")
	_ = vA.Close()

	// EvictAll wipes Vault A, then Vault B populates the still-running daemon.
	if err := cli.EvictAll(ctx); err != nil {
		t.Fatalf("EvictAll: %v", err)
	}
	vB := newAgentVault(t, dirB, clk, ttl, cli)
	mustInitVault(t, vB, passB)
	_ = vB.Close()

	// After ioTimeout elapses, Vault A MUST be unlockable again at its unchanged diskSessionEpoch.
	clk.Advance(ioTimeout)
	vA2 := newAgentVault(t, dirA, clk, ttl, cli)
	if err := secret.WithBytes([]byte(passA), func(p *secret.SecretBox) error {
		return vA2.Unlock(ctx, p)
	}); err != nil {
		t.Fatalf("Vault.Unlock(A) permanently wedged after EvictAll + Store(B): %v", err)
	}
	assertSecretEquals(t, vA2, refA, "secret-a")
}

func TestOfflineVault_MetaArgon2ParamsAndStoresConsistency(t *testing.T) {
	defer goleak.VerifyNone(t)
	const pass = "meta-consistency-pass!"
	const ttl = 10 * time.Minute

	t.Run("Argon2ParamsChangeInvalidatesSessionAndCache", func(t *testing.T) {
		ctx := context.Background()
		clk := newFakeClock(time.Date(2026, 12, 25, 14, 10, 0, 0, time.UTC))
		srv, dialer, cli := newRaceTestAgent(t, clk)
		defer func() { _ = srv.Close() }()
		defer dialer.Wait()

		dir := newFreshVaultDir(t)
		ref := tck.MustRef(t, "offline", "item-kdf")
		v1 := newAgentVault(t, dir, clk, ttl, cli)
		mustInitVault(t, v1, pass)
		putSecret(t, v1, ref, "val-kdf")

		// Mutate only kdf_time on disk (1 -> 2) without bumping epoch or changing wrapped_dek.
		mutateVaultMetaJSON(t, dir, func(m map[string]any) {
			m["kdf_time"] = 2
		})

		if err := v1.WithSecret(ctx, ref, func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrVaultLocked) {
			t.Fatalf("in-memory peer after kdf_time mutation = %v, want ErrVaultLocked", err)
		}
		v2 := newAgentVault(t, dir, clk, ttl, cli)
		assertVaultState(t, ctx, v2, ports.VaultStateLocked, "kdf-time-mutated")
		if err := v2.WithSecret(ctx, ref, func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrVaultLocked) {
			t.Fatalf("cold peer auto-unlock after kdf_time mutation = %v, want ErrVaultLocked", err)
		}
	})

	t.Run("DiskStoresChangeInvalidatesAgentCache", func(t *testing.T) {
		ctx := context.Background()
		clk := newFakeClock(time.Date(2026, 12, 25, 14, 15, 0, 0, time.UTC))
		srv, dialer, cli := newRaceTestAgent(t, clk)
		defer func() { _ = srv.Close() }()
		defer dialer.Wait()

		dir := newFreshVaultDir(t)
		ref := tck.MustRef(t, "offline", "item-stores")
		v1 := newAgentVault(t, dir, clk, ttl, cli)
		mustInitVault(t, v1, pass)
		putSecret(t, v1, ref, "val-stores")
		_ = v1.Close()

		// Mutate only stores on disk without bumping epoch.
		mutateVaultMetaJSON(t, dir, func(m map[string]any) {
			m["stores"] = []string{"offline", "prod"}
		})

		v2 := newAgentVault(t, dir, clk, ttl, cli)
		assertVaultState(t, ctx, v2, ports.VaultStateLocked, "stores-mutated")
		if err := v2.WithSecret(ctx, ref, func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrVaultLocked) {
			t.Fatalf("cold peer auto-unlock after disk stores mutation = %v, want ErrVaultLocked", err)
		}
	})

	t.Run("AutoUnlockRejectsMismatchedCachedStoresAndTrustsDiskMeta", func(t *testing.T) {
		ctx := context.Background()
		clk := newFakeClock(time.Date(2026, 12, 25, 14, 20, 0, 0, time.UTC))
		srv, dialer, cli := newRaceTestAgent(t, clk)
		defer func() { _ = srv.Close() }()
		defer dialer.Wait()

		dir := newFreshVaultDir(t)
		ref := tck.MustRef(t, "offline", "item-tamper")
		v1 := newAgentVault(t, dir, clk, ttl, cli)
		mustInitVault(t, v1, pass)
		putSecret(t, v1, ref, "val-tamper")
		_ = v1.Close()

		tamperedCache := &hookSessionCache{
			inner: cli,
			onFetch: func(c context.Context, key offline.SessionKey) ([]byte, []string, bool, error) {
				dek, _, ok, err := cli.Fetch(c, key)
				return dek, []string{"tampered-store"}, ok, err
			},
		}
		v2 := newAgentVault(t, dir, clk, ttl, tamperedCache)
		if err := v2.WithSecret(ctx, ref, func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrVaultLocked) {
			t.Fatalf("autoUnlock with mismatched cachedStores = %v, want ErrVaultLocked", err)
		}
		st, err := v2.Status(ctx)
		if err != nil {
			t.Fatalf("Status: %v", err)
		}
		if slices.Contains(st.KnownStores(), "tampered-store") {
			t.Fatalf("Status leaked tampered cachedStores: %v", st.KnownStores())
		}
	})
}
