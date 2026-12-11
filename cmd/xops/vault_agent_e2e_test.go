package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/store"
	"github.com/wentf9/xops-cli/internal/host/sys"
	sysvaultagent "github.com/wentf9/xops-cli/internal/host/sys/vaultagent"
	vaultagent "github.com/wentf9/xops-cli/internal/host/vault/agent"
	"github.com/wentf9/xops-cli/internal/host/vault/offline"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type stubDEKSessionCache struct {
	mu      sync.Mutex
	entries map[[32]byte]stubDEKCacheEntry
}

type stubDEKCacheEntry struct {
	key    offline.SessionKey
	dek    []byte
	stores []string
}

func newStubDEKSessionCache() *stubDEKSessionCache {
	return &stubDEKSessionCache{entries: make(map[[32]byte]stubDEKCacheEntry)}
}

func (c *stubDEKSessionCache) Store(_ context.Context, key offline.SessionKey, dek []byte, stores []string, _ time.Duration) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries[key.VaultID] = stubDEKCacheEntry{
		key:    key,
		dek:    bytes.Clone(dek),
		stores: append([]string(nil), stores...),
	}
	return nil
}

func (c *stubDEKSessionCache) Fetch(_ context.Context, key offline.SessionKey) ([]byte, []string, bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	ent, ok := c.entries[key.VaultID]
	if !ok || ent.key != key {
		return nil, nil, false, nil
	}
	return bytes.Clone(ent.dek), append([]string(nil), ent.stores...), true, nil
}

func (c *stubDEKSessionCache) Status(_ context.Context, key offline.SessionKey) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	ent, ok := c.entries[key.VaultID]
	return ok && ent.key == key, nil
}

func (c *stubDEKSessionCache) Evict(_ context.Context, vaultID [32]byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if ent, ok := c.entries[vaultID]; ok {
		clear(ent.dek)
		delete(c.entries, vaultID)
	}
	return nil
}

func TestVaultAgent_SessionCacheGatingAndGuard(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	t.Run("DefaultVaultAdapterGating", func(t *testing.T) {
		assertDefaultVaultSessionCacheGating(t, ctx)
	})
	t.Run("ConfiguredVaultAdapterGating", func(t *testing.T) {
		assertConfiguredVaultSessionCacheGating(t, ctx)
	})
	t.Run("BuildCLIVaultSessionCacheGuards", func(t *testing.T) {
		assertBuildCLISessionCacheGuards(t)
	})
	t.Run("CheckOfflineVaultLockedWithSessionCache", func(t *testing.T) {
		assertCheckOfflineVaultLockedWithSessionCache(t, ctx)
	})
}

func assertDefaultVaultSessionCacheGating(t *testing.T, ctx context.Context) {
	t.Helper()
	homeDir, stateDir := setupIsolatedRootEnv(t)
	cache := newStubDEKSessionCache()
	baseDeps := vaultWireDeps{
		ScopedFS:        osfs.NewScopedRootFS(),
		StateDir:        stateDir,
		HomeDir:         homeDir,
		Clock:           sys.NewSystemClock(),
		Env:             sys.NewSystemEnv(),
		Entropy:         sys.NewCryptoEntropy(),
		Proc:            sys.NewSystemProcess(),
		SessionCache:    cache,
		ProbeOSKeychain: func(context.Context, ports.SecretVault) error { return ports.ErrUnsupported },
	}

	cases := []struct {
		name     string
		mode     runtimeMode
		wantBind bool
	}{
		{"cli_attaches_cache", runtimeModeCLI, true},
		{"mcp_never_attaches_cache", runtimeModeMCP, false},
		{"unset_mode_fails_closed", 0, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			deps := baseDeps
			deps.Mode = tc.mode
			wired, err := buildDefaultVaultAdapters(ctx, "", nil, deps)
			if err != nil {
				t.Fatalf("BuildDefaultVaultAdapters(%s): %v", tc.name, err)
			}
			defer func() { _ = wired.Router.Close() }()
			offV, ok := wired.Control.(*offline.Vault)
			if !ok {
				t.Fatalf("期望 *offline.Vault，实际=%T", wired.Control)
			}
			if got := offV.HasSessionCache(); got != tc.wantBind {
				t.Fatalf("HasSessionCache()=%v，期望 %v", got, tc.wantBind)
			}
		})
	}
}

func assertConfiguredVaultSessionCacheGating(t *testing.T, ctx context.Context) {
	t.Helper()
	homeDir, stateDir := setupIsolatedRootEnv(t)
	keyDir, err := homeDir.JoinComponent("keys")
	if err != nil {
		t.Fatalf("JoinComponent(keys): %v", err)
	}
	kfPath := writeOwnerOnlySecretFile(t, keyDir, "auto.key", random32Bytes(t))

	cfg := &store.VaultConfigDTO{
		DefaultStore: "pass_interactive",
		Stores: map[string]store.VaultStoreDTO{
			"pass_interactive": {Kind: "offline_aead", Path: "v_pass", Unlock: "passphrase"},
			"pass_noninter":    {Kind: "offline_aead", Path: "v_noninter", Unlock: "passphrase", NonInteractive: true},
			"kf_store":         {Kind: "offline_aead", Path: "v_kf", Unlock: "key_file", KeyFile: kfPath},
		},
	}
	cache := newStubDEKSessionCache()
	baseDeps := vaultWireDeps{
		ScopedFS:     osfs.NewScopedRootFS(),
		StateDir:     stateDir,
		HomeDir:      homeDir,
		Clock:        sys.NewSystemClock(),
		Env:          sys.NewSystemEnv(),
		Entropy:      sys.NewCryptoEntropy(),
		Proc:         sys.NewSystemProcess(),
		SessionCache: cache,
	}

	assertMode := func(mode runtimeMode, want map[string]bool) {
		deps := baseDeps
		deps.Mode = mode
		wired, wErr := buildConfiguredVaultAdapters(ctx, cfg, nil, deps)
		if wErr != nil {
			t.Fatalf("BuildConfiguredVaultAdapters(mode=%d): %v", mode, wErr)
		}
		defer func() { _ = wired.Router.Close() }()
		for storeName, wantCache := range want {
			ctrl, cErr := wired.ControlRouter.ControlFor(storeName)
			if cErr != nil {
				t.Fatalf("ControlFor(%s): %v", storeName, cErr)
			}
			offV, ok := ctrl.(*offline.Vault)
			if !ok {
				t.Fatalf("store %s 期望 *offline.Vault，实际=%T", storeName, ctrl)
			}
			if got := offV.HasSessionCache(); got != wantCache {
				t.Fatalf("mode=%d store=%s HasSessionCache()=%v，期望 %v", mode, storeName, got, wantCache)
			}
		}
	}

	assertMode(runtimeModeCLI, map[string]bool{
		"pass_interactive": true,
		"pass_noninter":    false,
		"kf_store":         false,
	})
	assertMode(runtimeModeMCP, map[string]bool{
		"pass_interactive": false,
		"pass_noninter":    false,
		"kf_store":         false,
	})
}

func assertBuildCLISessionCacheGuards(t *testing.T) {
	t.Helper()
	_, stateDir := setupIsolatedRootEnv(t)
	entropy := sys.NewCryptoEntropy()
	selfExe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	sc, closer, err := buildCLIVaultSessionCache(runtimeModeMCP, stateDir, entropy, selfExe)
	if err != nil || sc != nil || closer != nil {
		t.Fatalf("MCP 模式严禁构造 SessionCache: sc=%v hasCloser=%v err=%v", sc != nil, closer != nil, err)
	}

	sc, closer, err = buildCLIVaultSessionCache(runtimeModeCLI, stateDir, entropy, "")
	if err != nil || sc != nil || closer != nil {
		t.Fatalf("go test 二进制无覆写时应跳过 SessionCache: sc=%v hasCloser=%v err=%v", sc != nil, closer != nil, err)
	}

	sc, closer, err = buildCLIVaultSessionCache(runtimeModeCLI, stateDir, entropy, selfExe)
	if err != nil || sc == nil || closer == nil {
		t.Fatalf("CLI 显式覆写可执行路径应构造 SessionCache: sc=%v hasCloser=%v err=%v", sc != nil, closer != nil, err)
	}
	if err := closer(); err != nil {
		t.Fatalf("closeSessionCache 失败: %v", err)
	}
}

func assertCheckOfflineVaultLockedWithSessionCache(t *testing.T, ctx context.Context) {
	t.Helper()
	homeDir, xopsHome := setupIsolatedRootEnv(t)
	vaultDir, err := xopsHome.JoinComponent("vault_mux")
	if err != nil {
		t.Fatalf("JoinComponent(vault_mux): %v", err)
	}
	cache := newStubDEKSessionCache()
	offV, err := offline.NewVault(offline.Spec{
		ScopedFS:     osfs.NewScopedRootFS(),
		RootDir:      vaultDir,
		Entropy:      sys.NewCryptoEntropy(),
		Clock:        sys.NewSystemClock(),
		StoreNames:   []string{"offline"},
		SessionCache: cache,
	})
	if err != nil {
		t.Fatalf("offline.NewVault: %v", err)
	}
	if err := secret.WithBytes([]byte("MuxCachePass#2026!"), func(passBox *secret.SecretBox) error {
		return offV.Init(ctx, passBox)
	}); err != nil {
		t.Fatalf("offV.Init: %v", err)
	}
	_ = offV.Close()

	writeConfigYAML(t, xopsHome, `version: 2
vault:
  default_store: offline
  stores:
    offline:
      kind: offline_aead
      path: vault_mux
      unlock: passphrase
`)
	env := sys.NewSystemEnv()
	entropy := sys.NewCryptoEntropy()

	locked, err := checkOfflineVaultLockedWithCache(ctx, env, homeDir, xopsHome, entropy, cache)
	if err != nil || locked {
		t.Fatalf("代理缓存命中时 checkOfflineVaultLockedWithCache 期望 false，实际 locked=%v err=%v", locked, err)
	}
	if err := offV.Lock(ctx); err != nil {
		t.Fatalf("offV.Lock: %v", err)
	}
	locked, err = checkOfflineVaultLockedWithCache(ctx, env, homeDir, xopsHome, entropy, cache)
	if err != nil || !locked {
		t.Fatalf("代理缓存驱逐后 checkOfflineVaultLockedWithCache 期望 true，实际 locked=%v err=%v", locked, err)
	}
}

func shortTempVaultAgentDir(t *testing.T) pathalg.LocalDir {
	t.Helper()
	parent := os.TempDir()
	if runtime.GOOS != "windows" && len(parent) >= 40 {
		parent = "/tmp"
	}
	raw, err := os.MkdirTemp(parent, "xva-")
	if err != nil {
		t.Fatalf("MkdirTemp(xva-): %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(raw) })
	dir, err := pathalg.ParseLocalDir(raw)
	if err != nil {
		t.Fatalf("ParseLocalDir(%q): %v", raw, err)
	}
	if err := osfs.NewScopedRootFS().EnsureRoot(dir, 0o700); err != nil {
		t.Fatalf("EnsureRoot(%q): %v", raw, err)
	}
	return dir
}

func makeControlSocketPath(t *testing.T, dir pathalg.LocalDir, name string) osfs.ControlSocketPath {
	t.Helper()
	joined, err := dir.JoinComponent(name)
	if err != nil {
		t.Fatalf("JoinComponent(%s): %v", name, err)
	}
	src, err := pathalg.ParseLocalSourcePath(joined.String())
	if err != nil {
		t.Fatalf("ParseLocalSourcePath(%s): %v", joined.String(), err)
	}
	sp, err := osfs.ControlSocketPathFromSource(src)
	if err != nil {
		t.Fatalf("ControlSocketPathFromSource(%s): %v", joined.String(), err)
	}
	return sp
}

func TestVaultAgent_SubEntryHandshakeLifecycleAndErrors(t *testing.T) {
	defer goleak.VerifyNone(t)
	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}

	t.Run("StoreStatusFetchEvictAutoExitsAndUnlinks", func(t *testing.T) {
		assertSubEntryLifecycleEvict(t, cat)
	})
	t.Run("ContextCancelGracefullyShutsDownAndUnlinks", func(t *testing.T) {
		assertSubEntryContextCancel(t, cat)
	})
	t.Run("SlotOccupiedWritesErrorReceipt", func(t *testing.T) {
		assertSubEntrySlotOccupiedReceipt(t, cat)
	})
}

func runSubEntryWithHandshake(
	t *testing.T,
	ctx context.Context,
	hsSock osfs.ControlSocketPath,
	spec sysvaultagent.HandshakeSpec,
	cat *i18n.Catalog,
) (*conc.Nursery, <-chan error, sysvaultagent.HandshakeReceipt) {
	t.Helper()
	rawSpec, err := sysvaultagent.MarshalHandshakeSpec(spec)
	if err != nil {
		t.Fatalf("MarshalHandshakeSpec: %v", err)
	}
	n, err := conc.NewNursery(context.Background())
	if err != nil {
		t.Fatalf("NewNursery: %v", err)
	}
	errCh := make(chan error, 1)
	var rec sysvaultagent.HandshakeReceipt

	hsErr := osfs.WithSocketSlot(ctx, hsSock, osfs.DefaultSocketSlotOptions(), func(slot *osfs.SocketSlot) error {
		if gErr := n.Go(func(context.Context) error {
			errCh <- executeVaultAgentSubEntry(ctx, hsSock.NativePath(), cat, domi18n.LocaleEn, nil)
			return nil
		}); gErr != nil {
			return gErr
		}
		conn, _, aErr := slot.AcceptVerified()
		if aErr != nil {
			return aErr
		}
		defer func() { _ = conn.Close() }()
		var hdr [4]byte
		binary.BigEndian.PutUint32(hdr[:], uint32(len(rawSpec)))
		if _, wErr := conn.Write(hdr[:]); wErr != nil {
			return wErr
		}
		if _, wErr := conn.Write(rawSpec); wErr != nil {
			return wErr
		}
		if _, rErr := io.ReadFull(conn, hdr[:]); rErr != nil {
			return rErr
		}
		recBuf := make([]byte, binary.BigEndian.Uint32(hdr[:]))
		if _, rErr := io.ReadFull(conn, recBuf); rErr != nil {
			return rErr
		}
		var uErr error
		rec, uErr = sysvaultagent.UnmarshalHandshakeReceipt(recBuf)
		return uErr
	})
	if hsErr != nil {
		_ = n.Close()
		t.Fatalf("握手交换失败: %v", hsErr)
	}
	return n, errCh, rec
}

func assertSubEntryLifecycleEvict(t *testing.T, cat *i18n.Catalog) {
	t.Helper()
	runDir := shortTempVaultAgentDir(t)
	hsSock := makeControlSocketPath(t, runDir, "hs-ok.sock")
	vaSock := makeControlSocketPath(t, runDir, "va.sock")

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	n, errCh, rec := runSubEntryWithHandshake(t, ctx, hsSock, sysvaultagent.HandshakeSpec{
		Version:     sysvaultagent.HandshakeVersion,
		SocketPath:  vaSock.NativePath(),
		IdleSweepMs: 200,
	}, cat)
	if !rec.Ready || rec.PID == 0 {
		cancel()
		_ = n.Wait()
		t.Fatalf("期望就绪回执，实际=%+v", rec)
	}

	tr, err := sysvaultagent.NewTransport(sysvaultagent.Spec{RunDir: runDir, Entropy: sys.NewCryptoEntropy()})
	if err != nil {
		t.Fatalf("NewTransport: %v", err)
	}
	defer func() { _ = tr.Close() }()
	client, err := vaultagent.NewClient(tr, 5*time.Second)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	var vid [32]byte
	vid[0] = 0x42
	key := offline.SessionKey{VaultID: vid, Generation: 1, DEKKeyID: "dek-1"}
	dek := bytes.Repeat([]byte{0xAB}, 32)
	if err := client.Store(ctx, key, dek, []string{"offline"}, time.Minute); err != nil {
		t.Fatalf("Store: %v", err)
	}
	if unlocked, err := client.Status(ctx, key); err != nil || !unlocked {
		t.Fatalf("Status=%v err=%v，期望 unlocked=true", unlocked, err)
	}
	gotDEK, stores, hit, err := client.Fetch(ctx, key)
	defer clear(gotDEK)
	if err != nil || !hit || !bytes.Equal(gotDEK, dek) || len(stores) != 1 || stores[0] != "offline" {
		t.Fatalf("Fetch 失配: hit=%v stores=%v err=%v", hit, stores, err)
	}
	if err := client.Evict(ctx, vid); err != nil {
		t.Fatalf("Evict: %v", err)
	}

	if err := n.Wait(); err != nil {
		t.Fatalf("Nursery.Wait: %v", err)
	}
	if subErr := <-errCh; subErr != nil {
		t.Fatalf("Evict 自动退出期望 nil，实际=%v", subErr)
	}
	if _, statErr := os.Lstat(vaSock.NativePath()); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("自动退出后 va.sock 未清理: statErr=%v", statErr)
	}
}

func assertSubEntryContextCancel(t *testing.T, cat *i18n.Catalog) {
	t.Helper()
	runDir := shortTempVaultAgentDir(t)
	hsSock := makeControlSocketPath(t, runDir, "hs-cancel.sock")
	vaSock := makeControlSocketPath(t, runDir, "va.sock")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	n, errCh, rec := runSubEntryWithHandshake(t, ctx, hsSock, sysvaultagent.HandshakeSpec{
		Version:     sysvaultagent.HandshakeVersion,
		SocketPath:  vaSock.NativePath(),
		IdleSweepMs: 1000,
	}, cat)
	if !rec.Ready {
		cancel()
		_ = n.Wait()
		t.Fatalf("期望就绪回执，实际=%+v", rec)
	}

	cancel()
	if err := n.Wait(); err != nil {
		t.Fatalf("Nursery.Wait(cancel): %v", err)
	}
	if subErr := <-errCh; subErr != nil {
		t.Fatalf("取消退出期望 nil，实际=%v", subErr)
	}
	if _, statErr := os.Lstat(vaSock.NativePath()); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("取消退出后 va.sock 未清理: statErr=%v", statErr)
	}
}

func assertSubEntrySlotOccupiedReceipt(t *testing.T, cat *i18n.Catalog) {
	t.Helper()
	runDir := shortTempVaultAgentDir(t)
	hsSock := makeControlSocketPath(t, runDir, "hs-occ.sock")
	vaSock := makeControlSocketPath(t, runDir, "va.sock")

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	holdErr := osfs.WithSocketSlot(ctx, vaSock, osfs.SocketSlotOptions{
		ReplaceStale: true,
		FilePerm:     0o600,
		PeerPolicy:   osfs.SocketPeerOwnerOnly,
	}, func(*osfs.SocketSlot) error {
		n, errCh, rec := runSubEntryWithHandshake(t, ctx, hsSock, sysvaultagent.HandshakeSpec{
			Version:     sysvaultagent.HandshakeVersion,
			SocketPath:  vaSock.NativePath(),
			IdleSweepMs: 1000,
		}, cat)
		if err := n.Wait(); err != nil {
			t.Fatalf("Nursery.Wait(occupied): %v", err)
		}
		if subErr := <-errCh; !errors.Is(subErr, osfs.ErrSlotOccupied) {
			t.Fatalf("占位冲突期望 ErrSlotOccupied，实际=%v", subErr)
		}
		if rec.Ready || rec.ErrorCode != sysvaultagent.ErrCodeSlotOccupied || rec.Error == "" {
			t.Fatalf("占位冲突回执失配: %+v", rec)
		}
		return nil
	})
	if holdErr != nil {
		t.Fatalf("WithSocketSlot(hold): %v", holdErr)
	}
	if _, statErr := os.Lstat(filepath.Join(filepath.FromSlash(runDir.String()), "va.sock")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("释放占位后 va.sock 未清理: %v", statErr)
	}
}
