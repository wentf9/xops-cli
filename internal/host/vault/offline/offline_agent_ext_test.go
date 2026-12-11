package offline_test

import (
	"context"
	"errors"
	"io"
	"path/filepath"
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
	"github.com/wentf9/xops-cli/internal/host/vault"
	"github.com/wentf9/xops-cli/internal/host/vault/agent"
	"github.com/wentf9/xops-cli/internal/host/vault/helper"
	"github.com/wentf9/xops-cli/internal/host/vault/offline"
	"go.uber.org/goleak"
)

type pipeRW struct {
	r *io.PipeReader
	w *io.PipeWriter
}

func (p *pipeRW) Read(b []byte) (int, error)  { return p.r.Read(b) }
func (p *pipeRW) Write(b []byte) (int, error) { return p.w.Write(b) }
func (p *pipeRW) Close() error                { return errors.Join(p.w.Close(), p.r.Close()) }

type inMemAgentDialer struct {
	srv     *agent.Server
	started atomic.Bool
	nursery *conc.Nursery
}

func newInMemAgentDialer(t *testing.T, srv *agent.Server) *inMemAgentDialer {
	t.Helper()
	n, err := conc.NewNursery(context.Background())
	if err != nil {
		t.Fatalf("NewNursery: %v", err)
	}
	return &inMemAgentDialer{srv: srv, nursery: n}
}

func (d *inMemAgentDialer) Wait() { _ = d.nursery.Wait() }

func (d *inMemAgentDialer) EnsureStarted(ctx context.Context) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	d.started.Store(true)
	return nil
}

func (d *inMemAgentDialer) Dial(ctx context.Context) (io.ReadWriteCloser, error) {
	if ctx == nil {
		return nil, ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !d.started.Load() {
		return nil, ports.ErrNotFound
	}
	r1, w1 := io.Pipe()
	r2, w2 := io.Pipe()
	cEnd := &pipeRW{r: r1, w: w2}
	sEnd := &pipeRW{r: r2, w: w1}
	if err := d.nursery.Go(func(context.Context) error {
		d.srv.HandleConn(ctx, sEnd)
		return nil
	}); err != nil {
		_ = cEnd.Close()
		_ = sEnd.Close()
		return nil, err
	}
	return cEnd, nil
}

func newAgentVault(t *testing.T, dir string, clk ports.Clock, ttl time.Duration, cache offline.DEKSessionCache) *offline.Vault {
	t.Helper()
	rootDir, err := pathalg.ParseLocalDir(dir)
	if err != nil {
		t.Fatalf("ParseLocalDir: %v", err)
	}
	params, err := helper.NewArgon2idParams(1, 1024, 1)
	if err != nil {
		t.Fatalf("NewArgon2idParams: %v", err)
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
		t.Fatalf("NewVault: %v", err)
	}
	return v
}

func TestOfflineVault_AgentSessionLifecycle_InitCloseRouterLockAndTTL(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	clk := newFakeClock(time.Date(2026, 12, 9, 15, 0, 0, 0, time.UTC))
	ttl := 10 * time.Minute

	var emptyHits atomic.Int32
	srv, err := agent.NewServer(agent.ServerSpec{
		Clock:   clk,
		OnEmpty: func() { emptyHits.Add(1) },
	})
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

	dir := newFreshVaultDir(t)
	ref1 := tck.MustRef(t, "offline", "ssh-pass")
	ref2 := tck.MustRef(t, "offline", "db-pass")

	vNoCache := newAgentVault(t, dir, clk, ttl, nil)
	if vNoCache.HasSessionCache() {
		t.Fatal("未注入 SessionCache 时 HasSessionCache 应为 false")
	}

	v1 := newAgentVault(t, dir, clk, ttl, cli)
	if !v1.HasSessionCache() {
		t.Fatal("注入 SessionCache 时 HasSessionCache 应为 true")
	}
	mustInitVault(t, v1, "agent-master-pass!")
	putSecret(t, v1, ref1, "secret-1")
	if srv.EntryCount() != 1 {
		t.Fatalf("Init 后代理应缓存 1 条 DEK，实际=%d", srv.EntryCount())
	}

	assertVaultAgentState(t, ctx, v1, ref1, ref2, dir, clk, ttl, srv, cli)
	assertVaultAgentLockAndTTLExpiry(t, ctx, dir, ref1, clk, ttl, srv, dialer, cli, &emptyHits)
}

func assertVaultAgentState(
	t *testing.T,
	ctx context.Context,
	v1 *offline.Vault,
	ref1, ref2 secret.Ref,
	dir string,
	clk ports.Clock,
	ttl time.Duration,
	srv *agent.Server,
	cli *agent.Client,
) {
	t.Helper()
	// 通过 RouterVault.Close() 模拟普通 CLI 进程退出：调用 v1.Close()，不驱逐代理。
	router, err := vault.NewRouterVault(vault.RouterSpec{
		Stores: map[string]vault.RouterStoreEntry{"offline": {Vault: v1}},
	})
	if err != nil {
		t.Fatalf("NewRouterVault: %v", err)
	}
	if err := router.Close(); err != nil {
		t.Fatalf("RouterVault.Close: %v", err)
	}
	if srv.EntryCount() != 1 {
		t.Fatalf("RouterVault.Close/Vault.Close 不应驱逐代理缓存，实际=%d", srv.EntryCount())
	}

	// 第二个全新 Vault 实例应透明命中代理并可执行读/写/删。
	v2 := newAgentVault(t, dir, clk, ttl, cli)
	assertVaultState(t, ctx, v2, ports.VaultStateUnlocked, "v2")
	assertSecretEquals(t, v2, ref1, "secret-1")
	putSecret(t, v2, ref2, "secret-2")
	assertSecretEquals(t, v2, ref2, "secret-2")
	if err := v2.Delete(ctx, ref2); err != nil {
		t.Fatalf("v2.Delete: %v", err)
	}
	if err := v2.Close(); err != nil {
		t.Fatalf("v2.Close: %v", err)
	}
}

func assertVaultAgentLockAndTTLExpiry(
	t *testing.T,
	ctx context.Context,
	dir string,
	ref1 secret.Ref,
	clk *fakeClock,
	ttl time.Duration,
	srv *agent.Server,
	dialer *inMemAgentDialer,
	cli *agent.Client,
	emptyHits *atomic.Int32,
) {
	t.Helper()
	v3 := newAgentVault(t, dir, clk, ttl, cli)
	if err := v3.Lock(ctx); err != nil {
		t.Fatalf("v3.Lock: %v", err)
	}
	dialer.Wait()
	if srv.EntryCount() != 0 || emptyHits.Load() != 1 {
		t.Fatalf("Lock 后应驱逐代理并触发 OnEmpty: entries=%d empty=%d", srv.EntryCount(), emptyHits.Load())
	}

	srv2, err := agent.NewServer(agent.ServerSpec{Clock: clk})
	if err != nil {
		t.Fatalf("NewServer(2): %v", err)
	}
	defer func() { _ = srv2.Close() }()
	dialer2 := newInMemAgentDialer(t, srv2)
	defer dialer2.Wait()
	cli2, err := agent.NewClient(dialer2, 2*time.Second)
	if err != nil {
		t.Fatalf("NewClient(2): %v", err)
	}

	v4 := newAgentVault(t, dir, clk, ttl, cli2)
	assertVaultState(t, ctx, v4, ports.VaultStateLocked, "v4")
	if err := v4.WithSecret(ctx, ref1, func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrVaultLocked) {
		t.Fatalf("Lock 后 v4 WithSecret = %v, 期望 ErrVaultLocked", err)
	}

	mustUnlockVault(t, v4, "agent-master-pass!")
	if err := v4.Close(); err != nil {
		t.Fatalf("v4.Close: %v", err)
	}
	clk.Advance(ttl)
	v5 := newAgentVault(t, dir, clk, ttl, cli2)
	assertVaultState(t, ctx, v5, ports.VaultStateLocked, "v5")
	if err := v5.WithSecret(ctx, ref1, func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrVaultLocked) {
		t.Fatalf("TTL 超期后 v5 WithSecret = %v, 期望 ErrVaultLocked", err)
	}
	if srv2.EntryCount() != 0 {
		t.Fatalf("TTL 超期后代理条目应清空，实际=%d", srv2.EntryCount())
	}
}

func assertVaultState(t *testing.T, ctx context.Context, v *offline.Vault, want ports.VaultState, label string) {
	t.Helper()
	st, err := v.Status(ctx)
	if err != nil || st.State() != want {
		t.Fatalf("%s Status = (%+v, %v), 期望 %v", label, st, err, want)
	}
}

func TestOfflineVault_AgentSessionEvictedByRestoreReencryptAndRewrapToKeyFile(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	clk := newFakeClock(time.Date(2026, 12, 9, 16, 0, 0, 0, time.UTC))
	ttl := 10 * time.Minute

	srv, err := agent.NewServer(agent.ServerSpec{Clock: clk})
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

	dir := newFreshVaultDir(t)
	const pass = "maint-agent-passphrase!"
	ref := tck.MustRef(t, "offline", "item-1")
	v1 := newAgentVault(t, dir, clk, ttl, cli)
	mustInitVault(t, v1, pass)
	putSecret(t, v1, ref, "val-gen0")

	backupDir, err := pathalg.ParseLocalDir(filepath.Join(t.TempDir(), "backup"))
	if err != nil {
		t.Fatalf("ParseLocalDir(backup): %v", err)
	}
	cloneReq, err := ports.NewVaultCloneRequest(ports.VaultCloneRequestSpec{DestDir: backupDir})
	if err != nil {
		t.Fatalf("NewVaultCloneRequest: %v", err)
	}
	if _, err := v1.Clone(ctx, cloneReq); err != nil {
		t.Fatalf("Clone: %v", err)
	}

	// DryRun Reencrypt 不得驱逐代理缓存；Live Reencrypt 必须驱逐旧 DEK。
	dryReq, _ := ports.NewVaultReencryptRequest(ports.VaultReencryptRequestSpec{DryRun: true})
	_ = mustReencryptWithPass(t, ctx, v1, dryReq, pass)
	if srv.EntryCount() != 1 {
		t.Fatalf("DryRun Reencrypt 不应驱逐代理缓存，实际=%d", srv.EntryCount())
	}
	liveReq, _ := ports.NewVaultReencryptRequest(ports.VaultReencryptRequestSpec{})
	_ = mustReencryptWithPass(t, ctx, v1, liveReq, pass)
	if srv.EntryCount() != 0 {
		t.Fatalf("Live Reencrypt 后必须驱逐代理缓存，实际=%d", srv.EntryCount())
	}
	v2 := newAgentVault(t, dir, clk, ttl, cli)
	assertVaultState(t, ctx, v2, ports.VaultStateLocked, "post-reencrypt")

	assertRestoreAndRewrapEvictAgent(t, ctx, dir, backupDir, pass, clk, ttl, srv, cli, v2)
}

func assertRestoreAndRewrapEvictAgent(
	t *testing.T,
	ctx context.Context,
	dir string,
	backupDir pathalg.LocalDir,
	pass string,
	clk ports.Clock,
	ttl time.Duration,
	srv *agent.Server,
	cli *agent.Client,
	v2 *offline.Vault,
) {
	t.Helper()
	mustUnlockVault(t, v2, pass)
	if srv.EntryCount() != 1 {
		t.Fatalf("重新 Unlock 后代理应有 1 条目，实际=%d", srv.EntryCount())
	}
	restoreReq, err := ports.NewVaultRestoreRequest(ports.VaultRestoreRequestSpec{SourceDir: backupDir, Force: true})
	if err != nil {
		t.Fatalf("NewVaultRestoreRequest: %v", err)
	}
	if _, err := v2.Restore(ctx, restoreReq); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if srv.EntryCount() != 0 {
		t.Fatalf("Restore 后必须驱逐代理缓存，实际=%d", srv.EntryCount())
	}
	v3 := newAgentVault(t, dir, clk, ttl, cli)
	assertVaultState(t, ctx, v3, ports.VaultStateLocked, "post-restore")

	mustUnlockVault(t, v3, pass)
	if srv.EntryCount() != 1 {
		t.Fatalf("Unlock 后代理应有 1 条目，实际=%d", srv.EntryCount())
	}
	keyDir, _ := pathalg.ParseLocalDir(t.TempDir())
	keyDest, _ := pathalg.ParseLocalRootedDest("rewrap.key")
	rewrapReq, err := ports.NewVaultRewrapRequest(ports.VaultRewrapRequestSpec{
		TargetUnlockMode: ports.VaultUnlockModeKeyFile,
		NewKeyFileDir:    algebraic.Some(keyDir),
		NewKeyFileDest:   algebraic.Some(keyDest),
	})
	if err != nil {
		t.Fatalf("NewVaultRewrapRequest: %v", err)
	}
	if err := secret.WithBytes([]byte(pass), func(p *secret.SecretBox) error {
		_, rErr := v3.Rewrap(ctx, rewrapReq, p, nil)
		return rErr
	}); err != nil {
		t.Fatalf("Rewrap(to key_file): %v", err)
	}
	if srv.EntryCount() != 0 {
		t.Fatalf("Rewrap 切换至 key_file 后必须驱逐代理缓存，实际=%d", srv.EntryCount())
	}
}

type errSessionCache struct {
	storeErr  error
	fetchErr  error
	statusErr error
	evictErr  error
}

func (e *errSessionCache) Store(context.Context, offline.SessionKey, []byte, []string, time.Duration) error {
	return e.storeErr
}
func (e *errSessionCache) Fetch(context.Context, offline.SessionKey) ([]byte, []string, bool, error) {
	return nil, nil, false, e.fetchErr
}
func (e *errSessionCache) Status(context.Context, offline.SessionKey) (bool, error) {
	return false, e.statusErr
}
func (e *errSessionCache) Evict(context.Context, [32]byte) error {
	return e.evictErr
}

func TestOfflineVault_AgentSessionGenerationMismatchAndStoreErrorPropagation(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	clk := newFakeClock(time.Date(2026, 12, 9, 17, 0, 0, 0, time.UTC))
	ttl := 10 * time.Minute

	srv, err := agent.NewServer(agent.ServerSpec{Clock: clk})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer func() { _ = srv.Close() }()
	dialer := newInMemAgentDialer(t, srv)
	defer dialer.Wait()
	cli, _ := agent.NewClient(dialer, 2*time.Second)

	dir := newFreshVaultDir(t)
	const pass = "gen-mismatch-pass!"
	ref := tck.MustRef(t, "offline", "k")

	v1 := newAgentVault(t, dir, clk, ttl, cli)
	mustInitVault(t, v1, pass)
	putSecret(t, v1, ref, "v0")
	_ = v1.Close()

	// 无代理的外部实例执行 Reencrypt，使磁盘 generation 变为 1，而代理仍保留 gen 0。
	vExt := newAgentVault(t, dir, clk, ttl, nil)
	liveReq, _ := ports.NewVaultReencryptRequest(ports.VaultReencryptRequestSpec{})
	_ = mustReencryptWithPass(t, ctx, vExt, liveReq, pass)

	v2 := newAgentVault(t, dir, clk, ttl, cli)
	if st, sErr := v2.Status(ctx); sErr != nil || st.State() != ports.VaultStateLocked {
		t.Fatalf("generation 失配时 Status = (%+v, %v), 期望 Locked", st, sErr)
	}
	if err := v2.WithSecret(ctx, ref, func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrVaultLocked) {
		t.Fatalf("generation 失配时 WithSecret = %v, 期望 ErrVaultLocked", err)
	}

	// 显式注入 SessionCache 时，Init/Unlock 若 Store 失败必须诚实返回错误并保持干净未初始化/锁定态。
	wantErr := errors.New("agent unavailable")
	failCache := &errSessionCache{storeErr: wantErr}
	failInitDir := newFreshVaultDir(t)
	vFailInit := newAgentVault(t, failInitDir, clk, ttl, failCache)
	if err := secret.WithBytes([]byte(pass), func(p *secret.SecretBox) error {
		return vFailInit.Init(ctx, p)
	}); !errors.Is(err, wantErr) {
		t.Fatalf("Store 失败时 Init = %v, 期望 %v", err, wantErr)
	}
	assertVaultState(t, ctx, vFailInit, ports.VaultStateUninitialized, "fail-init")
	if err := vFailInit.WithSecret(ctx, ref, func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrVaultLocked) {
		t.Fatalf("Init 回滚后 WithSecret = %v, 期望 ErrVaultLocked", err)
	}
	// 回滚后磁盘无残留 vault.meta.json，换正常缓存重试 Init 必须成功而非 ErrAlreadyExists。
	vRetryInit := newAgentVault(t, failInitDir, clk, ttl, nil)
	mustInitVault(t, vRetryInit, pass)

	vFailUnlock := newAgentVault(t, dir, clk, ttl, failCache)
	if err := secret.WithBytes([]byte(pass), func(p *secret.SecretBox) error {
		return vFailUnlock.Unlock(ctx, p)
	}); !errors.Is(err, wantErr) {
		t.Fatalf("Store 失败时 Unlock = %v, 期望 %v", err, wantErr)
	}
	assertVaultState(t, ctx, vFailUnlock, ports.VaultStateLocked, "fail-unlock")
	if err := vFailUnlock.WithSecret(ctx, ref, func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrVaultLocked) {
		t.Fatalf("Unlock 失败后 WithSecret = %v, 期望 ErrVaultLocked", err)
	}
}

func TestOfflineVault_SessionCacheDefenseInDepthAndPathTooLong(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	clk := newFakeClock(time.Date(2026, 12, 9, 18, 0, 0, 0, time.UTC))
	rootDir, err := pathalg.ParseLocalDir(newFreshVaultDir(t))
	if err != nil {
		t.Fatalf("ParseLocalDir: %v", err)
	}
	params, err := helper.NewArgon2idParams(1, 1024, 1)
	if err != nil {
		t.Fatalf("NewArgon2idParams: %v", err)
	}
	stubCache := &errSessionCache{}

	if _, err := offline.NewVault(offline.Spec{
		ScopedFS:       osfs.NewScopedRootFS(),
		RootDir:        rootDir,
		Entropy:        sys.NewCryptoEntropy(),
		Clock:          clk,
		KDFParams:      params,
		NonInteractive: true,
		SessionCache:   stubCache,
	}); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("NonInteractive=true 绑定 SessionCache 必须 fail-closed 返回 ErrInvalidArgument，实际=%v", err)
	}

	kfDir, _ := pathalg.ParseLocalDir(t.TempDir())
	kfDest, _ := pathalg.ParseLocalRootedDest("vault.key")
	if _, err := offline.NewVault(offline.Spec{
		ScopedFS:     osfs.NewScopedRootFS(),
		RootDir:      rootDir,
		Entropy:      sys.NewCryptoEntropy(),
		Clock:        clk,
		UnlockMode:   offline.UnlockModeKeyFile,
		KeyFile:      offline.KeyFileSpec{RootDir: kfDir, FileName: kfDest},
		SessionCache: stubCache,
	}); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("UnlockModeKeyFile 绑定 SessionCache 必须 fail-closed 返回 ErrInvalidArgument，实际=%v", err)
	}

	// 超长 socket 路径（ErrControlPathTooLong）：只读 Status/Fetch/Evict 降级 miss/no-op，Init/Unlock 诚实报错并回滚。
	tooLongCache := &errSessionCache{
		storeErr:  osfs.ErrControlPathTooLong,
		fetchErr:  osfs.ErrControlPathTooLong,
		statusErr: osfs.ErrControlPathTooLong,
		evictErr:  osfs.ErrControlPathTooLong,
	}
	const pass = "path-too-long-pass!"
	ref := tck.MustRef(t, "offline", "k")

	vInitTooLong := newAgentVault(t, newFreshVaultDir(t), clk, 10*time.Minute, tooLongCache)
	if err := secret.WithBytes([]byte(pass), func(p *secret.SecretBox) error {
		return vInitTooLong.Init(ctx, p)
	}); !errors.Is(err, osfs.ErrControlPathTooLong) {
		t.Fatalf("ErrControlPathTooLong Init = %v, 期望 ErrControlPathTooLong", err)
	}
	assertVaultState(t, ctx, vInitTooLong, ports.VaultStateUninitialized, "too-long-init")

	readyDir := newFreshVaultDir(t)
	vSeed := newAgentVault(t, readyDir, clk, 10*time.Minute, nil)
	mustInitVault(t, vSeed, pass)
	putSecret(t, vSeed, ref, "v-secret")
	_ = vSeed.Close()

	vTooLong := newAgentVault(t, readyDir, clk, 10*time.Minute, tooLongCache)
	assertVaultState(t, ctx, vTooLong, ports.VaultStateLocked, "too-long-status")
	if err := vTooLong.WithSecret(ctx, ref, func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrVaultLocked) {
		t.Fatalf("ErrControlPathTooLong WithSecret = %v, 期望 ErrVaultLocked", err)
	}
	if err := vTooLong.Lock(ctx); err != nil {
		t.Fatalf("ErrControlPathTooLong Lock 应安全返回 nil，实际=%v", err)
	}
	if err := secret.WithBytes([]byte(pass), func(p *secret.SecretBox) error {
		return vTooLong.Unlock(ctx, p)
	}); !errors.Is(err, osfs.ErrControlPathTooLong) {
		t.Fatalf("ErrControlPathTooLong Unlock = %v, 期望 ErrControlPathTooLong", err)
	}
	assertVaultState(t, ctx, vTooLong, ports.VaultStateLocked, "too-long-post-failed-unlock")
}
