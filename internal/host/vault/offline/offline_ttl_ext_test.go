package offline_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck"
	"github.com/wentf9/xops-cli/internal/host/sys"
	"github.com/wentf9/xops-cli/internal/host/vault/helper"
	"github.com/wentf9/xops-cli/internal/host/vault/offline"
	"go.uber.org/goleak"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock(start time.Time) *fakeClock { return &fakeClock{now: start} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Since(t time.Time) time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now.Sub(t)
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func (c *fakeClock) NewTimer(time.Duration) ports.Timer { return fakeTimer{} }
func (c *fakeClock) Sleep(ctx context.Context, _ time.Duration) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	return ctx.Err()
}

type fakeTimer struct{}

func (fakeTimer) C() <-chan time.Time      { return nil }
func (fakeTimer) Stop() bool               { return false }
func (fakeTimer) Reset(time.Duration) bool { return false }

func TestOfflineVault_DeterministicIdleTTLAndReadOnlyTimeouts(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	fsPort := osfs.NewScopedRootFS()
	ent := sys.NewCryptoEntropy()
	params, _ := helper.NewArgon2idParams(1, 1024, 1)
	dir, _ := pathalg.ParseLocalDir(newFreshVaultDir(t))

	// 1. 缺 Clock 但设 UnlockIdleTTL > 0，或任意负超时均须失败关闭。
	if _, err := offline.NewVault(offline.Spec{ScopedFS: fsPort, RootDir: dir, Entropy: ent, UnlockIdleTTL: time.Minute}); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("UnlockIdleTTL>0 缺 Clock = %v, 期望 ErrInvalidArgument", err)
	}
	for _, sp := range []offline.Spec{
		{ScopedFS: fsPort, RootDir: dir, Entropy: ent, UnlockIdleTTL: -time.Second},
		{ScopedFS: fsPort, RootDir: dir, Entropy: ent, PromptTimeout: -time.Second},
		{ScopedFS: fsPort, RootDir: dir, Entropy: ent, UnlockTimeout: -time.Second},
	} {
		if _, err := offline.NewVault(sp); !errors.Is(err, ports.ErrInvalidArgument) {
			t.Fatalf("负时长 Spec NewVault = %v, 期望 ErrInvalidArgument", err)
		}
	}

	// 2. passphrase 模式假 Clock 确定性驱动 unlock_idle_ttl 自动锁库（零 time.Sleep）。
	clk := newFakeClock(time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC))
	ttl := 5 * time.Minute
	vPass, err := offline.NewVault(offline.Spec{
		ScopedFS:       fsPort,
		RootDir:        dir,
		Entropy:        ent,
		Clock:          clk,
		KDFParams:      params,
		UnlockIdleTTL:  ttl,
		PromptTimeout:  30 * time.Second,
		UnlockTimeout:  10 * time.Second,
		NonInteractive: false,
	})
	if err != nil {
		t.Fatalf("NewVault(passphrase+ttl): %v", err)
	}
	if vPass.UnlockMode() != offline.UnlockModePassphrase || vPass.ReadOnly() || vPass.NonInteractive() ||
		vPass.UnlockIdleTTL() != ttl || vPass.PromptTimeout() != 30*time.Second || vPass.UnlockTimeout() != 10*time.Second {
		t.Fatalf("Vault 配置 getter 返回与预期不符")
	}
	mustInitVault(t, vPass, "ttl-pass")
	ref := tck.MustRef(t, "offline", "ttl-item")
	putSecret(t, vPass, ref, "ttl-secret")

	// 推进 4m59s：仍保持解锁并刷新活跃时间。
	clk.Advance(ttl - time.Second)
	assertSecretEquals(t, vPass, ref, "ttl-secret")
	// 再推进 4m59s（相对上次访问仍未超期）：保持解锁。
	clk.Advance(ttl - time.Second)
	assertSecretEquals(t, vPass, ref, "ttl-secret")
	// 推进满 5m：Status 与 WithSecret 确定性锁库清零内存 AEAD。
	clk.Advance(ttl)
	if st, sErr := vPass.Status(ctx); sErr != nil || st.State() != ports.VaultStateLocked {
		t.Fatalf("超期后 Status = (%+v, %v), 期望 Locked", st, sErr)
	}
	if err := vPass.WithSecret(ctx, ref, func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrVaultLocked) {
		t.Fatalf("超期后 WithSecret = %v, 期望 ErrVaultLocked", err)
	}
	// 重新 Unlock 后恢复访问。
	if err := secret.WithBytes([]byte("ttl-pass"), func(pass *secret.SecretBox) error {
		return vPass.Unlock(ctx, pass)
	}); err != nil {
		t.Fatalf("重新 Unlock 失败: %v", err)
	}
	assertSecretEquals(t, vPass, ref, "ttl-secret")

	// 3. key_file 模式假 Clock 超期自动清零内存 AEAD；若空闲期间密钥文件丢失则按需重解锁失败关闭。
	assertKeyFileIdleTTLAndReadOnly(t, clk, ttl)
}

func assertKeyFileIdleTTLAndReadOnly(t *testing.T, clk *fakeClock, ttl time.Duration) {
	t.Helper()
	ctx := context.Background()
	keyBytes := bytes.Repeat([]byte{0xCC}, offline.KeyFileBytes)
	kd, kn, kfPath := writeKeyFileInSandbox(t, keyBytes)
	kfDir := newFreshVaultDir(t)
	vKF := newKeyFileVault(t, kfDir, kd, kn, clk, ttl, false)
	if err := vKF.InitWithKeyFile(ctx); err != nil {
		t.Fatalf("InitWithKeyFile: %v", err)
	}
	ref := tck.MustRef(t, "offline", "kf-ttl")
	putSecret(t, vKF, ref, "kf-secret")

	clk.Advance(ttl)
	if st, err := vKF.Status(ctx); err != nil || st.State() != ports.VaultStateLocked {
		t.Fatalf("key_file 超期 Status = (%+v, %v), 期望 Locked", st, err)
	}
	// 删除密钥文件证明内存 AEAD 已被清零，重新访问不会复用旧内存句柄。
	if err := os.Remove(kfPath); err != nil {
		t.Fatalf("删除密钥文件失败: %v", err)
	}
	if err := vKF.WithSecret(ctx, ref, func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrVaultLocked) {
		t.Fatalf("密钥文件缺失后 WithSecret = %v, 期望 ErrVaultLocked", err)
	}
	// 恢复合法 0600 密钥文件后可按需自动重解锁并读取。
	if err := os.WriteFile(kfPath, keyBytes, 0o600); err != nil {
		t.Fatalf("恢复密钥文件失败: %v", err)
	}
	assertSecretEquals(t, vKF, ref, "kf-secret")

	// ReadOnly=true 阻断 InitWithKeyFile / PutAndVerify / Delete，保留 WithSecret 正常。
	vRO := newKeyFileVault(t, kfDir, kd, kn, clk, ttl, true)
	if !vRO.ReadOnly() || !vRO.NonInteractive() {
		t.Fatal("只读 key_file Vault ReadOnly/NonInteractive 应为 true")
	}
	assertSecretEquals(t, vRO, ref, "kf-secret")
	if err := vRO.Delete(ctx, ref); !errors.Is(err, ports.ErrPermissionDenied) {
		t.Fatalf("只读 Delete = %v, 期望 ErrPermissionDenied", err)
	}
	if err := secret.WithBytes([]byte("blocked"), func(box *secret.SecretBox) error {
		if pErr := vRO.PutAndVerify(ctx, ref, box); !errors.Is(pErr, ports.ErrPermissionDenied) {
			t.Fatalf("只读 PutAndVerify = %v, 期望 ErrPermissionDenied", pErr)
		}
		return nil
	}); err != nil {
		t.Fatalf("WithBytes: %v", err)
	}
	vFreshRO := newKeyFileVault(t, newFreshVaultDir(t), kd, kn, clk, ttl, true)
	if err := vFreshRO.InitWithKeyFile(ctx); !errors.Is(err, ports.ErrPermissionDenied) {
		t.Fatalf("只读 InitWithKeyFile = %v, 期望 ErrPermissionDenied", err)
	}
	// 零值 Vault 安全 getter 默认最严。
	var zero offline.Vault
	if !zero.ReadOnly() || !zero.NonInteractive() || zero.UnlockMode() != offline.UnlockModeUnset {
		t.Fatal("零值 Vault 须满足失败关闭默认")
	}
}
