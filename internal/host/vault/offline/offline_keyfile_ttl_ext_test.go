package offline_test

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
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

func writeKeyFileInSandbox(t *testing.T, raw []byte) (pathalg.LocalDir, pathalg.LocalRootedDest, string) {
	t.Helper()
	keyDirRaw := filepath.Join(t.TempDir(), "keydir")
	keyDir, err := pathalg.ParseLocalDir(keyDirRaw)
	if err != nil {
		t.Fatalf("ParseLocalDir(keydir): %v", err)
	}
	fsPort := osfs.NewScopedRootFS()
	if err := fsPort.EnsureRoot(keyDir, 0o700); err != nil {
		t.Fatalf("EnsureRoot(keydir): %v", err)
	}
	keyName, err := pathalg.ParseLocalRootedDest("vault.key")
	if err != nil {
		t.Fatalf("ParseLocalRootedDest: %v", err)
	}
	err = fsPort.WithRoot(keyDir, func(root ports.RootHandle) error {
		return root.AtomicReplace(keyName, 0o600, func(w io.Writer) error {
			_, wErr := w.Write(raw)
			return wErr
		})
	})
	if err != nil {
		t.Fatalf("写入沙箱密钥文件失败: %v", err)
	}
	return keyDir, keyName, filepath.Join(keyDirRaw, "vault.key")
}

func newKeyFileVault(
	t *testing.T,
	vaultDirRaw string,
	keyDir pathalg.LocalDir,
	keyName pathalg.LocalRootedDest,
	clk ports.Clock,
	ttl time.Duration,
	readOnly bool,
) *offline.Vault {
	t.Helper()
	rootDir, err := pathalg.ParseLocalDir(vaultDirRaw)
	if err != nil {
		t.Fatalf("ParseLocalDir(vault): %v", err)
	}
	v, err := offline.NewVault(offline.Spec{
		ScopedFS:       osfs.NewScopedRootFS(),
		RootDir:        rootDir,
		Entropy:        sys.NewCryptoEntropy(),
		Clock:          clk,
		UnlockMode:     offline.UnlockModeKeyFile,
		KeyFile:        offline.KeyFileSpec{RootDir: keyDir, FileName: keyName},
		ReadOnly:       readOnly,
		NonInteractive: true,
		UnlockIdleTTL:  ttl,
		UnlockTimeout:  5 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewVault(key_file): %v", err)
	}
	return v
}

func TestOfflineVault_KeyFileHKDF_InitUnlockAutoUnlockAndTCK(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	keyBytes := bytes.Repeat([]byte{0xA5}, offline.KeyFileBytes)
	keyDir, keyName, _ := writeKeyFileInSandbox(t, keyBytes)
	vaultDir := newFreshVaultDir(t)

	v1 := newKeyFileVault(t, vaultDir, keyDir, keyName, nil, 0, false)
	if err := v1.InitWithKeyFile(ctx); err != nil {
		t.Fatalf("InitWithKeyFile 失败: %v", err)
	}
	if err := v1.InitWithKeyFile(ctx); !errors.Is(err, ports.ErrAlreadyExists) {
		t.Fatalf("重复 InitWithKeyFile = %v, 期望 ErrAlreadyExists", err)
	}

	// 核验 vault.meta.json 使用 kdf="hkdf-sha256" 且不携带 Argon2id 字段。
	assertKeyFileMetaFormat(t, vaultDir)

	ref := tck.MustRef(t, "offline", "api-token")
	putSecret(t, v1, ref, "hkdf-secret-value")
	assertSecretEquals(t, v1, ref, "hkdf-secret-value")

	// 新实例冷启动未显式 Lock：WithSecret 按需自动读取校验密钥文件完成解锁。
	assertKeyFileColdAutoUnlockAndExplicitLock(t, vaultDir, keyDir, keyName, ref)

	// 错误 32B 密钥文件须返回 ErrAuthFailed。
	wrongDir, wrongName, _ := writeKeyFileInSandbox(t, bytes.Repeat([]byte{0x5A}, offline.KeyFileBytes))
	vWrong := newKeyFileVault(t, vaultDir, wrongDir, wrongName, nil, 0, false)
	if err := vWrong.UnlockWithKeyFile(ctx); !errors.Is(err, ports.ErrAuthFailed) {
		t.Fatalf("错误密钥文件 UnlockWithKeyFile = %v, 期望 ErrAuthFailed", err)
	}

	// key_file 离线库完整通过 SecretVault TCK 与 KeyFileVaultControl TCK。
	runKeyFileSecretVaultTCK(t)
	runKeyFileVaultControlTCK(t)
	assertVaultStatusControlProjection(t)
}

func assertKeyFileMetaFormat(t *testing.T, vaultDir string) {
	t.Helper()
	metaRaw, err := os.ReadFile(filepath.Join(vaultDir, "vault.meta.json"))
	if err != nil {
		t.Fatalf("读取 vault.meta.json 失败: %v", err)
	}
	var metaMap map[string]any
	if err := jsonv2.Unmarshal(metaRaw, &metaMap); err != nil {
		t.Fatalf("解析 vault.meta.json 失败: %v", err)
	}
	if metaMap["kdf"] != "hkdf-sha256" {
		t.Fatalf("meta.kdf = %v, 期望 hkdf-sha256", metaMap["kdf"])
	}
	if _, hasTime := metaMap["kdf_time"]; hasTime {
		t.Fatalf("hkdf-sha256 元数据不应序列化 kdf_time: %s", string(metaRaw))
	}
}

func assertKeyFileColdAutoUnlockAndExplicitLock(t *testing.T, vaultDir string, keyDir pathalg.LocalDir, keyName pathalg.LocalRootedDest, ref secret.Ref) {
	t.Helper()
	ctx := context.Background()
	v2 := newKeyFileVault(t, vaultDir, keyDir, keyName, nil, 0, false)
	if st, sErr := v2.Status(ctx); sErr != nil || st.State() != ports.VaultStateLocked {
		t.Fatalf("冷启动 Status = (%+v, %v), 期望 Locked", st, sErr)
	}
	assertSecretEquals(t, v2, ref, "hkdf-secret-value")
	if st, sErr := v2.Status(ctx); sErr != nil || st.State() != ports.VaultStateUnlocked {
		t.Fatalf("按需解锁后 Status = (%+v, %v), 期望 Unlocked", st, sErr)
	}
	if err := v2.Lock(ctx); err != nil {
		t.Fatalf("Lock 失败: %v", err)
	}
	if err := v2.WithSecret(ctx, ref, func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrVaultLocked) {
		t.Fatalf("显式 Lock 后 WithSecret = %v, 期望 ErrVaultLocked", err)
	}
	if err := v2.Unlock(ctx, nil); err != nil {
		t.Fatalf("key_file Unlock(ctx, nil) 失败: %v", err)
	}
	assertSecretEquals(t, v2, ref, "hkdf-secret-value")
}

func runKeyFileSecretVaultTCK(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	t.Run("SecretVaultTCK_KeyFile", func(t *testing.T) {
		tck.RunSecretVaultSuite(t, tck.SecretVaultFixture{
			NewVault: func(t *testing.T) ports.SecretVault {
				kd, kn, _ := writeKeyFileInSandbox(t, bytes.Repeat([]byte{0x33}, offline.KeyFileBytes))
				v := newKeyFileVault(t, newFreshVaultDir(t), kd, kn, nil, 0, false)
				if err := v.InitWithKeyFile(ctx); err != nil {
					t.Fatalf("InitWithKeyFile: %v", err)
				}
				return v
			},
			NewLockedVault: func(t *testing.T) ports.SecretVault {
				kd, kn, _ := writeKeyFileInSandbox(t, bytes.Repeat([]byte{0x44}, offline.KeyFileBytes))
				v := newKeyFileVault(t, newFreshVaultDir(t), kd, kn, nil, 0, false)
				if err := v.InitWithKeyFile(ctx); err != nil {
					t.Fatalf("InitWithKeyFile: %v", err)
				}
				if err := v.Lock(ctx); err != nil {
					t.Fatalf("Lock: %v", err)
				}
				return v
			},
		})
	})
}

func runKeyFileVaultControlTCK(t *testing.T) {
	t.Helper()
	t.Run("KeyFileVaultControlTCK", func(t *testing.T) {
		tck.RunKeyFileVaultControlSuite(t, tck.KeyFileVaultControlFixture{
			NewUninitialized: func(t *testing.T) ports.VaultControlPort {
				kd, kn, _ := writeKeyFileInSandbox(t, bytes.Repeat([]byte{0x66}, offline.KeyFileBytes))
				return newKeyFileVault(t, newFreshVaultDir(t), kd, kn, nil, 0, false)
			},
		})
	})
}

func assertVaultStatusFields(
	t *testing.T,
	label string,
	v *offline.Vault,
	wantState ports.VaultState,
	wantMode ports.VaultUnlockMode,
	wantNonInter bool,
	wantTimeout time.Duration,
) {
	t.Helper()
	st, sErr := v.Status(context.Background())
	if sErr != nil {
		t.Fatalf("%s Status: %v", label, sErr)
	}
	if st.State() != wantState || st.EffectiveUnlockMode() != wantMode || st.NonInteractive() != wantNonInter {
		t.Fatalf("%s Status 投影失配: state=%v mode=%v nonInter=%v", label, st.State(), st.EffectiveUnlockMode(), st.NonInteractive())
	}
	gotPT, hasPT := st.PromptTimeout().Get()
	if wantTimeout > 0 && (!hasPT || gotPT.Std() != wantTimeout) {
		t.Fatalf("%s PromptTimeout 失配: has=%v got=%v want=%v", label, hasPT, gotPT, wantTimeout)
	}
	if wantTimeout == 0 && hasPT {
		t.Fatalf("%s PromptTimeout 期望 None，实际=%v", label, gotPT)
	}
}

func assertVaultStatusControlProjection(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	kd, kn, _ := writeKeyFileInSandbox(t, bytes.Repeat([]byte{0x7A}, offline.KeyFileBytes))
	kfRoot, err := pathalg.ParseLocalDir(newFreshVaultDir(t))
	if err != nil {
		t.Fatalf("ParseLocalDir(kfRoot): %v", err)
	}
	vKF, err := offline.NewVault(offline.Spec{
		ScopedFS:       osfs.NewScopedRootFS(),
		RootDir:        kfRoot,
		Entropy:        sys.NewCryptoEntropy(),
		UnlockMode:     offline.UnlockModeKeyFile,
		KeyFile:        offline.KeyFileSpec{RootDir: kd, FileName: kn},
		NonInteractive: true,
		PromptTimeout:  15 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewVault(key_file projection): %v", err)
	}
	assertVaultStatusFields(t, "kf_uninit", vKF, ports.VaultStateUninitialized, ports.VaultUnlockModeKeyFile, true, 15*time.Second)
	if err := vKF.Init(ctx, nil); err != nil {
		t.Fatalf("key_file Init(ctx, nil): %v", err)
	}
	assertVaultStatusFields(t, "kf_unlocked", vKF, ports.VaultStateUnlocked, ports.VaultUnlockModeKeyFile, true, 15*time.Second)
	if err := vKF.Lock(ctx); err != nil {
		t.Fatalf("key_file Lock: %v", err)
	}
	assertVaultStatusFields(t, "kf_locked", vKF, ports.VaultStateLocked, ports.VaultUnlockModeKeyFile, true, 15*time.Second)

	// 只读 key_file 实例通过 Init(ctx, nil) 也须返回 ErrPermissionDenied。
	vKFRO := newKeyFileVault(t, newFreshVaultDir(t), kd, kn, nil, 0, true)
	if err := vKFRO.Init(ctx, nil); !errors.Is(err, ports.ErrPermissionDenied) {
		t.Fatalf("只读 key_file Init(ctx, nil) = %v, 期望 ErrPermissionDenied", err)
	}

	// passphrase 模式覆盖 PromptTimeout 为正与为 0 两种路径。
	ppRoot, _ := pathalg.ParseLocalDir(newFreshVaultDir(t))
	params, _ := helper.NewArgon2idParams(1, 1024, 1)
	vPP, err := offline.NewVault(offline.Spec{
		ScopedFS:       osfs.NewScopedRootFS(),
		RootDir:        ppRoot,
		Entropy:        sys.NewCryptoEntropy(),
		KDFParams:      params,
		NonInteractive: false,
		PromptTimeout:  20 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewVault(passphrase projection): %v", err)
	}
	assertVaultStatusFields(t, "pp_uninit", vPP, ports.VaultStateUninitialized, ports.VaultUnlockModePassphrase, false, 20*time.Second)
	mustInitVault(t, vPP, "proj-pass")
	assertVaultStatusFields(t, "pp_unlocked", vPP, ports.VaultStateUnlocked, ports.VaultUnlockModePassphrase, false, 20*time.Second)
	if err := vPP.Lock(ctx); err != nil {
		t.Fatalf("pp Lock: %v", err)
	}
	assertVaultStatusFields(t, "pp_locked", vPP, ports.VaultStateLocked, ports.VaultUnlockModePassphrase, false, 20*time.Second)

	vPPNoPT := newTestOfflineVault(t, newFreshVaultDir(t), false)
	assertVaultStatusFields(t, "pp_zero_timeout", vPPNoPT, ports.VaultStateUninitialized, ports.VaultUnlockModePassphrase, false, 0)
}

func TestOfflineVault_KeyFileValidationAndMixingRejection(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	assertParseUnlockMode(t)
	for _, n := range []int{0, 16, 31, 33, 64} {
		kd, kn, _ := writeKeyFileInSandbox(t, bytes.Repeat([]byte{0x77}, n))
		v := newKeyFileVault(t, newFreshVaultDir(t), kd, kn, nil, 0, false)
		if err := v.InitWithKeyFile(ctx); !errors.Is(err, ports.ErrInvalidArgument) {
			t.Fatalf("长度 %dB 密钥文件 InitWithKeyFile = %v, 期望 ErrInvalidArgument", n, err)
		}
	}
	assertUnixKeyFilePermAndSymlink(t)
	assertCorruptHKDFMetaRejected(t)
	assertPassphraseKeyFileMixingRejected(t)
}

func assertCorruptHKDFMetaRejected(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	kd, kn, _ := writeKeyFileInSandbox(t, bytes.Repeat([]byte{0x99}, offline.KeyFileBytes))
	badDir := newFreshVaultDir(t)
	v := newKeyFileVault(t, badDir, kd, kn, nil, 0, false)
	if err := v.InitWithKeyFile(ctx); err != nil {
		t.Fatalf("InitWithKeyFile: %v", err)
	}
	// 篡改 hkdf-sha256 元数据注入非法 kdf_time 必须触发 ErrCorruptData。
	metaPath := filepath.Join(badDir, "vault.meta.json")
	raw, err := os.ReadFile(metaPath)
	if err != nil {
		t.Fatalf("读取 vault.meta.json: %v", err)
	}
	var m map[string]any
	if err := jsonv2.Unmarshal(raw, &m); err != nil {
		t.Fatalf("Unmarshal meta: %v", err)
	}
	m["kdf_time"] = 3
	corruptBytes, _ := jsonv2.Marshal(m)
	if err := os.WriteFile(metaPath, corruptBytes, 0o600); err != nil {
		t.Fatalf("写回篡改 meta: %v", err)
	}
	v2 := newKeyFileVault(t, badDir, kd, kn, nil, 0, false)
	if err := v2.UnlockWithKeyFile(ctx); !errors.Is(err, ports.ErrCorruptData) {
		t.Fatalf("含 kdf_time 的 hkdf-sha256 元数据 UnlockWithKeyFile = %v, 期望 ErrCorruptData", err)
	}
}

func assertParseUnlockMode(t *testing.T) {
	t.Helper()
	if m, err := offline.ParseUnlockMode("passphrase"); err != nil || m != offline.UnlockModePassphrase || !m.IsValid() {
		t.Fatalf("ParseUnlockMode(passphrase) = (%q, %v)", m, err)
	}
	if m, err := offline.ParseUnlockMode("key_file"); err != nil || m != offline.UnlockModeKeyFile || !m.IsValid() {
		t.Fatalf("ParseUnlockMode(key_file) = (%q, %v)", m, err)
	}
	for _, bad := range []string{"", "key-file", "unknown"} {
		if _, err := offline.ParseUnlockMode(bad); !errors.Is(err, ports.ErrInvalidArgument) {
			t.Fatalf("ParseUnlockMode(%q) = %v, 期望 ErrInvalidArgument", bad, err)
		}
	}
}

func assertUnixKeyFilePermAndSymlink(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		return
	}
	ctx := context.Background()
	kdWide, knWide, kfPath := writeKeyFileInSandbox(t, bytes.Repeat([]byte{0x11}, offline.KeyFileBytes))
	if err := os.Chmod(kfPath, 0o644); err != nil {
		t.Fatalf("chmod 0644 失败: %v", err)
	}
	vWide := newKeyFileVault(t, newFreshVaultDir(t), kdWide, knWide, nil, 0, false)
	if err := vWide.InitWithKeyFile(ctx); !errors.Is(err, ports.ErrPermissionDenied) {
		t.Fatalf("0644 宽权限密钥文件 InitWithKeyFile = %v, 期望 ErrPermissionDenied", err)
	}

	kdSym, _, targetPath := writeKeyFileInSandbox(t, bytes.Repeat([]byte{0x22}, offline.KeyFileBytes))
	symPath := filepath.Join(filepath.Dir(targetPath), "link.key")
	if err := os.Symlink(targetPath, symPath); err != nil {
		t.Fatalf("os.Symlink 失败: %v", err)
	}
	symName, err := pathalg.ParseLocalRootedDest("link.key")
	if err != nil {
		t.Fatalf("ParseLocalRootedDest(link.key): %v", err)
	}
	vSym := newKeyFileVault(t, newFreshVaultDir(t), kdSym, symName, nil, 0, false)
	if err := vSym.InitWithKeyFile(ctx); !errors.Is(err, ports.ErrSymlinkRejected) {
		t.Fatalf("符号链接密钥文件 InitWithKeyFile = %v, 期望 ErrSymlinkRejected", err)
	}
}

func assertPassphraseKeyFileMixingRejected(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	fsPort := osfs.NewScopedRootFS()
	ent := sys.NewCryptoEntropy()
	vDir, _ := pathalg.ParseLocalDir(newFreshVaultDir(t))
	kd, kn, _ := writeKeyFileInSandbox(t, bytes.Repeat([]byte{0x88}, offline.KeyFileBytes))
	params, _ := helper.NewArgon2idParams(1, 1024, 1)

	// 构造期混配拒载。
	badSpecs := []offline.Spec{
		{ScopedFS: fsPort, RootDir: vDir, Entropy: ent, UnlockMode: offline.UnlockModePassphrase, KeyFile: offline.KeyFileSpec{RootDir: kd, FileName: kn}},
		{ScopedFS: fsPort, RootDir: vDir, Entropy: ent, UnlockMode: offline.UnlockModeKeyFile},
		{ScopedFS: fsPort, RootDir: vDir, Entropy: ent, UnlockMode: offline.UnlockModeKeyFile, KeyFile: offline.KeyFileSpec{RootDir: kd, FileName: kn}, KDFParams: params},
		{ScopedFS: fsPort, RootDir: vDir, Entropy: ent, UnlockMode: offline.UnlockMode("bogus")},
	}
	for i, sp := range badSpecs {
		if _, err := offline.NewVault(sp); !errors.Is(err, ports.ErrInvalidArgument) {
			t.Fatalf("badSpecs[%d] NewVault = %v, 期望 ErrInvalidArgument", i, err)
		}
	}

	// 运行期方法混配与磁盘 KDF 失配拒载。
	passDir := newFreshVaultDir(t)
	vPass := newTestOfflineVault(t, passDir, false)
	mustInitVault(t, vPass, "master-pass")
	if err := vPass.InitWithKeyFile(ctx); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("passphrase 实例调 InitWithKeyFile = %v, 期望 ErrInvalidArgument", err)
	}
	if err := vPass.UnlockWithKeyFile(ctx); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("passphrase 实例调 UnlockWithKeyFile = %v, 期望 ErrInvalidArgument", err)
	}
	vKFOnPass := newKeyFileVault(t, passDir, kd, kn, nil, 0, false)
	if err := vKFOnPass.UnlockWithKeyFile(ctx); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("以 key_file 解锁 argon2id 库 = %v, 期望 ErrInvalidArgument", err)
	}

	kfDir := newFreshVaultDir(t)
	vKF := newKeyFileVault(t, kfDir, kd, kn, nil, 0, false)
	if err := vKF.InitWithKeyFile(ctx); err != nil {
		t.Fatalf("InitWithKeyFile: %v", err)
	}
	if err := secret.WithBytes([]byte("pass"), func(box *secret.SecretBox) error {
		if e1 := vKF.Init(ctx, box); !errors.Is(e1, ports.ErrInvalidArgument) {
			t.Fatalf("key_file 实例调 Init(pass) = %v, 期望 ErrInvalidArgument", e1)
		}
		if e2 := vKF.Unlock(ctx, box); !errors.Is(e2, ports.ErrInvalidArgument) {
			t.Fatalf("key_file 实例调 Unlock(pass) = %v, 期望 ErrInvalidArgument", e2)
		}
		vPassOnKF := newTestOfflineVault(t, kfDir, false)
		if e3 := vPassOnKF.Unlock(ctx, box); !errors.Is(e3, ports.ErrInvalidArgument) {
			t.Fatalf("以 passphrase 解锁 hkdf-sha256 库 = %v, 期望 ErrInvalidArgument", e3)
		}
		return nil
	}); err != nil {
		t.Fatalf("WithBytes: %v", err)
	}
}
