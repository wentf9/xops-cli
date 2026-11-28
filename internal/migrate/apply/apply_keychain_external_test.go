package apply_test

import (
	"context"
	"encoding/base64"
	jsonv2 "encoding/json/v2"
	"errors"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/vault/keychain"
	"github.com/wentf9/xops-cli/internal/host/vault/offline"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/migrate/apply"
	"github.com/wentf9/xops-cli/internal/migrate/legacyschema"
	"github.com/wentf9/xops-cli/internal/migrate/transform"
)

func TestApply_MacOSSameSlotVerifyOnlyAndCDHashDiagnostics(t *testing.T) {
	legacyCfg, plan := buildSystemKeychainPlan(t, `prod_pw`, false)
	scopedFS := osfs.NewScopedRootFS()
	clk := fixedClock{now: time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)}

	t.Run("found_zero_put_and_verify_passes_dry_load", func(t *testing.T) {
		testMacOSSameSlotFound(t, legacyCfg, plan, scopedFS, clk)
	})
	for _, tc := range []struct {
		name       string
		status     keychain.LegacySlotStatus
		wantOSCode int32
	}{
		{"cdhash_auth_failed_25293", keychain.LegacySlotStatusAuthFailed, keychain.ErrSecAuthFailed},
		{"cdhash_interaction_not_allowed_25308", keychain.LegacySlotStatusInteractionNotAllowed, keychain.ErrSecInteractionNotAllowed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testMacOSSameSlotCDHashDenied(t, legacyCfg, plan, scopedFS, clk, tc.status, tc.wantOSCode)
		})
	}
	t.Run("not_found_aborts_phase1", func(t *testing.T) {
		testMacOSSameSlotNotFound(t, legacyCfg, plan, scopedFS, clk)
	})
}

func buildSystemKeychainPlan(t *testing.T, itemID string, acceptRemap bool) (legacyschema.LegacyConfig, transform.ConfigMigrationPlan) {
	t.Helper()
	rawYAML := `
schema_version: 2
credential:
  default_store: sys
  stores:
    sys: { type: system }
hosts:
  h1: { address: 10.0.1.1 }
identities:
  id1:
    user: admin
    auth_type: password
    login_password_ref: { store_id: sys, item_id: "` + itemID + `" }
nodes:
  n1: { host_ref: h1, identity_ref: id1 }
`
	legacyCfg, err := legacyschema.DecodeLegacyConfigYAML([]byte(rawYAML))
	if err != nil {
		t.Fatalf("DecodeLegacyConfigYAML: %v", err)
	}
	plan, err := transform.TransformConfig(context.Background(), legacyCfg, transform.ConfigTransformOptions{
		AcceptIDRemap: acceptRemap,
	})
	if err != nil || plan.Report.HasBlocking() {
		t.Fatalf("TransformConfig: err=%v findings=%+v", err, plan.Report.Findings)
	}
	return legacyCfg, plan
}

func testMacOSSameSlotFound(t *testing.T, legacyCfg legacyschema.LegacyConfig, plan transform.ConfigMigrationPlan, scopedFS ports.ScopedRootFS, clk ports.Clock) {
	base := t.TempDir()
	targetVault := newMemoryTargetVault()
	prober := &stubMacOSProber{statuses: map[string]keychain.LegacySlotStatus{"sys/prod_pw": keychain.LegacySlotStatusFound}}
	res, err := apply.Apply(context.Background(), apply.ApplyRequest{
		Plan: plan, LegacyConfig: legacyCfg, SourceDir: mustLocalDir(t, base), TargetDir: mustLocalDir(t, filepath.Join(base, "v2")),
		ScopedFS: scopedFS, Clock: clk, MacOSProber: prober,
		TargetVaultOpener: func(_ context.Context, _ apply.TargetVaultOpenRequest) (apply.TargetVaultHandle, error) {
			return apply.TargetVaultHandle{Vault: targetVault}, nil
		},
	})
	if err != nil {
		t.Fatalf("macOS 同槽位 Found 应成功: %v", err)
	}
	if targetVault.putCount.Load() != 0 {
		t.Fatalf("macOS 同槽位严禁调用 PutAndVerify 原地覆盖: got=%d", targetVault.putCount.Load())
	}
	if res.VerifiedSameSlotSecrets != 1 || res.MigratedSecrets != 0 || !res.DryLoadPassed || res.DryLoadSecretsChecked != 1 {
		t.Fatalf("macOS 同槽位统计异常: %+v", res)
	}
	if len(res.Diagnostics) != 1 || res.Diagnostics[0].Code != string(i18n.KeyMigrateApplyMacOSVerifyOnly) {
		t.Fatalf("应记录 KeyMigrateApplyMacOSVerifyOnly 诊断: %+v", res.Diagnostics)
	}
	assertBilingualMessage(t, res.Diagnostics[0].Message)
}

func testMacOSSameSlotCDHashDenied(
	t *testing.T,
	legacyCfg legacyschema.LegacyConfig,
	plan transform.ConfigMigrationPlan,
	scopedFS ports.ScopedRootFS,
	clk ports.Clock,
	status keychain.LegacySlotStatus,
	wantOSCode int32,
) {
	base := t.TempDir()
	targetDir := filepath.Join(base, "v2")
	targetVault := newMemoryTargetVault()
	prober := &stubMacOSProber{statuses: map[string]keychain.LegacySlotStatus{"sys/prod_pw": status}}
	res, err := apply.Apply(context.Background(), apply.ApplyRequest{
		Plan: plan, LegacyConfig: legacyCfg, SourceDir: mustLocalDir(t, base), TargetDir: mustLocalDir(t, targetDir),
		ScopedFS: scopedFS, Clock: clk, MacOSProber: prober,
		TargetVaultOpener: func(_ context.Context, _ apply.TargetVaultOpenRequest) (apply.TargetVaultHandle, error) {
			return apply.TargetVaultHandle{Vault: targetVault}, nil
		},
	})
	if !errors.Is(err, apply.ErrPhase1Failed) || !errors.Is(err, ports.ErrPermissionDenied) {
		t.Fatalf("CDHash ACL 拒绝应中止阶段 1 并包装 ErrPermissionDenied: got=%v", err)
	}
	if targetVault.putCount.Load() != 0 {
		t.Fatalf("CDHash 拒绝场景绝不可调 PutAndVerify: got=%d", targetVault.putCount.Load())
	}
	assertFileAbsent(t, filepath.Join(targetDir, "config.yaml"))
	if len(res.Diagnostics) != 1 || res.Diagnostics[0].OSStatus != wantOSCode || res.Diagnostics[0].Code != string(i18n.KeyMigrateVaultMacOSCDHashDenied) {
		t.Fatalf("CDHash 诊断异常: %+v", res.Diagnostics)
	}
	if !strings.Contains(err.Error(), "Keychain Access") || !strings.Contains(err.Error(), "offline_aead") {
		t.Fatalf("CDHash 错误应包含 Keychain Access 与 offline_aead 指引: %q", err.Error())
	}
	assertBilingualError(t, err)
	assertBilingualMessage(t, res.Diagnostics[0].Message)
}

func testMacOSSameSlotNotFound(t *testing.T, legacyCfg legacyschema.LegacyConfig, plan transform.ConfigMigrationPlan, scopedFS ports.ScopedRootFS, clk ports.Clock) {
	base := t.TempDir()
	targetDir := filepath.Join(base, "v2")
	prober := &stubMacOSProber{statuses: map[string]keychain.LegacySlotStatus{"sys/prod_pw": keychain.LegacySlotStatusNotFound}}
	_, err := apply.Apply(context.Background(), apply.ApplyRequest{
		Plan: plan, LegacyConfig: legacyCfg, SourceDir: mustLocalDir(t, base), TargetDir: mustLocalDir(t, targetDir),
		ScopedFS: scopedFS, Clock: clk, MacOSProber: prober,
	})
	if !errors.Is(err, apply.ErrPhase1Failed) || !errors.Is(err, ports.ErrSecretNotFound) {
		t.Fatalf("macOS 槽位缺失应中止阶段 1: got=%v", err)
	}
	assertFileAbsent(t, filepath.Join(targetDir, "config.yaml"))
}

func TestApply_KeychainRemappedCrossSlotCopyAndNonMacOS(t *testing.T) {
	legacyCfg, plan := buildSystemKeychainPlan(t, "prod/login pw", true)
	if len(plan.SecretMigrations) != 1 || plan.SecretMigrations[0].LegacyItem == plan.SecretMigrations[0].TargetItem {
		t.Fatalf("期望产生 item 重映射任务: %+v", plan.SecretMigrations)
	}
	base := t.TempDir()
	targetVault := newMemoryTargetVault()
	legacyReader := &stubLegacyKeychain{items: map[string]string{"sys/prod/login pw": "remapped-keychain-secret"}}
	prober := &stubMacOSProber{}
	res, err := apply.Apply(context.Background(), apply.ApplyRequest{
		Plan: plan, LegacyConfig: legacyCfg, SourceDir: mustLocalDir(t, base), TargetDir: mustLocalDir(t, filepath.Join(base, "v2")),
		ScopedFS: osfs.NewScopedRootFS(), Clock: fixedClock{now: time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)},
		LegacyKeychainReader: legacyReader, MacOSProber: prober,
		TargetVaultOpener: func(_ context.Context, _ apply.TargetVaultOpenRequest) (apply.TargetVaultHandle, error) {
			return apply.TargetVaultHandle{Vault: targetVault}, nil
		},
	})
	if err != nil || len(prober.calls) != 0 || targetVault.putCount.Load() != 1 || res.MigratedSecrets != 1 || res.VerifiedSameSlotSecrets != 0 || !res.DryLoadPassed {
		t.Fatalf("重映射跨槽位复制结果异常: err=%v prober=%v put=%d res=%+v", err, prober.calls, targetVault.putCount.Load(), res)
	}
	if legacyReader.deleted || len(legacyReader.reads) != 1 {
		t.Fatalf("旧钥匙串条目必须仅只读且保留不删: reads=%v deleted=%v", legacyReader.reads, legacyReader.deleted)
	}
	if runtime.GOOS != "darwin" {
		testNonDarwinSameNameKeychainCopy(t, base)
	}
}

func TestApply_MacOSCrossSlotRemapCDHashDiagnostics(t *testing.T) {
	legacyCfg, plan := buildSystemKeychainPlan(t, "prod/login pw", true)
	if len(plan.SecretMigrations) != 1 || plan.SecretMigrations[0].LegacyItem == plan.SecretMigrations[0].TargetItem {
		t.Fatalf("期望产生跨槽位 item 重映射任务: %+v", plan.SecretMigrations)
	}
	scopedFS := osfs.NewScopedRootFS()
	clk := fixedClock{now: time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)}

	for _, tc := range []struct {
		name       string
		wantOSCode int32
		wantCause  error
	}{
		{"cross_slot_cdhash_25293", keychain.ErrSecAuthFailed, ports.ErrAuthFailed},
		{"cross_slot_cdhash_25308", keychain.ErrSecInteractionNotAllowed, ports.ErrInteractionUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testMacOSCrossSlotCDHashDenied(t, legacyCfg, plan, scopedFS, clk, tc.wantOSCode, tc.wantCause)
		})
	}
}

func testMacOSCrossSlotCDHashDenied(
	t *testing.T,
	legacyCfg legacyschema.LegacyConfig,
	plan transform.ConfigMigrationPlan,
	scopedFS ports.ScopedRootFS,
	clk ports.Clock,
	wantOSCode int32,
	wantCause error,
) {
	base := t.TempDir()
	targetDir := filepath.Join(base, "v2")
	targetVault := newMemoryTargetVault()
	legacyReader := &stubLegacyKeychain{
		errs: map[string]error{"sys/prod/login pw": keychain.MapOSStatus(wantOSCode)},
	}
	res, err := apply.Apply(context.Background(), apply.ApplyRequest{
		Plan: plan, LegacyConfig: legacyCfg, SourceDir: mustLocalDir(t, base), TargetDir: mustLocalDir(t, targetDir),
		ScopedFS: scopedFS, Clock: clk, LegacyKeychainReader: legacyReader, MacOSProber: &stubMacOSProber{},
		TargetVaultOpener: func(_ context.Context, _ apply.TargetVaultOpenRequest) (apply.TargetVaultHandle, error) {
			return apply.TargetVaultHandle{Vault: targetVault}, nil
		},
	})
	if !errors.Is(err, apply.ErrPhase1Failed) || !errors.Is(err, ports.ErrPermissionDenied) || !errors.Is(err, wantCause) {
		t.Fatalf("macOS 跨槽位 CDHash 拒绝错误链异常: got=%v wantCause=%v", err, wantCause)
	}
	if targetVault.putCount.Load() != 0 {
		t.Fatalf("CDHash 拒绝场景绝不可调 PutAndVerify: got=%d", targetVault.putCount.Load())
	}
	assertFileAbsent(t, filepath.Join(targetDir, "config.yaml"))
	if len(res.Diagnostics) != 1 || res.Diagnostics[0].OSStatus != wantOSCode || res.Diagnostics[0].Code != string(i18n.KeyMigrateVaultMacOSCDHashDenied) {
		t.Fatalf("跨槽位 CDHash 诊断异常: %+v", res.Diagnostics)
	}
	assertBilingualError(t, err)
	assertBilingualMessage(t, res.Diagnostics[0].Message)
}

func testNonDarwinSameNameKeychainCopy(t *testing.T, base string) {
	t.Helper()
	sameCfg, samePlan := buildSystemKeychainPlan(t, "prod_pw", false)
	tv := newMemoryTargetVault()
	lr := &stubLegacyKeychain{items: map[string]string{"sys/prod_pw": "linux-win-secret"}}
	res, err := apply.Apply(context.Background(), apply.ApplyRequest{
		Plan: samePlan, LegacyConfig: sameCfg, SourceDir: mustLocalDir(t, base), TargetDir: mustLocalDir(t, filepath.Join(base, "v2-non-darwin")),
		ScopedFS: osfs.NewScopedRootFS(), Clock: fixedClock{now: time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)},
		LegacyKeychainReader: lr,
		TargetVaultOpener: func(_ context.Context, _ apply.TargetVaultOpenRequest) (apply.TargetVaultHandle, error) {
			return apply.TargetVaultHandle{Vault: tv}, nil
		},
	})
	if err != nil || tv.putCount.Load() != 1 || res.MigratedSecrets != 1 || !res.DryLoadPassed {
		t.Fatalf("非 Darwin 同名 system->os_keychain 应读旧写新并过 Dry-Load: err=%v put=%d res=%+v", err, tv.putCount.Load(), res)
	}
}

func TestApply_RehomeLegacyPassAndHelperV1_AndKeepHelperV2(t *testing.T) {
	scopedFS := osfs.NewScopedRootFS()
	clk := fixedClock{now: time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)}
	t.Run("rehome_pass_and_helper_v1_into_real_v2_offline", func(t *testing.T) { testRehomePassAndHelperV1(t, scopedFS, clk) })
	t.Run("keep_helper_as_v2_skips_v2_probe_and_emits_diagnostic", func(t *testing.T) { testKeepHelperAsV2(t, scopedFS, clk) })
}

func testRehomePassAndHelperV1(t *testing.T, scopedFS ports.ScopedRootFS, clk ports.Clock) {
	base := t.TempDir()
	const legacyYAML = `
schema_version: 2
credential:
  default_store: pass_store
  stores:
    pass_store: { type: pass, prefix: corp }
    helper_store: { type: helper, command: /usr/local/bin/my-legacy-helper, args: ["--profile", "ops"] }
hosts: { h1: { address: 10.0.3.1 } }
identities: { id1: { user: ops, auth_type: password, login_password_ref: { store_id: pass_store, item_id: web_pw } } }
nodes: { n1: { host_ref: h1, identity_ref: id1, sudo_mode: sudo, privilege_password_ref: { store_id: helper_store, item_id: root_pw } } }
`
	legacyCfg, err := legacyschema.DecodeLegacyConfigYAML([]byte(legacyYAML))
	if err != nil {
		t.Fatalf("DecodeLegacyConfigYAML: %v", err)
	}
	plan, err := transform.TransformConfig(context.Background(), legacyCfg, transform.ConfigTransformOptions{
		RehomeLegacyStoresTarget: "migrated_offline",
		TargetOfflineVaultDir:    "vault",
	})
	if err != nil || plan.Report.HasBlocking() {
		t.Fatalf("TransformConfig: err=%v findings=%+v", err, plan.Report.Findings)
	}
	if _, denyErr := apply.Apply(context.Background(), apply.ApplyRequest{
		Plan: plan, LegacyConfig: legacyCfg, SourceDir: mustLocalDir(t, base), TargetDir: mustLocalDir(t, filepath.Join(base, "v2-deny")),
		ScopedFS: scopedFS, Entropy: &detEntropy{seed: 0x61}, Clock: clk,
		TargetPassphraseProvider: staticPassphraseProvider("rehome-target-pass", nil),
	}); !errors.Is(denyErr, apply.ErrPhase1Failed) || !errors.Is(denyErr, ports.ErrPermissionDenied) {
		t.Fatalf("缺 ProcessPort 时 Rehome pass/helper 应 fail-closed: got=%v", denyErr)
	}
	targetDir := filepath.Join(base, "v2-ok")
	const targetPass = "rehome-target-pass-2026"
	res, err := apply.Apply(context.Background(), apply.ApplyRequest{
		Plan: plan, LegacyConfig: legacyCfg, SourceDir: mustLocalDir(t, base), TargetDir: mustLocalDir(t, targetDir),
		ScopedFS: scopedFS, Entropy: &detEntropy{seed: 0x62}, Clock: clk,
		Process:                  buildLegacyPassAndHelperV1Stub(t),
		TargetPassphraseProvider: staticPassphraseProvider(targetPass, nil),
	})
	if err != nil || !res.DryLoadPassed || res.MigratedSecrets != 2 || res.DryLoadSecretsChecked != 2 {
		t.Fatalf("Rehome 失败或结果异常: err=%v res=%+v", err, res)
	}
	assertRehomedOfflineSecrets(t, scopedFS, clk, targetDir, targetPass)
}

func buildLegacyPassAndHelperV1Stub(t *testing.T) ports.ProcessPort {
	t.Helper()
	return &stubProcessPort{
		handler: func(spec ports.ProcessSpec, stdin []byte) (ports.ProcessResult, error) {
			if spec.Command() == "pass" {
				return mustProcessResult(t, 0, []byte("from-legacy-pass-secret"), nil), nil
			}
			var req struct {
				ProtocolVersion int `json:"protocolVersion"`
			}
			if uErr := jsonv2.Unmarshal(stdin, &req); uErr != nil || req.ProtocolVersion != 1 {
				t.Fatalf("helper v1 请求异常: err=%v stdin=%s", uErr, stdin)
			}
			resp, _ := jsonv2.Marshal(struct {
				Secret string `json:"secret"`
			}{Secret: base64.StdEncoding.EncodeToString([]byte("from-legacy-helper-v1-secret"))})
			return mustProcessResult(t, 0, resp, nil), nil
		},
	}
}

func assertRehomedOfflineSecrets(t *testing.T, scopedFS ports.ScopedRootFS, clk ports.Clock, targetDir, targetPass string) {
	t.Helper()
	verifyVault, err := offline.NewVault(offline.Spec{
		ScopedFS: scopedFS, RootDir: mustLocalDir(t, filepath.Join(targetDir, "vault")),
		Entropy: &detEntropy{seed: 0x63}, Clock: clk, StoreNames: []string{"migrated_offline"},
		UnlockMode: offline.UnlockModePassphrase, ReadOnly: true,
	})
	if err != nil {
		t.Fatalf("NewVault: %v", err)
	}
	defer func() { _ = verifyVault.Lock(context.Background()) }()
	if err := staticPassphraseProvider(targetPass, nil)(context.Background(), "migrated_offline", func(box *secret.SecretBox) error {
		return verifyVault.Unlock(context.Background(), box)
	}); err != nil {
		t.Fatalf("Unlock: %v", err)
	}
	assertVaultSecretEquals(t, verifyVault, "migrated_offline", "web_pw", "from-legacy-pass-secret")
	assertVaultSecretEquals(t, verifyVault, "migrated_offline", "root_pw", "from-legacy-helper-v1-secret")
}

func testKeepHelperAsV2(t *testing.T, scopedFS ports.ScopedRootFS, clk ports.Clock) {
	base := t.TempDir()
	const legacyYAML = `
schema_version: 2
credential:
  default_store: ext
  stores:
    ext: { type: helper, command: /usr/local/bin/xops-helper-v1 }
hosts: { h1: { address: 10.0.4.1 } }
identities: { id1: { user: ops, auth_type: password, login_password_ref: { store_id: ext, item_id: api_pw } } }
nodes: { n1: { host_ref: h1, identity_ref: id1 } }
`
	legacyCfg, err := legacyschema.DecodeLegacyConfigYAML([]byte(legacyYAML))
	if err != nil {
		t.Fatalf("DecodeLegacyConfigYAML: %v", err)
	}
	plan, err := transform.TransformConfig(context.Background(), legacyCfg, transform.ConfigTransformOptions{KeepHelpersAsV2: true})
	if err != nil || plan.Report.HasBlocking() {
		t.Fatalf("TransformConfig: err=%v findings=%+v", err, plan.Report.Findings)
	}
	// 模拟尚未升级的旧 v1 helper：一旦收到任何子进程调用（含 protocol_version: 2）立即报错；
	// --keep-helpers-as-v2 必须跳过运行期探活、通过 Dry-Load 并输出显式升级诊断告警。
	var procCalled bool
	unupgradedV1Proc := &stubProcessPort{
		handler: func(_ ports.ProcessSpec, _ []byte) (ports.ProcessResult, error) {
			procCalled = true
			return mustProcessResult(t, 1, nil, []byte("unsupported protocol_version 2")), ports.ErrUnsupported
		},
	}
	res, err := apply.Apply(context.Background(), apply.ApplyRequest{
		Plan: plan, LegacyConfig: legacyCfg, SourceDir: mustLocalDir(t, base), TargetDir: mustLocalDir(t, filepath.Join(base, "v2")),
		ScopedFS: scopedFS, Clock: clk, Process: unupgradedV1Proc,
	})
	if err != nil || procCalled || res.MigratedSecrets != 0 || !res.DryLoadPassed || res.DryLoadSecretsChecked != 0 {
		t.Fatalf("KeepHelpersAsV2 应跳过未升级 helper 探活并通过 Dry-Load: err=%v procCalled=%v res=%+v", err, procCalled, res)
	}
	if len(res.Diagnostics) != 1 || res.Diagnostics[0].Phase != "dry_load" ||
		res.Diagnostics[0].Code != apply.DiagCodeExternalHelperProbeSkipped ||
		res.Diagnostics[0].Store != "ext" || res.Diagnostics[0].Item != "api_pw" {
		t.Fatalf("KeepHelpersAsV2 应产出显式 external_helper_probe_skipped 诊断: %+v", res.Diagnostics)
	}
	assertBilingualMessage(t, res.Diagnostics[0].Message)

	// 无 Process 依赖注入时同样仅校配置合法性并通过 Dry-Load。
	resNoProc, err := apply.Apply(context.Background(), apply.ApplyRequest{
		Plan: plan, LegacyConfig: legacyCfg, SourceDir: mustLocalDir(t, base), TargetDir: mustLocalDir(t, filepath.Join(base, "v2-noproc")),
		ScopedFS: scopedFS, Clock: clk,
	})
	if err != nil || !resNoProc.DryLoadPassed || len(resNoProc.Diagnostics) != 1 {
		t.Fatalf("无 ProcessPort 时 KeepHelpersAsV2 亦应通过 Dry-Load: err=%v res=%+v", err, resNoProc)
	}
}
