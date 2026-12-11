package cmdasset_test

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type vaultMigrateStub struct {
	*p3AssetStub
	lastReq engine.MigrateSecretsRequest
	calls   int
	resp    engine.MigrateSecretsResult
	err     error
}

func (s *vaultMigrateStub) MigrateSecrets(_ context.Context, req engine.MigrateSecretsRequest) (engine.MigrateSecretsResult, error) {
	s.calls++
	s.lastReq = req
	return s.resp, s.err
}

func newMigrateTestRuntime(t *testing.T, runner any, locale domi18n.Locale) (*clikit.Runtime, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	var out, errBuf bytes.Buffer
	rt := &clikit.Runtime{
		Stdin:           strings.NewReader(""),
		Stdout:          &out,
		Stderr:          &errBuf,
		ShutdownTimeout: time.Second,
		Catalog:         cat,
		Localizer:       cat.For(locale),
		EngineFactory: func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
			return assetHandle(runner), nil
		},
	}
	return rt, &out, &errBuf
}

func mustMigrateResult(t *testing.T, spec engine.MigrateSecretsResultSpec) engine.MigrateSecretsResult {
	t.Helper()
	res, err := engine.NewMigrateSecretsResult(spec)
	if err != nil {
		t.Fatalf("NewMigrateSecretsResult: %v", err)
	}
	return res
}

func TestVaultMigrate_UsageValidationAndMissingCapability(t *testing.T) {
	defer goleak.VerifyNone(t)
	stub := &vaultMigrateStub{p3AssetStub: &p3AssetStub{}}
	usageCases := []struct {
		name string
		args []string
	}{
		{"missing both", []string{"migrate"}},
		{"missing to", []string{"migrate", "--from", "offline"}},
		{"missing from", []string{"migrate", "--to", "os_keychain"}},
		{"empty from", []string{"migrate", "--from", "  ", "--to", "os_keychain"}},
		{"empty to", []string{"migrate", "--from", "offline", "--to", ""}},
		{"invalid from store", []string{"migrate", "--from", "bad/store", "--to", "os_keychain"}},
		{"invalid to store", []string{"migrate", "--from", "offline", "--to", "bad store"}},
		{"same store", []string{"migrate", "--from", "offline", "--to", "offline"}},
		{"positional arg", []string{"migrate", "--from", "offline", "--to", "os_keychain", "extra"}},
		{"invalid expected revision", []string{"migrate", "--from", "offline", "--to", "os_keychain", "--expected-revision", "bad\nrev"}},
		{"unknown flag", []string{"migrate", "--from", "offline", "--to", "os_keychain", "--bogus"}},
	}
	for _, tc := range usageCases {
		t.Run(tc.name, func(t *testing.T) {
			rt, _, errBuf := newMigrateTestRuntime(t, stub, domi18n.LocaleEn)
			if code := cmdasset.RunVault(context.Background(), rt, tc.args); code != clikit.ExitUsage {
				t.Fatalf("%s: got exit=%d want=%d stderr=%q", tc.name, code, clikit.ExitUsage, errBuf.String())
			}
			if stub.calls != 0 {
				t.Fatalf("%s: 用法错误不应触发 MigrateSecrets 调用", tc.name)
			}
		})
	}

	rtJSON, outJSON, errJSON := newMigrateTestRuntime(t, stub, domi18n.LocaleZh)
	if code := cmdasset.RunVault(context.Background(), rtJSON, []string{"migrate", "--from", "offline", "--to", "offline", "--json"}); code != clikit.ExitUsage {
		t.Fatalf("same store --json: got exit=%d want=%d", code, clikit.ExitUsage)
	}
	if errJSON.Len() != 0 {
		t.Fatalf("same store --json stderr 应为空: %q", errJSON.String())
	}
	var env clikit.ErrorEnvelope
	if err := jsonv2.Unmarshal(outJSON.Bytes(), &env); err != nil || env.OK || env.ErrorCode != "usage_error" || !strings.Contains(env.Error, "offline") {
		t.Fatalf("same store --json 信封失配: err=%v env=%+v raw=%q", err, env, outJSON.String())
	}

	bareRunner := struct{}{}
	rtBare, outBare, _ := newMigrateTestRuntime(t, bareRunner, domi18n.LocaleEn)
	if code := cmdasset.RunVault(context.Background(), rtBare, []string{"migrate", "--from", "offline", "--to", "os_keychain", "--json"}); code != clikit.ExitGeneral {
		t.Fatalf("missing cap: got exit=%d want=%d", code, clikit.ExitGeneral)
	}
	var capEnv clikit.ErrorEnvelope
	if err := jsonv2.Unmarshal(outBare.Bytes(), &capEnv); err != nil || capEnv.ErrorCode != "unsupported_runner" {
		t.Fatalf("missing cap JSON 失配: err=%v env=%+v", err, capEnv)
	}
}

func TestVaultMigrate_DryRunTextAndCanonicalJSON(t *testing.T) {
	defer goleak.VerifyNone(t)
	src1, _ := secret.NewRef("offline", "web-pw")
	baseRev, _ := engine.ParseRevision("v2-1-0123456789abcdef0123456789abcdef")

	stubZero := &vaultMigrateStub{
		p3AssetStub: &p3AssetStub{},
		resp: mustMigrateResult(t, engine.MigrateSecretsResultSpec{
			FromStore:           "offline",
			ToStore:             "os_keychain",
			DryRun:              true,
			SetDefaultRequested: true,
			BaseRevision:        algebraic.Some(baseRev),
		}),
	}
	rtZero, outZero, errZero := newMigrateTestRuntime(t, stubZero, domi18n.LocaleEn)
	if code := cmdasset.RunVault(context.Background(), rtZero, []string{"migrate", "--from", "offline", "--to", "os_keychain", "--dry-run", "--set-default"}); code != clikit.ExitOK {
		t.Fatalf("dry-run zero 失败: code=%d err=%q", code, errZero.String())
	}
	if !strings.Contains(outZero.String(), "No referenced secrets found") || !strings.Contains(outZero.String(), "vault.default_store to os_keychain") {
		t.Fatalf("dry-run zero 文本失配:\n%s", outZero.String())
	}

	stubPlan := &vaultMigrateStub{
		p3AssetStub: &p3AssetStub{},
		resp: mustMigrateResult(t, engine.MigrateSecretsResultSpec{
			FromStore:             "offline",
			ToStore:               "os_keychain",
			DryRun:                true,
			DeleteSourceRequested: true,
			SetDefaultRequested:   true,
			SourceRefCount:        1,
			RewrittenRefCount:     2,
			BaseRevision:          algebraic.Some(baseRev),
			Items:                 []engine.MigratedSecretItem{{SourceRef: src1, RefCount: 2}},
		}),
	}
	rtZH, outZH, errZH := newMigrateTestRuntime(t, stubPlan, domi18n.LocaleZh)
	args := []string{"migrate", "--from", "offline", "--to", "os_keychain", "--dry-run", "--delete-source", "--set-default", "--expected-revision", baseRev.String()}
	if code := cmdasset.RunVault(context.Background(), rtZH, args); code != clikit.ExitOK {
		t.Fatalf("dry-run zh 失败: code=%d err=%q", code, errZH.String())
	}
	for _, want := range []string{"迁移计划（offline -> os_keychain）", "offline/web-pw", "--delete-source", "--set-default"} {
		if !strings.Contains(outZH.String(), want) {
			t.Fatalf("dry-run zh 缺少 %q:\n%s", want, outZH.String())
		}
	}
	if !stubPlan.lastReq.DryRun || !stubPlan.lastReq.DeleteSource || !stubPlan.lastReq.SetDefault || !stubPlan.lastReq.ExpectedRevision.IsSome() {
		t.Fatalf("MigrateSecretsRequest 透传失配: %+v", stubPlan.lastReq)
	}

	rtJSON, outJSON, errJSON := newMigrateTestRuntime(t, stubPlan, domi18n.LocaleZh)
	if code := cmdasset.RunVault(context.Background(), rtJSON, append(args, "--json")); code != clikit.ExitOK || errJSON.Len() != 0 {
		t.Fatalf("dry-run --json 失败: code=%d err=%q", code, errJSON.String())
	}
	var payload map[string]any
	if err := jsonv2.Unmarshal(outJSON.Bytes(), &payload); err != nil {
		t.Fatalf("Unmarshal JSON: %v raw=%q", err, outJSON.String())
	}
	if payload["ok"] != true || payload["action"] != "vault_migrate" || payload["dry_run"] != true ||
		payload["committed"] != false || payload["from_store"] != "offline" || payload["to_store"] != "os_keychain" {
		t.Fatalf("dry-run JSON 关键字段失配: %+v", payload)
	}
	if _, hasErr := payload["error"]; hasErr {
		t.Fatalf("成功 JSON 不应包含 error 字段: %s", outJSON.String())
	}
}

func TestVaultMigrate_LiveSuccessAndRetainedOutput(t *testing.T) {
	defer goleak.VerifyNone(t)
	src1, _ := secret.NewRef("offline", "web-pw")
	dst1, _ := secret.NewRef("os_keychain", "sec-0123456789abcdef0123456789abcdef")
	src2, _ := secret.NewRef("offline", "shared-pw")
	dst2, _ := secret.NewRef("os_keychain", "sec-fedcba9876543210fedcba9876543210")
	baseRev, _ := engine.ParseRevision("v2-1-0123456789abcdef0123456789abcdef")
	newRev, _ := engine.ParseRevision("v2-2-fedcba9876543210fedcba9876543210")

	stubZero := &vaultMigrateStub{
		p3AssetStub: &p3AssetStub{},
		resp: mustMigrateResult(t, engine.MigrateSecretsResultSpec{
			FromStore:           "offline",
			ToStore:             "os_keychain",
			SetDefaultRequested: true,
			BaseRevision:        algebraic.Some(baseRev),
			Revision:            algebraic.Some(baseRev),
			ConfigSynced:        true,
			DefaultStore:        "os_keychain",
		}),
	}
	rtZero, outZero, _ := newMigrateTestRuntime(t, stubZero, domi18n.LocaleEn)
	if code := cmdasset.RunVault(context.Background(), rtZero, []string{"migrate", "--from", "offline", "--to", "os_keychain", "--set-default"}); code != clikit.ExitOK {
		t.Fatalf("live zero 失败: code=%d", code)
	}
	if !strings.Contains(outZero.String(), "No referenced secrets found") || !strings.Contains(outZero.String(), "Updated vault.default_store to os_keychain") {
		t.Fatalf("live zero 文本失配:\n%s", outZero.String())
	}

	stubLive := &vaultMigrateStub{
		p3AssetStub: &p3AssetStub{},
		resp: mustMigrateResult(t, engine.MigrateSecretsResultSpec{
			FromStore:             "offline",
			ToStore:               "os_keychain",
			DeleteSourceRequested: true,
			SetDefaultRequested:   true,
			SourceRefCount:        2,
			MigratedCount:         2,
			RewrittenRefCount:     3,
			SourceDeletedCount:    1,
			BaseRevision:          algebraic.Some(baseRev),
			Revision:              algebraic.Some(newRev),
			Committed:             true,
			ConfigSynced:          true,
			DefaultStore:          "os_keychain",
			Items: []engine.MigratedSecretItem{
				{SourceRef: src1, TargetRef: algebraic.Some(dst1), RefCount: 2, Copied: true, SourceDeleted: true},
				{SourceRef: src2, TargetRef: algebraic.Some(dst2), RefCount: 1, Copied: true, SourceDeleted: false},
			},
			SourceRetained: []engine.RetainedSecret{{
				Ref:        src2,
				References: []inventory.SecretReference{{Ref: src2, Location: inventory.SecretLocPending, OwnerID: "lease-1"}},
			}},
		}),
	}
	rtLive, outLive, errLive := newMigrateTestRuntime(t, stubLive, domi18n.LocaleEn)
	if code := cmdasset.RunVault(
		context.Background(), rtLive,
		[]string{"migrate", "--from", "offline", "--to", "os_keychain", "--delete-source", "--set-default"},
	); code != clikit.ExitOK || errLive.Len() != 0 {
		t.Fatalf("live commit 失败: code=%d err=%q", code, errLive.String())
	}
	for _, want := range []string{
		"Migrated 2 secret(s) (3 ref(s)) from offline to os_keychain",
		"  " + src1.String() + " -> " + dst1.String(),
		"  " + src2.String() + " -> " + dst2.String(),
		"Retained 1 source secret(s)",
	} {
		if !strings.Contains(outLive.String(), want) {
			t.Fatalf("live commit 文本缺少 %q:\n%s", want, outLive.String())
		}
	}

	rtJSON, outJSON, _ := newMigrateTestRuntime(t, stubLive, domi18n.LocaleEn)
	if code := cmdasset.RunVault(context.Background(), rtJSON, []string{"migrate", "--from", "offline", "--to", "os_keychain", "--delete-source", "--set-default", "--json"}); code != clikit.ExitOK {
		t.Fatalf("live commit --json 失败: code=%d", code)
	}
	var payload map[string]any
	if err := jsonv2.Unmarshal(outJSON.Bytes(), &payload); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if payload["ok"] != true || payload["committed"] != true || payload["config_synced"] != true ||
		payload["default_store"] != "os_keychain" || payload["migrated_count"] != float64(2) ||
		payload["source_deleted_count"] != float64(1) {
		t.Fatalf("live commit JSON 字段失配: %+v", payload)
	}
}

func TestVaultMigrate_FailureModesRollbackUncertainAndPostCommit(t *testing.T) {
	defer goleak.VerifyNone(t)
	src1, _ := secret.NewRef("offline", "web-pw")
	dst1, _ := secret.NewRef("os_keychain", "sec-0123456789abcdef0123456789abcdef")
	newRev, _ := engine.ParseRevision("v2-2-fedcba9876543210fedcba9876543210")

	stubPre := &vaultMigrateStub{p3AssetStub: &p3AssetStub{}, err: engine.ErrVaultLocked}
	rtPre, outPre, _ := newMigrateTestRuntime(t, stubPre, domi18n.LocaleEn)
	if code := cmdasset.RunVault(context.Background(), rtPre, []string{"migrate", "--from", "offline", "--to", "os_keychain", "--json"}); code != clikit.ExitGeneral {
		t.Fatalf("pre-exec err: got=%d want=%d", code, clikit.ExitGeneral)
	}
	var env clikit.ErrorEnvelope
	if err := jsonv2.Unmarshal(outPre.Bytes(), &env); err != nil || env.OK || env.ErrorCode != "vault_locked" {
		t.Fatalf("pre-exec ErrorEnvelope 失配: err=%v env=%+v", err, env)
	}

	stubRB := &vaultMigrateStub{
		p3AssetStub: &p3AssetStub{},
		resp: mustMigrateResult(t, engine.MigrateSecretsResultSpec{
			FromStore:      "offline",
			ToStore:        "os_keychain",
			SourceRefCount: 1,
			Compensated:    true,
		}),
		err: engine.ErrRevisionConflict,
	}
	rtRB, outRB, errRB := newMigrateTestRuntime(t, stubRB, domi18n.LocaleEn)
	if code := cmdasset.RunVault(context.Background(), rtRB, []string{"migrate", "--from", "offline", "--to", "os_keychain"}); code != clikit.ExitGeneral {
		t.Fatalf("rollback: got=%d want=%d", code, clikit.ExitGeneral)
	}
	if !strings.Contains(outRB.String(), "rolled back") || errRB.Len() == 0 {
		t.Fatalf("rollback 输出异常: stdout=%q stderr=%q", outRB.String(), errRB.String())
	}

	stubDur := &vaultMigrateStub{
		p3AssetStub: &p3AssetStub{},
		resp: mustMigrateResult(t, engine.MigrateSecretsResultSpec{
			FromStore:           "offline",
			ToStore:             "os_keychain",
			SourceRefCount:      1,
			UncertainDurability: true,
			DoNotRetry:          true,
		}),
		err: engine.ErrUncertainDurability,
	}
	rtDur, _, errDur := newMigrateTestRuntime(t, stubDur, domi18n.LocaleZh)
	if code := cmdasset.RunVault(context.Background(), rtDur, []string{"migrate", "--from", "offline", "--to", "os_keychain"}); code != clikit.ExitGeneral {
		t.Fatalf("uncertain durability: got=%d want=%d", code, clikit.ExitGeneral)
	}
	if !strings.Contains(errDur.String(), "严禁重试") {
		t.Fatalf("uncertain durability stderr 缺少禁重试警示: %q", errDur.String())
	}
	rtDurJSON, outDurJSON, _ := newMigrateTestRuntime(t, stubDur, domi18n.LocaleEn)
	if code := cmdasset.RunVault(context.Background(), rtDurJSON, []string{"migrate", "--from", "offline", "--to", "os_keychain", "--json"}); code != clikit.ExitGeneral {
		t.Fatalf("uncertain durability --json: got=%d want=%d", code, clikit.ExitGeneral)
	}
	var durPayload map[string]any
	if err := jsonv2.Unmarshal(outDurJSON.Bytes(), &durPayload); err != nil ||
		durPayload["ok"] != false || durPayload["uncertain_durability"] != true ||
		durPayload["do_not_retry"] != true || durPayload["error_code"] != "uncertain_durability" {
		t.Fatalf("uncertain durability JSON 失配: err=%v payload=%+v", err, durPayload)
	}

	stubPost := &vaultMigrateStub{
		p3AssetStub: &p3AssetStub{},
		resp: mustMigrateResult(t, engine.MigrateSecretsResultSpec{
			FromStore:           "offline",
			ToStore:             "os_keychain",
			SetDefaultRequested: true,
			SourceRefCount:      1,
			MigratedCount:       1,
			RewrittenRefCount:   1,
			Revision:            algebraic.Some(newRev),
			Committed:           true,
			ConfigSynced:        false,
			DoNotRetry:          true,
			Items:               []engine.MigratedSecretItem{{SourceRef: src1, TargetRef: algebraic.Some(dst1), RefCount: 1, Copied: true}},
		}),
		err: errors.New("sync failed"),
	}
	rtPost, outPost, errPost := newMigrateTestRuntime(t, stubPost, domi18n.LocaleEn)
	if code := cmdasset.RunVault(context.Background(), rtPost, []string{"migrate", "--from", "offline", "--to", "os_keychain", "--set-default"}); code != clikit.ExitGeneral {
		t.Fatalf("post-commit err: got=%d want=%d", code, clikit.ExitGeneral)
	}
	if !strings.Contains(outPost.String(), "default_synced=no") || !strings.Contains(errPost.String(), "DO NOT RETRY") {
		t.Fatalf("post-commit 文本未如实反映状态: stdout=%q stderr=%q", outPost.String(), errPost.String())
	}
}
