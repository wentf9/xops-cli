package i18n

import (
	"errors"
	"strings"
	"testing"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

// TestMigrateDomainCatalogAndRenderParity 验证独立迁移域（migrate.*）全部哨兵、参数化错误、
// 诊断文案与 CLI 帮助文本均满足 enLoc.RenderError(err) == err.Error()、中文无占位符残留与双语帮助规范。
func TestMigrateDomainCatalogAndRenderParity(t *testing.T) {
	cat, err := LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog() 失败: %v", err)
	}
	enLoc := cat.For(domi18n.LocaleEn)
	zhLoc := cat.For(domi18n.LocaleZh)

	assertMigrateSentinelsDistinct(t, enLoc, zhLoc)
	assertMigrateSampleErrorsRender(t, enLoc, zhLoc)
	assertMigrateHelpAndDisplayContracts(t, enLoc, zhLoc)
}

func assertMigrateSentinelsDistinct(t *testing.T, enLoc, zhLoc *Localizer) {
	t.Helper()
	sentinelIDs := []domi18n.MessageID{
		KeyMigrateSchemaV1Unsupported,
		KeyMigrateSchemaUnsupportedVersion,
		KeyMigrateSchemaInvalidConfig,
		KeyMigrateSchemaInvalidPlaybook,
		KeyMigrateVaultCorrupt,
		KeyMigrateTransformFailed,
		KeyMigrateApplyFailed,
		KeyMigrateWizardCanceled,
		KeyMigrateCLIUsage,
	}
	sentinels := make([]error, len(sentinelIDs))
	for i, id := range sentinelIDs {
		sentinels[i] = Sentinel(id)
		if gotEn := enLoc.RenderError(sentinels[i]); gotEn != sentinels[i].Error() {
			t.Errorf("迁移哨兵 %q EN 渲染不一致: got=%q want=%q", id, gotEn, sentinels[i].Error())
		}
		if gotZh := zhLoc.RenderError(sentinels[i]); gotZh == "" || strings.ContainsAny(gotZh, "{}") {
			t.Errorf("迁移哨兵 %q ZH 渲染异常或残留占位符: %q", id, gotZh)
		}
	}
	for i := range sentinels {
		for j := range sentinels {
			if (i == j) != errors.Is(sentinels[i], sentinels[j]) {
				t.Errorf("迁移哨兵隔离失败: errors.Is(%q, %q) = %v", sentinelIDs[i], sentinelIDs[j], errors.Is(sentinels[i], sentinels[j]))
			}
		}
	}
}

func assertMigrateSampleErrorsRender(t *testing.T, enLoc, zhLoc *Localizer) {
	t.Helper()
	v1Sent := Sentinel(KeyMigrateSchemaV1Unsupported)
	cfgSent := Sentinel(KeyMigrateSchemaInvalidConfig)
	vaultSent := Sentinel(KeyMigrateVaultCorrupt)
	applySent := Sentinel(KeyMigrateApplyFailed)

	samples := []error{
		EF(v1Sent, KeyMigrateSchemaV1ArtifactDetected, Str("artifact", "secret.key"), BoundStr("dir", "/home/alice/.xops")),
		EF(v1Sent, KeyMigrateSchemaV1MissingVersion),
		EF(Sentinel(KeyMigrateSchemaUnsupportedVersion), KeyMigrateSchemaUnsupportedVersionDetail, Int("version", 3)),
		EF(cfgSent, KeyMigrateSchemaPlaintextForbidden, Str("field", "password"), Str("section", "identities.root")),
		EF(cfgSent, KeyMigrateSchemaDuplicateSSHOption, Str("option", "ControlMaster"), Str("section", "ssh_options")),
		EF(vaultSent, KeyMigrateVaultMacOSCDHashDenied, Str("store", "system"), Str("item", "prod-pw"), Int("status", -25293)),
		E(KeyMigrateVaultExpiredSkipped, Str("store", "file"), Str("item", "old-pw"), Str("expired_at", "2025-01-01T00:00:00Z")),
		E(KeyMigrateTransformIgnoredAuditLog, BoundStr("path", "~/.xops/audit.jsonl")),
		E(KeyMigrateTransformIgnoredCanonicalize, BoundStr("option", "canonicalize_hostname"), BoundStr("section", "ssh_options")),
		E(KeyMigrateTransformAmbiguousRef, BoundStr("entity", "nodes.n1"), Str("kind", "host_alias"), BoundStr("target", "shared")),
		E(KeyMigrateTransformIDRemapped, Str("kind", "node"), BoundStr("old_id", "prod/web 1"), Str("new_id", "prod_web_1")),
		E(KeyMigrateTransformPlaybookTemplate, Int("index", 1), BoundStr("step", "deploy"), Str("field", "shell")),
		EF(applySent, KeyMigrateApplyTargetExists, BoundStr("path", "/home/alice/.xops/config.yaml")),
		EF(applySent, KeyMigrateApplyPhase1Failed, Str("store", "file"), Str("item", "admin-key")),
		E(KeyMigrateWizardLegacyEnvHint, Str("env", "XOPS_CONFIG_DIR")),
		E(KeyMigrateWizardPromptPassphrase, BoundStr("store", "local")),
		E(KeyMigrateWizardPromptNewPassphrase, BoundStr("store", "local")),
		E(KeyMigrateWizardConfirmNewPassphrase, BoundStr("store", "local")),
		E(KeyMigrateWizardPassphraseMismatch),
		EF(Sentinel(KeyMigrateCLIUsage), KeyMigrateCLIUnknownCommand, BoundStr("cmd", "bogus")),
	}
	for _, sample := range samples {
		if gotEn := enLoc.RenderError(sample); gotEn != sample.Error() {
			t.Errorf("en RenderError(%q) != err.Error()(%q)", gotEn, sample.Error())
		}
		if gotZh := zhLoc.RenderError(sample); gotZh == "" || strings.ContainsAny(gotZh, "{}") {
			t.Errorf("zh RenderError 异常或残留占位符: %q", gotZh)
		}
	}
}

func assertMigrateHelpAndDisplayContracts(t *testing.T, enLoc, zhLoc *Localizer) {
	t.Helper()
	helpKeys := []domi18n.MessageID{
		KeyMigrateCLIHelpRoot,
		KeyMigrateCLIHelpPlan,
		KeyMigrateCLIHelpApply,
		KeyMigrateCLIHelpPlaybook,
		KeyMigrateCLIHelpVersion,
	}
	for _, id := range helpKeys {
		for lang, loc := range map[string]*Localizer{"en": enLoc, "zh": zhLoc} {
			text := loc.T(id)
			if !strings.Contains(text, "--lang <zh|en>") || !strings.HasSuffix(text, "\n") {
				t.Errorf("%s %q 帮助文档缺少 --lang <zh|en> 或尾部换行", lang, id)
			}
		}
	}
	verEn := enLoc.T(KeyMigrateCLIVersionOutput, Str("version", "2.0.0"), Str("commit", "abc1234"), Str("built", "2026-01-01"), Str("go", "go1.27"))
	verZh := zhLoc.T(KeyMigrateCLIVersionOutput, Str("version", "2.0.0"), Str("commit", "abc1234"), Str("built", "2026-01-01"), Str("go", "go1.27"))
	if !strings.Contains(verEn, "xops-migrate version 2.0.0") || !strings.Contains(verZh, "xops-migrate 版本 2.0.0") {
		t.Errorf("版本输出渲染异常: en=%q zh=%q", verEn, verZh)
	}
	storePromptEn := enLoc.T(KeyMigrateWizardPromptStoreAction, BoundStr("store", "pstore"), BoundStr("kind", "pass"))
	storePromptZh := zhLoc.T(KeyMigrateWizardPromptStoreAction, BoundStr("store", "pstore"), BoundStr("kind", "pass"))
	if strings.Contains(storePromptEn, "[r]ehome") || strings.Contains(storePromptEn, "[k]eep") ||
		strings.Contains(storePromptZh, "[r]") || strings.Contains(storePromptZh, "[k]") ||
		strings.ContainsAny(storePromptEn, "{}") || strings.ContainsAny(storePromptZh, "{}") {
		t.Errorf("旧存储选择提示不应含前缀歧义缩写或占位符残留: en=%q zh=%q", storePromptEn, storePromptZh)
	}
}
