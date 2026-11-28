package wizard_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/migrate/legacyschema"
	"github.com/wentf9/xops-cli/internal/migrate/transform"
	"github.com/wentf9/xops-cli/internal/migrate/wizard"
)

func TestResolveConfigPlanTTYLegacyStores_MultiCandidateNumberedSelection(t *testing.T) {
	enLoc, zhLoc := mustLocalizers(t)
	const multiTargetYAML = `
schema_version: 2
credential:
  default_store: pstore
  stores:
    local:
      type: encrypted-file
      path: /old/credentials
      unlock: prompt
    system:
      type: system
    pstore:
      type: pass
      prefix: xops
identities:
  ops:
    user: ops
    auth_type: password
    login_password_ref: { store_id: pstore, item_id: login_pw }
`
	cfg := mustDecodeConfig(t, multiTargetYAML)

	// 输入歧义前缀 "r" 后按编号 "2" 选择第二候选目标 system，校验提示使用编号文案而非旧 [r]ehome/[k]eep。
	var outEn bytes.Buffer
	lpEn := wizard.NewLinePrompter(strings.NewReader("r\n2\n"), &outEn, true).WithLocalizer(enLoc)
	outcomeEn, err := wizard.ResolveConfigPlan(context.Background(), wizard.ConfigWizardRequest{
		Legacy:      cfg,
		Interactive: true,
		Prompter:    lpEn,
		Out:         &outEn,
		Localizer:   enLoc,
	})
	if err != nil || outcomeEn.Plan.Report.HasBlocking() {
		t.Fatalf("多候选编号选择应成功: err=%v out=%s", err, outEn.String())
	}
	if outcomeEn.FinalOptions.RehomeLegacyStoresTarget != "system" || outcomeEn.FinalOptions.KeepHelpersAsV2 {
		t.Fatalf("应选中第 2 候选目标 system: opts=%+v", outcomeEn.FinalOptions)
	}
	enText := outEn.String()
	if strings.Contains(enText, "[r]ehome") || strings.Contains(enText, "[k]eep") || !strings.Contains(enText, "select an option by number") {
		t.Fatalf("提示文案应为无歧义编号选择而非旧快捷键文案:\n%s", enText)
	}

	// 中文提示下直接按编号 "1" 选中第一候选目标 local。
	var outZh bytes.Buffer
	lpZh := wizard.NewLinePrompter(strings.NewReader("1\n"), &outZh, true).WithLocalizer(zhLoc)
	outcomeZh, err := wizard.ResolveConfigPlan(context.Background(), wizard.ConfigWizardRequest{
		Legacy:      cfg,
		Interactive: true,
		Prompter:    lpZh,
		Out:         &outZh,
		Localizer:   zhLoc,
	})
	if err != nil || outcomeZh.FinalOptions.RehomeLegacyStoresTarget != "local" {
		t.Fatalf("中文多候选按编号 1 选择 local 失败: err=%v opts=%+v out=%s", err, outcomeZh.FinalOptions, outZh.String())
	}
	if !strings.Contains(outZh.String(), "请按上方编号输入选项序号") {
		t.Fatalf("中文提示应要求按编号选择:\n%s", outZh.String())
	}
}

func TestResolveConfigPlanTTYLegacyStores_MixedPassAndHelperStrategies(t *testing.T) {
	enLoc, _ := mustLocalizers(t)
	const mixedYAML = `
schema_version: 2
credential:
  default_store: local
  stores:
    local:
      type: encrypted-file
      path: /old/credentials
      unlock: prompt
    sys_kc:
      type: system
    pstore:
      type: pass
      prefix: xops
    hstore:
      type: helper
      command: /usr/local/bin/xops-helper
      read_only: true
identities:
  id_pass:
    user: ops
    auth_type: password
    login_password_ref: { store_id: pstore, item_id: pass_pw }
  id_helper:
    user: ops
    auth_type: password
    login_password_ref: { store_id: hstore, item_id: helper_pw }
`
	cfg := mustDecodeConfig(t, mixedYAML)

	assertMixedComboSelection(t, enLoc, cfg)
	assertMixedRehomeAllSelection(t, enLoc, cfg)
	assertMixedAbortSelection(t, enLoc, cfg)
	assertPreSetKeepHelperPreserved(t, enLoc, cfg)
}

func assertMixedComboSelection(t *testing.T, enLoc *i18n.Localizer, cfg legacyschema.LegacyConfig) {
	t.Helper()
	var out bytes.Buffer
	lp := wizard.NewLinePrompter(strings.NewReader("2\n"), &out, true).WithLocalizer(enLoc)
	outcome, err := wizard.ResolveConfigPlan(context.Background(), wizard.ConfigWizardRequest{
		Legacy: cfg, Interactive: true, Prompter: lp, Out: &out, Localizer: enLoc,
	})
	if err != nil || outcome.Plan.Report.HasBlocking() {
		t.Fatalf("pass+helper 组合策略选择失败: err=%v out=%s", err, out.String())
	}
	if outcome.FinalOptions.RehomeLegacyStoresTarget != "sys_kc" || !outcome.FinalOptions.KeepHelpersAsV2 {
		t.Fatalf("组合策略选项不符: opts=%+v", outcome.FinalOptions)
	}
	if dto := outcome.Plan.Document.Vault.Stores["hstore"]; dto.Kind != "external_helper" {
		t.Fatalf("helper 应保留为 v2 external_helper: %+v", dto)
	}
	if gotRef := outcome.Plan.Document.Inventory.Identities["id_pass"].Auth.PasswordRef; gotRef == nil || gotRef.Store != "sys_kc" {
		t.Fatalf("pass 凭据应重入 sys_kc: %+v", gotRef)
	}
}

func assertMixedRehomeAllSelection(t *testing.T, enLoc *i18n.Localizer, cfg legacyschema.LegacyConfig) {
	t.Helper()
	var out bytes.Buffer
	lp := wizard.NewLinePrompter(strings.NewReader("3\n"), &out, true).WithLocalizer(enLoc)
	outcome, err := wizard.ResolveConfigPlan(context.Background(), wizard.ConfigWizardRequest{
		Legacy: cfg, Interactive: true, Prompter: lp, Out: &out, Localizer: enLoc,
	})
	if err != nil || outcome.Plan.Report.HasBlocking() {
		t.Fatalf("pass+helper 全部重入选择失败: err=%v out=%s", err, out.String())
	}
	if outcome.FinalOptions.RehomeLegacyStoresTarget != "local" || outcome.FinalOptions.KeepHelpersAsV2 {
		t.Fatalf("全部重入策略选项不符: opts=%+v", outcome.FinalOptions)
	}
	if _, kept := outcome.Plan.Document.Vault.Stores["hstore"]; kept {
		t.Fatalf("全部重入后不应保留 hstore 声明")
	}
}

func assertMixedAbortSelection(t *testing.T, enLoc *i18n.Localizer, cfg legacyschema.LegacyConfig) {
	t.Helper()
	var out bytes.Buffer
	lp := wizard.NewLinePrompter(strings.NewReader("5\n"), &out, true).WithLocalizer(enLoc)
	if _, err := wizard.ResolveConfigPlan(context.Background(), wizard.ConfigWizardRequest{
		Legacy: cfg, Interactive: true, Prompter: lp, Out: &out, Localizer: enLoc,
	}); !errors.Is(err, wizard.ErrCanceled) {
		t.Fatalf("选择取消应返回 ErrCanceled: got=%v out=%s", err, out.String())
	}
}

func assertPreSetKeepHelperPreserved(t *testing.T, enLoc *i18n.Localizer, cfg legacyschema.LegacyConfig) {
	t.Helper()
	pPreKeep := &stubPrompter{interactive: true, choices: []int{0}}
	outcome, err := wizard.ResolveConfigPlan(context.Background(), wizard.ConfigWizardRequest{
		Legacy:      cfg,
		BaseOptions: transform.ConfigTransformOptions{KeepHelpersAsV2: true},
		Interactive: true,
		Prompter:    pPreKeep,
		Out:         &bytes.Buffer{},
		Localizer:   enLoc,
	})
	if err != nil || outcome.Plan.Report.HasBlocking() {
		t.Fatalf("预置 KeepHelpersAsV2 后重入 pass 失败: err=%v", err)
	}
	if !outcome.FinalOptions.KeepHelpersAsV2 || outcome.FinalOptions.RehomeLegacyStoresTarget != "local" {
		t.Fatalf("预置 KeepHelpersAsV2 不得被清除: opts=%+v", outcome.FinalOptions)
	}
	for _, opt := range pPreKeep.seenOptions[0] {
		if strings.Contains(opt, "hstore") {
			t.Fatalf("external_helper / read_only 存储不得作为重入候选目标: %v", pPreKeep.seenOptions[0])
		}
	}
}

func TestEncodeAndVerifyPlaybookYAML(t *testing.T) {
	pbLegacy := mustDecodePlaybook(t, "name: deploy-app\ntargets:\n  nodes: [web1]\nsteps:\n  - name: check\n    shell: \"uptime\"\n    retries: 2\n")
	plan, err := transform.TransformPlaybook(pbLegacy, transform.PlaybookTransformOptions{SourceName: "deploy.yaml"})
	if err != nil || plan.Report.HasBlocking() {
		t.Fatalf("TransformPlaybook 失败: err=%v findings=%+v", err, plan.Report.Findings)
	}

	raw, pb, err := wizard.EncodeAndVerifyPlaybookYAML(plan)
	if err != nil {
		t.Fatalf("EncodeAndVerifyPlaybookYAML 失败: %v", err)
	}
	if !pb.IsValid() || pb.Version() != playbook.VersionV2 || pb.Steps().Len() != 1 || !bytes.Contains(raw, []byte("version: 2")) {
		t.Fatalf("校验后的 Playbook 状态异常: pb=%+v raw=%s", pb, string(raw))
	}

	// 验证恶意 YAML（别名、重复键、空文档）均失败关闭。
	for _, bad := range []string{
		"",
		"version: 2\na: &x 1\nb: *x\n",
		"version: 2\nid: dup\nid: dup2\n",
	} {
		if _, err := wizard.VerifyPlaybookV2YAML([]byte(bad)); err == nil {
			t.Fatalf("非法 YAML 应失败关闭: %q", bad)
		}
	}
}
