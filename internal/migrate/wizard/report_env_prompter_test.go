package wizard_test

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"strings"
	"testing"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/migrate/transform"
	"github.com/wentf9/xops-cli/internal/migrate/wizard"
)

func TestDetectLegacyEnvVars(t *testing.T) {
	if got := wizard.DetectLegacyEnvVars(nil); len(got) != 0 {
		t.Fatalf("nil EnvPort 应返回空提示: %+v", got)
	}
	emptyEnv := stubEnvPort{vars: map[string]string{
		"XOPS_HOME":       "/new/xops",
		"XOPS_CONFIG_DIR": "   ",
	}}
	if got := wizard.DetectLegacyEnvVars(emptyEnv); len(got) != 0 {
		t.Fatalf("空白旧变量或 XOPS_HOME 不应触发旧环境变量提示: %+v", got)
	}

	env := stubEnvPort{vars: map[string]string{
		"XOPS_JOURNAL_DIR":    "/old/journal",
		"XOPS_CONFIG_DIR":     "/old/config",
		"XOPS_CREDENTIAL_DIR": "/old/cred",
		"XOPS_CONFIG_PATH":    "/old/xops_config.yaml",
		"XOPS_KEY_PATH":       "/old/secret.key",
		"UNRELATED_VAR":       "1",
	}}
	notices := wizard.DetectLegacyEnvVars(env)
	wantOrder := []string{
		"XOPS_CONFIG_DIR",
		"XOPS_CONFIG_PATH",
		"XOPS_CREDENTIAL_DIR",
		"XOPS_KEY_PATH",
		"XOPS_JOURNAL_DIR",
	}
	if len(notices) != len(wantOrder) {
		t.Fatalf("检测数量不符: got=%d want=%d (%+v)", len(notices), len(wantOrder), notices)
	}
	enLoc, zhLoc := mustLocalizers(t)
	for i, wantVar := range wantOrder {
		assertEnvNotice(t, enLoc, zhLoc, notices[i], wantVar)
	}
}

func assertEnvNotice(t *testing.T, enLoc, zhLoc *i18n.Localizer, n wizard.LegacyEnvNotice, wantVar string) {
	t.Helper()
	if n.EnvVar != wantVar || n.RecommendedEnv != wizard.RecommendedHomeEnvVar || !n.Message.IsValid() {
		t.Fatalf("环境变量提示元数据异常: %+v", n)
	}
	enText := enLoc.Render(n.Message)
	zhText := zhLoc.Render(n.Message)
	if enText != n.Message.Canonical() || !strings.Contains(enText, wantVar) || !strings.Contains(enText, "XOPS_HOME") {
		t.Fatalf("英文渲染异常: en=%q canonical=%q", enText, n.Message.Canonical())
	}
	if !strings.Contains(zhText, wantVar) || !strings.Contains(zhText, "XOPS_HOME") || strings.Contains(zhText, "{") {
		t.Fatalf("中文渲染异常: zh=%q", zhText)
	}
}

func TestLinePrompterGuardsAndConfirm(t *testing.T) {
	_, zhLoc := mustLocalizers(t)

	var nilP *wizard.LinePrompter
	if nilP.IsInteractive() {
		t.Fatal("nil LinePrompter 不得为交互态")
	}
	if _, err := nilP.Confirm(context.Background(), "q?", false); !errors.Is(err, wizard.ErrNonInteractiveBlocked) {
		t.Fatalf("nil LinePrompter 须返回 ErrNonInteractiveBlocked: %v", err)
	}
	nonTTY := wizard.NewLinePrompter(strings.NewReader("y\n"), &bytes.Buffer{}, false)
	if nonTTY.IsInteractive() {
		t.Fatal("isTTY=false 不得为交互态")
	}
	if _, err := nonTTY.InputLine(context.Background(), "> "); !errors.Is(err, wizard.ErrNonInteractiveBlocked) {
		t.Fatalf("nonTTY 须返回 ErrNonInteractiveBlocked: %v", err)
	}

	var out bytes.Buffer
	p := wizard.NewLinePrompter(strings.NewReader("\nmaybe\nYES\nno\n"), &out, true).WithLocalizer(zhLoc)
	if v, err := p.Confirm(context.Background(), "c1: ", true); err != nil || !v {
		t.Fatalf("空行应回退 defaultYes=true: v=%v err=%v", v, err)
	}
	if v, err := p.Confirm(context.Background(), "c2: ", false); err != nil || !v || !strings.Contains(out.String(), "无效选项") {
		t.Fatalf("非法重输后 YES 应返回 true 并打印中文无效选项提示: v=%v err=%v out=%q", v, err, out.String())
	}
	if v, err := p.Confirm(context.Background(), "c3: ", true); err != nil || v {
		t.Fatalf("no 应返回 false: v=%v err=%v", v, err)
	}
	if _, err := p.Confirm(context.Background(), "c4: ", false); !errors.Is(err, wizard.ErrCanceled) {
		t.Fatalf("EOF 应返回 ErrCanceled: %v", err)
	}
}

func TestLinePrompterChooseAndBoundedInput(t *testing.T) {
	enLoc, _ := mustLocalizers(t)
	var out bytes.Buffer
	p := wizard.NewLinePrompter(strings.NewReader("r\n2\nk\n"), &out, true).WithLocalizer(enLoc)
	if idx, err := p.Choose(context.Background(), "pick: ", []string{"rehome -> local", "rehome -> sys", "abort"}); err != nil || idx != 1 {
		t.Fatalf("歧义前缀后输入 2 应命中索引 1: idx=%d err=%v", idx, err)
	}
	if idx, err := p.Choose(context.Background(), "pick2: ", []string{"rehome -> local", "keep -> external_helper", "abort"}); err != nil || idx != 1 {
		t.Fatalf("唯一前缀 k 应命中索引 1: idx=%d err=%v", idx, err)
	}
	if _, err := p.Choose(context.Background(), "empty: ", nil); !errors.Is(err, domi18n.ErrInvalidParam) {
		t.Fatalf("空选项列表必须返回 ErrInvalidParam: %v", err)
	}

	pLong := wizard.NewLinePrompter(strings.NewReader(strings.Repeat("a", 5000)+"\n"), &bytes.Buffer{}, true)
	if _, err := pLong.InputLine(context.Background(), "> "); !errors.Is(err, domi18n.ErrInvalidParam) {
		t.Fatalf("超长输入行必须返回有界错误: %v", err)
	}
	pTail := wizard.NewLinePrompter(strings.NewReader("last-line-no-lf"), &bytes.Buffer{}, true)
	if got, err := pTail.InputLine(context.Background(), "> "); err != nil || got != "last-line-no-lf" {
		t.Fatalf("尾随无换行 EOF 应返回有效文本: got=%q err=%v", got, err)
	}
	pExhaust := wizard.NewLinePrompter(strings.NewReader("x\nx\nx\nx\nx\n"), &bytes.Buffer{}, true)
	if _, err := pExhaust.Confirm(context.Background(), "q?", false); !errors.Is(err, wizard.ErrCanceled) {
		t.Fatalf("Confirm 重试耗尽应返回 ErrCanceled: %v", err)
	}
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := pTail.Confirm(canceledCtx, "q?", false); !errors.Is(err, context.Canceled) {
		t.Fatalf("已取消 ctx 应返回 context.Canceled: %v", err)
	}
}

func makeReportSampleConfig(t *testing.T) (transform.ConfigMigrationPlan, transform.ConfigMigrationPlan, []wizard.LegacyEnvNotice) {
	t.Helper()
	cfg := mustDecodeConfig(t, `
schema_version: 2
credential:
  default_store: local
  stores:
    local:
      type: encrypted-file
      path: /old/credentials
      unlock: prompt
      cache_ttl: 5m
guardrail:
  disabled: true
hosts:
  "生产 01":
    address: 10.0.0.1
identities:
  ops:
    user: ops
    auth_type: password
    login_password_ref: { store_id: local, item_id: ops_pw }
nodes:
  app1:
    host_ref: "生产 01"
    identity_ref: ops
`)
	envNotices := wizard.DetectLegacyEnvVars(stubEnvPort{vars: map[string]string{"XOPS_CONFIG_DIR": "/old/xops"}})
	blockedPlan, err := transform.TransformConfig(context.Background(), cfg, transform.ConfigTransformOptions{})
	if err != nil {
		t.Fatalf("TransformConfig 失败: %v", err)
	}
	appliedPlan, err := transform.TransformConfig(context.Background(), cfg, transform.ConfigTransformOptions{AllowLossy: true})
	if err != nil {
		t.Fatalf("TransformConfig(AllowLossy) 失败: %v", err)
	}
	return blockedPlan, appliedPlan, envNotices
}

func TestRenderConfigReportBilingualText(t *testing.T) {
	enLoc, zhLoc := mustLocalizers(t)
	blockedPlan, appliedPlan, envNotices := makeReportSampleConfig(t)

	var enText, zhText, fallbackText, applyZh bytes.Buffer
	if err := wizard.RenderConfigReportText(&enText, enLoc, blockedPlan, envNotices, nil); err != nil {
		t.Fatalf("RenderConfigReportText(EN) 失败: %v", err)
	}
	if err := wizard.RenderConfigReportText(&zhText, zhLoc, blockedPlan, envNotices, nil); err != nil {
		t.Fatalf("RenderConfigReportText(ZH) 失败: %v", err)
	}
	if err := wizard.RenderConfigReportText(&fallbackText, nil, blockedPlan, envNotices, nil); err != nil {
		t.Fatalf("nil Localizer 回退渲染失败: %v", err)
	}
	if fallbackText.String() != enText.String() {
		t.Fatalf("nil Localizer 回退输出应与 EN 一致")
	}
	assertNoPlaceholders(t, "EN", enText.String(), "XOPS_CONFIG_DIR", "XOPS_HOME", "生产 01", "[blocking]", "migration plan ready:")
	assertNoPlaceholders(t, "ZH", zhText.String(), "XOPS_CONFIG_DIR", "XOPS_HOME", "生产 01", "[阻断]", "迁移计划已就绪：")

	applySummary := &wizard.ApplySummaryView{
		ConfigPath: "/new/.xops/config.yaml", VaultKeyPath: "/new/.xops/vault.key",
		SecretsMigrated: 1, SecretsSkipped: 0, DryLoadPassed: true,
	}
	if err := wizard.RenderConfigReportText(&applyZh, zhLoc, appliedPlan, envNotices, applySummary); err != nil {
		t.Fatalf("RenderConfigReportText(apply ZH) 失败: %v", err)
	}
	assertNoPlaceholders(t, "apply ZH", applyZh.String(), "迁移已完成：", "/new/.xops/config.yaml")
}

func TestRenderConfigReportDeterministicJSON(t *testing.T) {
	blockedPlan, appliedPlan, envNotices := makeReportSampleConfig(t)

	var j1, j2, jApply bytes.Buffer
	if err := wizard.RenderConfigReportJSON(&j1, blockedPlan, envNotices, nil); err != nil {
		t.Fatalf("RenderConfigReportJSON #1 失败: %v", err)
	}
	if err := wizard.RenderConfigReportJSON(&j2, blockedPlan, envNotices, nil); err != nil {
		t.Fatalf("RenderConfigReportJSON #2 失败: %v", err)
	}
	if !bytes.Equal(j1.Bytes(), j2.Bytes()) {
		t.Fatalf("ConfigReportJSON 必须严格字节确定性")
	}
	var decPlan wizard.ConfigReportJSON
	if err := jsonv2.Unmarshal(j1.Bytes(), &decPlan); err != nil {
		t.Fatalf("ConfigReportJSON 反序列化失败: %v", err)
	}
	if decPlan.Mode != "plan" || decPlan.OK || !decPlan.HasBlocking || decPlan.ErrorCode != "migration_blocked" || decPlan.ApplySummary != nil {
		t.Fatalf("plan JSON 状态不符: %+v", decPlan)
	}
	if decPlan.SecretMigrationsCount != 1 || len(decPlan.LegacyEnvNotices) != 1 || len(decPlan.Remaps) == 0 {
		t.Fatalf("plan JSON 明细缺失: %+v", decPlan)
	}

	applySummary := &wizard.ApplySummaryView{ConfigPath: "/new/.xops/config.yaml", SecretsMigrated: 1, DryLoadPassed: true}
	if err := wizard.RenderConfigReportJSON(&jApply, appliedPlan, envNotices, applySummary); err != nil {
		t.Fatalf("RenderConfigReportJSON(apply) 失败: %v", err)
	}
	var decApply wizard.ConfigReportJSON
	if err := jsonv2.Unmarshal(jApply.Bytes(), &decApply); err != nil {
		t.Fatalf("apply ConfigReportJSON 反序列化失败: %v", err)
	}
	if decApply.Mode != "apply" || !decApply.OK || decApply.HasBlocking || decApply.ApplySummary == nil || !decApply.ApplySummary.DryLoadPassed {
		t.Fatalf("apply JSON 状态不符: %+v", decApply)
	}
}

func TestRenderPlaybookReportsAndErrorParity(t *testing.T) {
	enLoc, zhLoc := mustLocalizers(t)
	pbLegacy := mustDecodePlaybook(t, "name: deploy-app\ntargets:\n  nodes: [web1]\nvars:\n  Dir: /opt/app\nsteps:\n  - name: restart\n    shell: \"cd {{ .Dir }} && ./start.sh\"\n")
	pbPlan, err := transform.TransformPlaybook(pbLegacy, transform.PlaybookTransformOptions{ExpandPlaybookVars: true})
	if err != nil {
		t.Fatalf("TransformPlaybook 失败: %v", err)
	}

	var pbEn, pbZh, j1, j2 bytes.Buffer
	if err := wizard.RenderPlaybookReportText(&pbEn, enLoc, pbPlan); err != nil {
		t.Fatalf("RenderPlaybookReportText(EN) 失败: %v", err)
	}
	if err := wizard.RenderPlaybookReportTextWithPaths(&pbZh, zhLoc, "old.yaml", "new.yaml", pbPlan); err != nil {
		t.Fatalf("RenderPlaybookReportTextWithPaths(ZH) 失败: %v", err)
	}
	assertNoPlaceholders(t, "PB EN", pbEn.String(), "playbook migrated:", "[warning]")
	assertNoPlaceholders(t, "PB ZH", pbZh.String(), "Playbook 转换完成：old.yaml -> new.yaml", "[警告]")

	if err := wizard.RenderPlaybookReportJSON(&j1, pbPlan); err != nil {
		t.Fatalf("RenderPlaybookReportJSON #1 失败: %v", err)
	}
	if err := wizard.RenderPlaybookReportJSON(&j2, pbPlan); err != nil {
		t.Fatalf("RenderPlaybookReportJSON #2 失败: %v", err)
	}
	if !bytes.Equal(j1.Bytes(), j2.Bytes()) {
		t.Fatalf("PlaybookReportJSON 必须严格字节确定性")
	}
	var decPB wizard.PlaybookReportJSON
	if err := jsonv2.Unmarshal(j1.Bytes(), &decPB); err != nil {
		t.Fatalf("PlaybookReportJSON 反序列化失败: %v", err)
	}
	if !decPB.OK || decPB.HasBlocking || decPB.WarningCount != 1 || decPB.StepsCount != 1 {
		t.Fatalf("PlaybookReportJSON 字段不符: %+v", decPB)
	}

	assertNilWriterErrors(t, enLoc, pbPlan)
	assertErrorRenderParity(t, enLoc, zhLoc)
}

func assertNoPlaceholders(t *testing.T, label, text string, wants ...string) {
	t.Helper()
	if strings.Contains(text, "{") || strings.Contains(text, "}") {
		t.Fatalf("%s 输出含未渲染占位符:\n%s", label, text)
	}
	for _, want := range wants {
		if !strings.Contains(text, want) {
			t.Fatalf("%s 输出缺少预期内容 %q:\n%s", label, want, text)
		}
	}
}

func assertNilWriterErrors(t *testing.T, enLoc *i18n.Localizer, pbPlan transform.PlaybookMigrationPlan) {
	t.Helper()
	var emptyCfg transform.ConfigMigrationPlan
	if err := wizard.RenderConfigReportText(nil, enLoc, emptyCfg, nil, nil); !errors.Is(err, domi18n.ErrInvalidParam) {
		t.Fatalf("nil writer 必须返回 ErrInvalidParam: %v", err)
	}
	if err := wizard.RenderConfigReportJSON(nil, emptyCfg, nil, nil); !errors.Is(err, domi18n.ErrInvalidParam) {
		t.Fatalf("nil writer 必须返回 ErrInvalidParam: %v", err)
	}
	if err := wizard.RenderPlaybookReportText(nil, enLoc, pbPlan); !errors.Is(err, domi18n.ErrInvalidParam) {
		t.Fatalf("nil writer 必须返回 ErrInvalidParam: %v", err)
	}
	if err := wizard.RenderPlaybookReportJSON(nil, pbPlan); !errors.Is(err, domi18n.ErrInvalidParam) {
		t.Fatalf("nil writer 必须返回 ErrInvalidParam: %v", err)
	}
}

func assertErrorRenderParity(t *testing.T, enLoc, zhLoc *i18n.Localizer) {
	t.Helper()
	blockedPlan, _, _ := makeReportSampleConfig(t)
	for _, errVal := range []error{
		wizard.ErrNonInteractiveBlocked,
		wizard.ErrCanceled,
		domi18n.WrapSentinel(wizard.ErrNonInteractiveBlocked, blockedPlan.Report.BlockingError()),
	} {
		if got := enLoc.RenderError(errVal); got != errVal.Error() {
			t.Fatalf("违背 enLoc.RenderError == err.Error(): en=%q err=%q", got, errVal.Error())
		}
		if gotZh := zhLoc.RenderError(errVal); strings.TrimSpace(gotZh) == "" || strings.Contains(gotZh, "{") {
			t.Fatalf("中文错误渲染异常: %q", gotZh)
		}
	}
}
