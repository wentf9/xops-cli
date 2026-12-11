package wizard_test

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"strings"
	"testing"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/store/yamlcodec"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/migrate/legacyschema"
	"github.com/wentf9/xops-cli/internal/migrate/transform"
	"github.com/wentf9/xops-cli/internal/migrate/wizard"
)

const testValidFingerprint = "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"

type stubEnvPort struct {
	vars map[string]string
}

func (s stubEnvPort) LookupEnv(key string) (string, bool) {
	v, ok := s.vars[key]
	return v, ok
}

func (s stubEnvPort) Environ() map[string]string {
	return maps.Clone(s.vars)
}

func (s stubEnvPort) LookupLocalIdentity() (ports.LocalIdentityInfo, error) {
	return ports.NewLocalIdentityInfo(ports.LocalIdentityInfoSpec{
		LocalHost: "localhost",
		LocalUser: "tester",
		HomeDir:   "/home/tester",
	})
}

type stubPrompter struct {
	interactive bool
	confirms    []bool
	choices     []int
	lines       []string
	confirmIdx  int
	chooseIdx   int
	lineIdx     int
	seenOptions [][]string
}

func (p *stubPrompter) IsInteractive() bool { return p.interactive }

func (p *stubPrompter) Confirm(_ context.Context, _ string, defaultYes bool) (bool, error) {
	if p.confirmIdx >= len(p.confirms) {
		return defaultYes, wizard.ErrCanceled
	}
	v := p.confirms[p.confirmIdx]
	p.confirmIdx++
	return v, nil
}

func (p *stubPrompter) Choose(_ context.Context, _ string, options []string) (int, error) {
	p.seenOptions = append(p.seenOptions, append([]string(nil), options...))
	if p.chooseIdx >= len(p.choices) {
		return -1, wizard.ErrCanceled
	}
	v := p.choices[p.chooseIdx]
	p.chooseIdx++
	return v, nil
}

func (p *stubPrompter) InputLine(_ context.Context, _ string) (string, error) {
	if p.lineIdx >= len(p.lines) {
		return "", wizard.ErrCanceled
	}
	v := p.lines[p.lineIdx]
	p.lineIdx++
	return v, nil
}

func mustLocalizers(t *testing.T) (enLoc, zhLoc *i18n.Localizer) {
	t.Helper()
	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog 失败: %v", err)
	}
	return cat.For(domi18n.LocaleEn), cat.For(domi18n.LocaleZh)
}

func mustDecodeConfig(t *testing.T, raw string) legacyschema.LegacyConfig {
	t.Helper()
	cfg, err := legacyschema.DecodeLegacyConfigYAML([]byte(raw))
	if err != nil {
		t.Fatalf("DecodeLegacyConfigYAML 失败: %v", err)
	}
	return cfg
}

type configNonInteractiveCase struct {
	name        string
	yaml        string
	opts        transform.ConfigTransformOptions
	interactive bool
	jsonOut     bool
	prompter    wizard.Prompter
	wantErr     error
	wantWarn    bool
}

func configNonInteractiveCases(fp inventory.KeyFingerprint) []configNonInteractiveCase {
	const (
		passYAML = "schema_version: 2\ncredential:\n  default_store: pstore\n  stores:\n" +
			"    local:\n      type: encrypted-file\n      path: /old/credentials\n      unlock: prompt\n" +
			"    pstore:\n      type: pass\n      prefix: xops\n"
		fpYAML = "schema_version: 2\ncredential:\n  stores:\n    local:\n      type: encrypted-file\n      path: /old/credentials\n      unlock: prompt\n" +
			"identities:\n  ops:\n    user: ops\n    auth_type: key\n    key_path: ~/.ssh/id_ed25519\n" +
			"    passphrase_ref: { store_id: local, item_id: ops_pass }\n"
	)
	return []configNonInteractiveCase{
		{
			name: "仅含非阻断告警_cache_ttl与旧mcp超时_CI直接放行",
			yaml: "schema_version: 2\ncredential:\n  default_store: local\n  stores:\n" +
				"    local:\n      type: encrypted-file\n      path: /old/credentials\n      unlock: prompt\n      cache_ttl: 5m\n" +
				"mcp:\n  transport: http\n  listen: 127.0.0.1:8080\n  body_timeout: 30s\n",
			wantWarn: true,
		},
		{name: "guardrail_disabled_默认非交互阻断", yaml: "schema_version: 2\nguardrail:\n  disabled: true\n", wantErr: wizard.ErrNonInteractiveBlocked},
		{name: "guardrail_disabled_allow_lossy放行", yaml: "schema_version: 2\nguardrail:\n  disabled: true\n", opts: transform.ConfigTransformOptions{AllowLossy: true}, wantWarn: true},
		{name: "guardrail_fallback_allow_默认非交互阻断", yaml: "schema_version: 2\nguardrail:\n  no_elicit_fallback: allow\n", wantErr: wizard.ErrNonInteractiveBlocked},
		{
			name:     "guardrail_fallback_downgrade_allow_lossy放行",
			yaml:     "schema_version: 2\nguardrail:\n  no_elicit_fallback: downgrade\n",
			opts:     transform.ConfigTransformOptions{AllowLossy: true},
			wantWarn: true,
		},
		{name: "guardrail_fallback_challenge_默认非交互阻断", yaml: "schema_version: 2\nguardrail:\n  no_elicit_fallback: challenge\n", wantErr: wizard.ErrNonInteractiveBlocked},
		{
			name:     "guardrail_fallback_challenge_allow_lossy放行",
			yaml:     "schema_version: 2\nguardrail:\n  no_elicit_fallback: challenge\n",
			opts:     transform.ConfigTransformOptions{AllowLossy: true},
			wantWarn: true,
		},
		{name: "guardrail_fallback_deny_静默省略无阻断", yaml: "schema_version: 2\nguardrail:\n  no_elicit_fallback: deny\n"},
		{name: "legacy_pass存储_即使allow_lossy仍阻断", yaml: passYAML, opts: transform.ConfigTransformOptions{AllowLossy: true}, wantErr: wizard.ErrNonInteractiveBlocked},
		{name: "legacy_pass存储_rehome目标放行", yaml: passYAML, opts: transform.ConfigTransformOptions{RehomeLegacyStoresTarget: "local"}, wantWarn: true},
		{
			name:     "legacy_helper存储_keep_helpers_as_v2放行",
			yaml:     "schema_version: 2\ncredential:\n  stores:\n    hstore:\n      type: helper\n      command: /usr/local/bin/my-helper\n",
			opts:     transform.ConfigTransformOptions{KeepHelpersAsV2: true},
			wantWarn: true,
		},
		{name: "missing_fingerprint_默认阻断", yaml: fpYAML, wantErr: wizard.ErrNonInteractiveBlocked},
		{name: "missing_fingerprint_allow_lossy剥离放行", yaml: fpYAML, opts: transform.ConfigTransformOptions{AllowLossy: true}, wantWarn: true},
		{name: "missing_fingerprint_手工指纹放行", yaml: fpYAML, opts: transform.ConfigTransformOptions{ManualFingerprints: map[string]inventory.KeyFingerprint{"ops": fp}}},
		{name: "identifier_remap_默认阻断", yaml: "schema_version: 2\nhosts:\n  \"生产主机 01\":\n    address: 10.0.0.1\n", wantErr: wizard.ErrNonInteractiveBlocked},
		{
			name:     "identifier_remap_allow_lossy放行",
			yaml:     "schema_version: 2\nhosts:\n  \"生产主机 01\":\n    address: 10.0.0.1\n",
			opts:     transform.ConfigTransformOptions{AllowLossy: true},
			wantWarn: true,
		},
		{
			name:        "json模式即使Interactive与TTY仍FailClosed",
			yaml:        "schema_version: 2\nguardrail:\n  disabled: true\n",
			interactive: true,
			jsonOut:     true,
			prompter:    &stubPrompter{interactive: true, confirms: []bool{true}},
			wantErr:     wizard.ErrNonInteractiveBlocked,
		},
		{
			name:        "Prompter非TTY时严格FailClosed",
			yaml:        "schema_version: 2\nguardrail:\n  disabled: true\n",
			interactive: true,
			prompter:    &stubPrompter{interactive: false, confirms: []bool{true}},
			wantErr:     wizard.ErrNonInteractiveBlocked,
		},
	}
}

func assertConfigNonInteractiveCase(t *testing.T, enLoc *i18n.Localizer, env ports.EnvPort, tc configNonInteractiveCase) {
	t.Helper()
	cfg := mustDecodeConfig(t, tc.yaml)
	outcome, runErr := wizard.ResolveConfigPlan(context.Background(), wizard.ConfigWizardRequest{
		Legacy:      cfg,
		BaseOptions: tc.opts,
		Interactive: tc.interactive,
		Prompter:    tc.prompter,
		Localizer:   enLoc,
		JSONOutput:  tc.jsonOut,
		Env:         env,
	})
	if tc.wantErr != nil {
		if !errors.Is(runErr, tc.wantErr) {
			t.Fatalf("期望错误 %v，实际 %v", tc.wantErr, runErr)
		}
		if !outcome.Plan.Report.HasBlocking() || len(outcome.EnvNotices) != 1 {
			t.Fatalf("阻断返回时必须保留完整报告与旧环境变量提示: blocking=%v env=%+v", outcome.Plan.Report.HasBlocking(), outcome.EnvNotices)
		}
		return
	}
	if runErr != nil {
		t.Fatalf("期望成功，实际错误: %v", runErr)
	}
	if outcome.Plan.Report.HasBlocking() {
		t.Fatalf("成功计划不应存在阻断项: %+v", outcome.Plan.Report.Findings)
	}
	if tc.wantWarn && outcome.Plan.Report.WarningCount() == 0 {
		t.Fatalf("期望保留差异告警 Warning")
	}
	assertWizardFallbackOmittedInV2YAML(t, tc, outcome.Plan)
}

func assertWizardFallbackOmittedInV2YAML(t *testing.T, tc configNonInteractiveCase, plan transform.ConfigMigrationPlan) {
	t.Helper()
	if !strings.Contains(tc.yaml, "no_elicit_fallback") {
		return
	}
	if !tc.wantWarn && strings.Contains(tc.yaml, "no_elicit_fallback: deny") && plan.Report.WarningCount() != 0 {
		t.Fatalf("no_elicit_fallback: deny 应静默省略无告警: %+v", plan.Report.Findings)
	}
	rawV2, encErr := plan.EncodeConfigYAML()
	if encErr != nil {
		t.Fatalf("EncodeConfigYAML 失败: %v", encErr)
	}
	if strings.Contains(strings.ToLower(string(rawV2)), "no_elicit_fallback") {
		t.Fatalf("输出 v2 YAML 不得含 no_elicit_fallback 字段:\n%s", rawV2)
	}
	if _, _, decErr := yamlcodec.DecodeConfigDocumentYAML(rawV2); decErr != nil {
		t.Fatalf("输出 v2 YAML 须通过严格 yamlcodec 校验: %v\n%s", decErr, rawV2)
	}
}

func TestResolveConfigPlanNonInteractiveMatrix(t *testing.T) {
	fp, err := inventory.ParseKeyFingerprint(testValidFingerprint)
	if err != nil {
		t.Fatalf("ParseKeyFingerprint 失败: %v", err)
	}
	env := stubEnvPort{vars: map[string]string{"XOPS_CONFIG_DIR": "/old/xops"}}
	enLoc, _ := mustLocalizers(t)

	for _, tc := range configNonInteractiveCases(fp) {
		t.Run(tc.name, func(t *testing.T) {
			assertConfigNonInteractiveCase(t, enLoc, env, tc)
		})
	}
}

func TestResolveConfigPlanTTYGuardrail(t *testing.T) {
	enLoc, zhLoc := mustLocalizers(t)

	gCfg := mustDecodeConfig(t, "schema_version: 2\nguardrail:\n  disabled: true\n  no_elicit_fallback: allow\n")
	var out bytes.Buffer
	outcome, err := wizard.ResolveConfigPlan(context.Background(), wizard.ConfigWizardRequest{
		Legacy: gCfg, Interactive: true, Prompter: &stubPrompter{interactive: true, confirms: []bool{true}},
		Out: &out, Localizer: zhLoc,
	})
	if err != nil || !outcome.FinalOptions.AcceptGuardrailTighten || !strings.Contains(out.String(), "guardrail_disabled") {
		t.Fatalf("确认护栏收紧应通过并输出明细: err=%v opts=%+v out=%q", err, outcome.FinalOptions, out.String())
	}
	if _, err := wizard.ResolveConfigPlan(context.Background(), wizard.ConfigWizardRequest{
		Legacy: gCfg, Interactive: true, Prompter: &stubPrompter{interactive: true, confirms: []bool{false}},
		Out: &bytes.Buffer{}, Localizer: enLoc,
	}); !errors.Is(err, wizard.ErrCanceled) {
		t.Fatalf("拒绝护栏收紧必须返回 ErrCanceled: %v", err)
	}

	cCfg := mustDecodeConfig(t, "schema_version: 2\nssh_options:\n  canonicalize_hostname: \"yes\"\n")
	cOut, err := wizard.ResolveConfigPlan(context.Background(), wizard.ConfigWizardRequest{
		Legacy: cCfg, Interactive: true, Prompter: &stubPrompter{interactive: true},
		Out: &bytes.Buffer{}, Localizer: enLoc,
	})
	if err != nil || cOut.Plan.Report.HasBlocking() || cOut.Plan.Report.WarningCount() != 1 ||
		cOut.Plan.Report.Findings[0].Category != transform.IncompatIgnoredField ||
		cOut.Plan.Report.Findings[0].Message.ID() != i18n.KeyMigrateTransformIgnoredCanonicalize {
		t.Fatalf("canonicalize_* 应降级为非阻塞 IncompatIgnoredField 告警: err=%v report=%+v", err, cOut.Plan.Report)
	}
}

func TestResolveConfigPlanTTYLegacyStores(t *testing.T) {
	enLoc, _ := mustLocalizers(t)

	passCfg := mustDecodeConfig(t, "schema_version: 2\ncredential:\n  default_store: pstore\n  stores:\n    pstore:\n      type: pass\n      prefix: xops\n")
	pPass := &stubPrompter{interactive: true, choices: []int{0}}
	oPass, err := wizard.ResolveConfigPlan(context.Background(), wizard.ConfigWizardRequest{
		Legacy: passCfg, Interactive: true, Prompter: pPass, Out: &bytes.Buffer{}, Localizer: enLoc,
	})
	if err != nil || oPass.FinalOptions.RehomeLegacyStoresTarget != "local" || len(pPass.seenOptions[0]) != 2 {
		t.Fatalf("pass 迁入合成 local 失败或误供 keep: err=%v opts=%+v seen=%+v", err, oPass.FinalOptions, pPass.seenOptions)
	}
	if _, err := wizard.ResolveConfigPlan(context.Background(), wizard.ConfigWizardRequest{
		Legacy: passCfg, Interactive: true, Prompter: &stubPrompter{interactive: true, choices: []int{1}},
		Out: &bytes.Buffer{}, Localizer: enLoc,
	}); !errors.Is(err, wizard.ErrCanceled) {
		t.Fatalf("选择 abort 必须返回 ErrCanceled: %v", err)
	}

	helperCfg := mustDecodeConfig(
		t,
		"schema_version: 2\ncredential:\n  stores:\n"+
			"    local:\n      type: encrypted-file\n      path: /old/credentials\n      unlock: prompt\n"+
			"    hstore:\n      type: helper\n      command: /usr/local/bin/xops-helper\n",
	)
	pKeep := &stubPrompter{interactive: true, choices: []int{1}}
	oKeep, err := wizard.ResolveConfigPlan(context.Background(), wizard.ConfigWizardRequest{
		Legacy: helperCfg, Interactive: true, Prompter: pKeep, Out: &bytes.Buffer{}, Localizer: enLoc,
	})
	if err != nil || !oKeep.FinalOptions.KeepHelpersAsV2 || len(pKeep.seenOptions[0]) != 3 {
		t.Fatalf("保留 helper 为 external_helper 失败: err=%v opts=%+v seen=%+v", err, oKeep.FinalOptions, pKeep.seenOptions)
	}

	brokenCfg := mustDecodeConfig(t, "schema_version: 2\ncredential:\n  stores:\n    local:\n      type: none\n    broken_helper:\n      type: helper\n")
	pBroken := &stubPrompter{interactive: true, choices: []int{0}}
	oBroken, err := wizard.ResolveConfigPlan(context.Background(), wizard.ConfigWizardRequest{
		Legacy: brokenCfg, Interactive: true, Prompter: pBroken, Out: &bytes.Buffer{}, Localizer: enLoc,
	})
	if err != nil || oBroken.FinalOptions.RehomeLegacyStoresTarget != "offline" || len(pBroken.seenOptions[0]) != 2 {
		t.Fatalf("local 被 none 占用且无 command helper 应合成 offline 且禁 keep: err=%v opts=%+v seen=%+v", err, oBroken.FinalOptions, pBroken.seenOptions)
	}
}

func TestResolveConfigPlanTTYFingerprintAndRemap(t *testing.T) {
	enLoc, zhLoc := mustLocalizers(t)

	fpCfg := mustDecodeConfig(t, `
schema_version: 2
credential:
  stores:
    local:
      type: encrypted-file
      path: /old/credentials
      unlock: prompt
identities:
  id_a:
    user: ops
    auth_type: key
    key_path: ~/.ssh/id_a
    passphrase_ref: { store_id: local, item_id: pass_a }
  id_b:
    user: ops
    auth_type: key
    key_path: ~/.ssh/id_b
    passphrase_ref: { store_id: local, item_id: pass_b }
`)
	var out bytes.Buffer
	oFP, err := wizard.ResolveConfigPlan(context.Background(), wizard.ConfigWizardRequest{
		Legacy: fpCfg, Interactive: true,
		Prompter:  &stubPrompter{interactive: true, lines: []string{"bad-fp-format", testValidFingerprint, "strip"}},
		Out:       &out,
		Localizer: enLoc,
	})
	if err != nil || oFP.Plan.Report.HasBlocking() || !strings.Contains(out.String(), "bad-fp-format") {
		t.Fatalf("混合手工指纹与 strip 应通过并提示非法输入: err=%v out=%q", err, out.String())
	}
	dtoA := oFP.Plan.Document.Inventory.Identities["id_a"]
	dtoB := oFP.Plan.Document.Inventory.Identities["id_b"]
	if dtoA.Auth.KeyFingerprint != testValidFingerprint || dtoA.Auth.PassphraseRef == nil || dtoB.Auth.PassphraseRef != nil {
		t.Fatalf("混合指纹处置结果不符: A=%+v B=%+v", dtoA.Auth, dtoB.Auth)
	}
	if _, err := wizard.ResolveConfigPlan(context.Background(), wizard.ConfigWizardRequest{
		Legacy: fpCfg, Interactive: true, Prompter: &stubPrompter{interactive: true, lines: []string{"abort"}},
		Out: &bytes.Buffer{}, Localizer: enLoc,
	}); !errors.Is(err, wizard.ErrCanceled) {
		t.Fatalf("输入 abort 必须返回 ErrCanceled: %v", err)
	}

	remapCfg := mustDecodeConfig(t, "schema_version: 2\nhosts:\n  \"生产 01\":\n    address: 10.0.0.1\n")
	var remapOut bytes.Buffer
	oRemap, err := wizard.ResolveConfigPlan(context.Background(), wizard.ConfigWizardRequest{
		Legacy: remapCfg, Interactive: true, Prompter: &stubPrompter{interactive: true, confirms: []bool{true}},
		Out: &remapOut, Localizer: zhLoc,
	})
	if err != nil || !oRemap.FinalOptions.AcceptIDRemap || !strings.Contains(remapOut.String(), "标识符重映射对照表") {
		t.Fatalf("确认重映射应展示中文对照表并通过: err=%v out=%q", err, remapOut.String())
	}
	if _, err := wizard.ResolveConfigPlan(context.Background(), wizard.ConfigWizardRequest{
		Legacy: remapCfg, Interactive: true, Prompter: &stubPrompter{interactive: true, confirms: []bool{false}},
		Out: &bytes.Buffer{}, Localizer: enLoc,
	}); !errors.Is(err, wizard.ErrCanceled) {
		t.Fatalf("拒绝重映射必须返回 ErrCanceled: %v", err)
	}
}

func TestResolveConfigPlanAllCategoriesEndToEndWithLinePrompter(t *testing.T) {
	const complexYAML = `
schema_version: 2
credential:
  default_store: pstore
  stores:
    local:
      type: encrypted-file
      path: /old/credentials
      unlock: prompt
      cache_ttl: 5m
    pstore:
      type: pass
      prefix: xops
guardrail:
  disabled: true
  no_elicit_fallback: allow
ssh_options:
  canonicalize_hostname: "yes"
hosts:
  "核心主机 1":
    address: 10.0.1.10
identities:
  ops_key:
    user: ops
    auth_type: key
    key_path: ~/.ssh/id_ed25519
    passphrase_ref: { store_id: pstore, item_id: ops_pass }
nodes:
  "应用 节点":
    host_ref: "核心主机 1"
    identity_ref: ops_key
`
	cfg := mustDecodeConfig(t, complexYAML)
	enLoc, _ := mustLocalizers(t)

	input := strings.Join([]string{"y", "1", testValidFingerprint, "y"}, "\n") + "\n"
	var out bytes.Buffer
	lp := wizard.NewLinePrompter(strings.NewReader(input), &out, true).WithLocalizer(enLoc)

	outcome, err := wizard.ResolveConfigPlan(context.Background(), wizard.ConfigWizardRequest{
		Legacy:      cfg,
		BaseOptions: transform.ConfigTransformOptions{TargetOfflineVaultDir: "/v2/vault"},
		Interactive: true,
		Prompter:    lp,
		Out:         &out,
		Localizer:   enLoc,
		Env:         stubEnvPort{vars: map[string]string{"XOPS_CONFIG_DIR": "/legacy"}},
	})
	if err != nil || outcome.Plan.Report.HasBlocking() {
		t.Fatalf("全类别多轮交互向导失败: err=%v\n输出:\n%s", err, out.String())
	}
	rawV2, err := outcome.Plan.EncodeConfigYAML()
	if err != nil {
		t.Fatalf("EncodeConfigYAML 失败: %v", err)
	}
	if strings.Contains(strings.ToLower(string(rawV2)), "no_elicit_fallback") {
		t.Fatalf("向导产物 v2 YAML 不得残留 no_elicit_fallback 字段:\n%s", rawV2)
	}
	if _, graph, decErr := yamlcodec.DecodeConfigDocumentYAML(rawV2); decErr != nil || !graph.IsValid() {
		t.Fatalf("向导产物必须通过 v2 yamlcodec 与 inventory.Graph 校验: err=%v\n%s", decErr, rawV2)
	}
}

func TestResolveConfigPlanUnfixableInvalidRefFailClosedInTTY(t *testing.T) {
	cfg := mustDecodeConfig(t, "schema_version: 2\nidentities:\n  ops:\n    user: ops\n    auth_type: agent\nnodes:\n  broken:\n    host_ref: nonexistent_host\n    identity_ref: ops\n")
	enLoc, _ := mustLocalizers(t)
	outcome, err := wizard.ResolveConfigPlan(context.Background(), wizard.ConfigWizardRequest{
		Legacy: cfg, Interactive: true, Prompter: &stubPrompter{interactive: true},
		Out: &bytes.Buffer{}, Localizer: enLoc,
	})
	if !errors.Is(err, wizard.ErrNonInteractiveBlocked) || !errors.Is(err, transform.ErrTransformFailed) {
		t.Fatalf("不可自动修复的引用错误即使在 TTY 下也须 Fail-Closed: %v", err)
	}
	if !outcome.Plan.Report.HasBlockingCategory(transform.IncompatInvalidReference) {
		t.Fatalf("应保留 IncompatInvalidReference 诊断: %+v", outcome.Plan.Report.Findings)
	}
}

func TestConfirmApplyGuardsAndBehavior(t *testing.T) {
	enLoc, _ := mustLocalizers(t)
	cleanPlan, _ := transform.TransformConfig(context.Background(), mustDecodeConfig(t, "schema_version: 2\nhosts:\n  web:\n    address: 10.0.0.1\n"), transform.ConfigTransformOptions{})
	blockedPlan, _ := transform.TransformConfig(context.Background(), mustDecodeConfig(t, "schema_version: 2\nguardrail:\n  disabled: true\n"), transform.ConfigTransformOptions{})

	if ok, err := wizard.ConfirmApply(context.Background(), &stubPrompter{interactive: true, confirms: []bool{true}}, enLoc, cleanPlan); err != nil || !ok {
		t.Fatalf("TTY 确认应返回 true: ok=%v err=%v", ok, err)
	}
	if ok, err := wizard.ConfirmApply(context.Background(), &stubPrompter{interactive: true, confirms: []bool{false}}, enLoc, cleanPlan); err != nil || ok {
		t.Fatalf("TTY 拒绝应返回 false: ok=%v err=%v", ok, err)
	}
	if _, err := wizard.ConfirmApply(context.Background(), nil, enLoc, cleanPlan); !errors.Is(err, wizard.ErrNonInteractiveBlocked) {
		t.Fatalf("nil Prompter 须返回 ErrNonInteractiveBlocked: %v", err)
	}
	if _, err := wizard.ConfirmApply(context.Background(), &stubPrompter{interactive: true, confirms: []bool{true}}, enLoc, blockedPlan); !errors.Is(err, wizard.ErrNonInteractiveBlocked) {
		t.Fatalf("含阻断项计划禁止进入落盘确认: %v", err)
	}
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := wizard.ConfirmApply(canceledCtx, &stubPrompter{interactive: true, confirms: []bool{true}}, enLoc, cleanPlan); !errors.Is(err, context.Canceled) {
		t.Fatalf("已取消 ctx 必须返回 context.Canceled: %v", err)
	}
	var nilCtx context.Context
	if _, err := wizard.ConfirmApply(nilCtx, &stubPrompter{interactive: true, confirms: []bool{true}}, enLoc, cleanPlan); err == nil {
		t.Fatal("nil ctx 必须失败")
	}
}
