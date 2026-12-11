package wizard_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/migrate/transform"
	"github.com/wentf9/xops-cli/internal/migrate/wizard"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

func TestRenderConfigReportTextStyled_BilingualRolesAndStripParity(t *testing.T) {
	enLoc, zhLoc := mustLocalizers(t)
	blockedPlan, appliedPlan, envNotices := makeReportSampleConfig(t)
	st := termstyle.NewStyler(termstyle.ProfileANSI16)

	cases := []configReportStyledCase{
		{
			name: "plan_blocked_en",
			loc:  enLoc,
			plan: blockedPlan,
			wants: []string{
				"\x1b[1mmigration plan ready:\x1b[0m",
				"blocking=\x1b[1;31m",
				"warnings=\x1b[33m",
				"  \x1b[34m[info]\x1b[0m \x1b[2mmigrate.wizard.legacy_env_hint\x1b[0m:",
				"\x1b[1mIdentifier remappings (",
				"  \x1b[2m[host]\x1b[0m \x1b[2m生产 01\x1b[0m -> \x1b[36m",
				"  \x1b[1;31m[blocking]\x1b[0m \x1b[2m",
				"(\x1b[36m",
				"  \x1b[33m[warning]\x1b[0m \x1b[2m",
				"\x1b[31mnon-interactive migration blocked",
			},
		},
		{
			name: "plan_blocked_zh",
			loc:  zhLoc,
			plan: blockedPlan,
			wants: []string{
				"\x1b[1m迁移计划已就绪：\x1b[0m",
				"阻断项=\x1b[1;31m",
				"警告=\x1b[33m",
				"  \x1b[34m[提示]\x1b[0m \x1b[2mmigrate.wizard.legacy_env_hint\x1b[0m：",
				"\x1b[1m标识符重映射对照表（",
				"  \x1b[1;31m[阻断]\x1b[0m \x1b[2m",
				"  \x1b[33m[警告]\x1b[0m \x1b[2m",
				"\x1b[31m非交互模式因存在未解决的不兼容项已阻断迁移",
			},
		},
		{
			name: "apply_en",
			loc:  enLoc,
			plan: appliedPlan,
			applyInfo: &wizard.ApplySummaryView{
				ConfigPath:      "/new/.xops/config.yaml",
				SecretsMigrated: 2,
				SecretsSkipped:  1,
				DryLoadPassed:   true,
			},
			wants: []string{
				"\x1b[32mmigration applied:\x1b[0m",
				"config=\x1b[36m/new/.xops/config.yaml\x1b[0m",
				"secrets_migrated=\x1b[32m2\x1b[0m",
				"secrets_skipped=\x1b[33m1\x1b[0m",
			},
		},
		{
			name: "apply_zh",
			loc:  zhLoc,
			plan: appliedPlan,
			applyInfo: &wizard.ApplySummaryView{
				ConfigPath:      "/new/.xops/config.yaml",
				SecretsMigrated: 1,
				SecretsSkipped:  0,
				DryLoadPassed:   true,
			},
			wants: []string{
				"\x1b[32m迁移已完成：\x1b[0m",
				"配置=\x1b[36m/new/.xops/config.yaml\x1b[0m",
				"已迁移凭据=\x1b[32m1\x1b[0m",
				"已跳过凭据=0",
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertConfigReportStyledCase(t, st, envNotices, tc)
		})
	}
}

type configReportStyledCase struct {
	name      string
	loc       *i18n.Localizer
	plan      transform.ConfigMigrationPlan
	applyInfo *wizard.ApplySummaryView
	wants     []string
}

func assertConfigReportStyledCase(t *testing.T, st termstyle.Styler, envNotices []wizard.LegacyEnvNotice, tc configReportStyledCase) {
	t.Helper()
	var plainBuf, disabledBuf, styledBuf bytes.Buffer
	if err := wizard.RenderConfigReportText(&plainBuf, tc.loc, tc.plan, envNotices, tc.applyInfo); err != nil {
		t.Fatalf("RenderConfigReportText: %v", err)
	}
	if err := wizard.RenderConfigReportTextStyled(&disabledBuf, tc.loc, termstyle.Disabled(), tc.plan, envNotices, tc.applyInfo); err != nil {
		t.Fatalf("RenderConfigReportTextStyled(disabled): %v", err)
	}
	if err := wizard.RenderConfigReportTextStyled(&styledBuf, tc.loc, st, tc.plan, envNotices, tc.applyInfo); err != nil {
		t.Fatalf("RenderConfigReportTextStyled(enabled): %v", err)
	}
	if disabledBuf.String() != plainBuf.String() {
		t.Fatalf("禁用态与纯文本渲染不等价:\ndisabled=%q\nplain=%q", disabledBuf.String(), plainBuf.String())
	}
	if strings.Contains(plainBuf.String(), "\x1b") {
		t.Fatalf("禁用态不得含转义序列: %q", plainBuf.String())
	}
	assertStyledReportContains(t, styledBuf.String(), plainBuf.String(), tc.wants...)
}

func assertStyledReportContains(t *testing.T, styled, plain string, wants ...string) {
	t.Helper()
	assertBalancedSGR(t, styled)
	if stripped := stripSGR(styled); stripped != plain {
		t.Fatalf("剥离 SGR 后与纯文本不等价:\nstripped=%q\nplain=%q", stripped, plain)
	}
	for _, want := range wants {
		if !strings.Contains(styled, want) {
			t.Fatalf("着色报告缺少预期片段 %q:\n%s", want, styled)
		}
	}
}

func TestRenderPlaybookReportTextStyled_RolesPlaceholderAndParity(t *testing.T) {
	enLoc, zhLoc := mustLocalizers(t)
	st := termstyle.NewStyler(termstyle.ProfileANSI16)

	pbLegacy := mustDecodePlaybook(t, "name: deploy-app\ntargets:\n  nodes: [web1]\nvars:\n  Dir: /opt/app\nsteps:\n  - name: restart\n    shell: \"cd {{ .Dir }} && ./start.sh\"\n")
	okPlan, err := transform.TransformPlaybook(pbLegacy, transform.PlaybookTransformOptions{ExpandPlaybookVars: true})
	if err != nil {
		t.Fatalf("TransformPlaybook(ok): %v", err)
	}
	blockedPlan, err := transform.TransformPlaybook(pbLegacy, transform.PlaybookTransformOptions{})
	if err != nil {
		t.Fatalf("TransformPlaybook(blocked): %v", err)
	}

	var plainOK, styledOK bytes.Buffer
	if err := wizard.RenderPlaybookReportTextWithPaths(&plainOK, enLoc, "old.yaml", "new.yaml", okPlan); err != nil {
		t.Fatalf("RenderPlaybookReportTextWithPaths: %v", err)
	}
	if err := wizard.RenderPlaybookReportTextWithPathsStyled(&styledOK, enLoc, st, "old.yaml", "new.yaml", okPlan); err != nil {
		t.Fatalf("RenderPlaybookReportTextWithPathsStyled: %v", err)
	}
	assertStyledReportContains(t, styledOK.String(), plainOK.String(),
		"\x1b[32mplaybook migrated:\x1b[0m",
		"\x1b[36mold.yaml\x1b[0m -> \x1b[36mnew.yaml\x1b[0m",
		"warnings=\x1b[33m1\x1b[0m",
		"  \x1b[33m[warning]\x1b[0m",
	)

	var plainBlocked, styledBlocked bytes.Buffer
	if err := wizard.RenderPlaybookReportText(&plainBlocked, zhLoc, blockedPlan); err != nil {
		t.Fatalf("RenderPlaybookReportText(blocked): %v", err)
	}
	if err := wizard.RenderPlaybookReportTextStyled(&styledBlocked, zhLoc, st, blockedPlan); err != nil {
		t.Fatalf("RenderPlaybookReportTextStyled(blocked): %v", err)
	}
	assertStyledReportContains(t, styledBlocked.String(), plainBlocked.String(),
		"\x1b[1mPlaybook 转换完成：\x1b[0m",
		"\x1b[2m-\x1b[0m -> \x1b[2m-\x1b[0m",
		"阻断项=\x1b[1;31m1\x1b[0m",
		"  \x1b[1;31m[阻断]\x1b[0m",
		"\x1b[31m非交互模式因存在未解决的不兼容项已阻断迁移",
	)

	var emptyCfg transform.ConfigMigrationPlan
	if err := wizard.RenderConfigReportTextStyled(nil, enLoc, st, emptyCfg, nil, nil); !errors.Is(err, domi18n.ErrInvalidParam) {
		t.Fatalf("nil writer 必须返回 ErrInvalidParam: %v", err)
	}
	if err := wizard.RenderPlaybookReportTextStyled(nil, enLoc, st, okPlan); !errors.Is(err, domi18n.ErrInvalidParam) {
		t.Fatalf("nil writer 必须返回 ErrInvalidParam: %v", err)
	}
}

func TestRenderReportTextStyled_SanitizeBeforeStyleAndPreBoundLongUntrusted(t *testing.T) {
	enLoc, _ := mustLocalizers(t)
	st := termstyle.NewStyler(termstyle.ProfileANSI16)

	evilPath := "/srv/\x1b[31mFAKE\x1b[0m\x1b]52;c;YQ==\x07\u202econfig.yaml"
	longUntrusted := "/opt/" + strings.Repeat("a", domi18n.MaxParamStringBytes+500) + "/end"
	plan := transform.ConfigMigrationPlan{
		Remaps: []transform.IDRemapRecord{
			{Kind: transform.RemapKindHost, OldValue: "bad\x1b[0m\u202e" + strings.Repeat("x", 4200), NewValue: "new-\x1b[32m" + strings.Repeat("y", 4200)},
		},
		Report: transform.MigrationReport{
			Findings: []transform.Finding{
				{
					Severity: transform.SeverityWarning,
					Category: transform.IncompatIgnoredField,
					Path:     "hosts.\x1b[31m" + strings.Repeat("z", 4200) + "\u202e.port",
					Message:  i18n.NewMessage(i18n.KeyMigrateWizardLegacyEnvHint, i18n.BoundStr("env", "EVIL\x1b]52;c;YQ==\x07\u202eVAR")),
				},
			},
		},
	}

	var disabledBuf, styledBuf bytes.Buffer
	applyView := &wizard.ApplySummaryView{ConfigPath: evilPath, SecretsMigrated: 1}
	if err := wizard.RenderConfigReportTextStyled(&disabledBuf, enLoc, termstyle.Disabled(), plan, nil, applyView); err != nil {
		t.Fatalf("RenderConfigReportTextStyled(disabled): %v", err)
	}
	if strings.Contains(disabledBuf.String(), "\x1b") || strings.ContainsRune(disabledBuf.String(), '\u202e') {
		t.Fatalf("禁用态仍须净化恶意转义与 Bidi 控制符: %q", disabledBuf.String())
	}

	if err := wizard.RenderConfigReportTextStyled(&styledBuf, enLoc, st, plan, nil, &wizard.ApplySummaryView{ConfigPath: longUntrusted, SecretsMigrated: 1}); err != nil {
		t.Fatalf("RenderConfigReportTextStyled(long): %v", err)
	}
	assertBalancedSGR(t, styledBuf.String())
	if strings.ContainsRune(styledBuf.String(), '\u202e') || strings.Contains(styledBuf.String(), "\x1b]") {
		t.Fatalf("启用态泄露 OSC 或 Bidi 控制符: %q", styledBuf.String())
	}

	var pbStyled bytes.Buffer
	pbPlan := transform.PlaybookMigrationPlan{
		Report: plan.Report,
	}
	if err := wizard.RenderPlaybookReportTextWithPathsStyled(&pbStyled, enLoc, st, evilPath, longUntrusted, pbPlan); err != nil {
		t.Fatalf("RenderPlaybookReportTextWithPathsStyled(long): %v", err)
	}
	assertBalancedSGR(t, pbStyled.String())
	if strings.ContainsRune(pbStyled.String(), '\u202e') || strings.Contains(pbStyled.String(), "\x1b]") {
		t.Fatalf("Playbook 启用态泄露 OSC 或 Bidi 控制符: %q", pbStyled.String())
	}

	var cfgJSON, pbJSON bytes.Buffer
	_, appliedPlan, envNotices := makeReportSampleConfig(t)
	if err := wizard.RenderConfigReportJSON(&cfgJSON, appliedPlan, envNotices, &wizard.ApplySummaryView{ConfigPath: "/new/config.yaml", SecretsMigrated: 1}); err != nil {
		t.Fatalf("RenderConfigReportJSON: %v", err)
	}
	if err := wizard.RenderPlaybookReportJSON(&pbJSON, transform.PlaybookMigrationPlan{}); err != nil {
		t.Fatalf("RenderPlaybookReportJSON: %v", err)
	}
	if strings.Contains(cfgJSON.String(), "\x1b") || strings.Contains(pbJSON.String(), "\x1b") {
		t.Fatalf("JSON 报告严禁含 ANSI: cfg=%q pb=%q", cfgJSON.String(), pbJSON.String())
	}
	_ = context.Background()
}

func parseSGRSeqAt(s string, pos int) (seq string, next int, ok bool) {
	if pos+2 >= len(s) || s[pos] != '\x1b' || s[pos+1] != '[' {
		return "", pos, false
	}
	end := pos + 2
	for end < len(s) && ((s[end] >= '0' && s[end] <= '9') || s[end] == ';') {
		end++
	}
	if end >= len(s) || s[end] != 'm' {
		return "", pos, false
	}
	return s[pos : end+1], end + 1, true
}

func assertBalancedSGR(t *testing.T, s string) {
	t.Helper()
	depth := 0
	for i := 0; i < len(s); {
		if s[i] != '\x1b' {
			i++
			continue
		}
		seq, next, ok := parseSGRSeqAt(s, i)
		if !ok {
			t.Fatalf("发现非法或未闭合转义序列位置 %d: %q", i, s)
		}
		depth = stepSGRDepth(t, depth, seq, s)
		i = next
	}
	if depth != 0 {
		t.Fatalf("输出尾部存在未闭合的 SGR 序列（depth=%d）: %q", depth, s)
	}
}

func stepSGRDepth(t *testing.T, depth int, seq, full string) int {
	t.Helper()
	if seq == "\x1b[0m" {
		if depth != 1 {
			t.Fatalf("多余或失衡的 SGR 复位（depth=%d）: %q", depth, full)
		}
		return 0
	}
	if depth != 0 {
		t.Fatalf("禁止 SGR 嵌套（depth=%d, seq=%q）: %q", depth, seq, full)
	}
	return 1
}

func stripSGR(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if _, next, ok := parseSGRSeqAt(s, i); ok {
			i = next
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}
