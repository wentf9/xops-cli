package wizard_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/migrate/legacyschema"
	"github.com/wentf9/xops-cli/internal/migrate/transform"
	"github.com/wentf9/xops-cli/internal/migrate/wizard"
)

func mustDecodePlaybook(t *testing.T, raw string) legacyschema.LegacyPlaybook {
	t.Helper()
	pb, err := legacyschema.DecodeLegacyPlaybookYAML([]byte(raw))
	if err != nil {
		t.Fatalf("DecodeLegacyPlaybookYAML 失败: %v", err)
	}
	return pb
}

type playbookWizardCase struct {
	name           string
	yaml           string
	opts           transform.PlaybookTransformOptions
	interactive    bool
	jsonOut        bool
	prompter       wizard.Prompter
	wantErr        error
	wantExpandFlag bool
	wantWarn       bool
	wantOutContain string
}

func playbookWizardCases() []playbookWizardCase {
	const (
		cleanPB                 = "name: deploy-clean\ntargets:\n  nodes: [web1]\nsteps:\n  - name: check\n    shell: \"echo ok\"\n"
		staticVarsPB            = "name: deploy-vars\ntargets:\n  nodes: [web1]\nvars:\n  AppDir: /opt/app\nsteps:\n  - name: restart\n    shell: \"cd {{ .AppDir }} && ./run.sh\"\n"
		dynamicVarsPB           = "name: deploy-dynamic\ntargets:\n  nodes: [web1]\nvars:\n  AppDir: /opt/app\nsteps:\n  - name: restart\n    shell: \"echo {{ .UndefinedVar }}\"\n"
		sudoCopyPB              = "name: deploy-sudo-copy\ntargets:\n  nodes: [web1]\nsteps:\n  - name: upload\n    sudo: true\n    copy:\n      src: ./app.conf\n      dest: /etc/app.conf\n"
		inheritedSudoTemplatePB = "name: deploy-sudo-tmpl\ntargets:\n  nodes: [web1]\nsettings:\n  sudo: true\n" +
			"steps:\n  - name: render\n    template:\n      src: ./app.tmpl\n      dest: /etc/app.conf\n"
		hostsTargetPB          = "name: deploy-hosts\ntargets:\n  hosts: [web-host]\nsteps:\n  - name: ping\n    shell: \"uptime\"\n"
		mixedSudoAndTemplatePB = "name: deploy-mixed\ntargets:\n  nodes: [web1]\nvars:\n  AppDir: /opt/app\n" +
			"steps:\n  - name: cmd\n    shell: \"ls {{ .AppDir }}\"\n  - name: upload\n    sudo: true\n    copy:\n      src: ./a.txt\n      dest: /etc/a.txt\n"
	)
	return []playbookWizardCase{
		{name: "干净Playbook_CI直接通过", yaml: cleanPB},
		{name: "静态模板_非交互默认阻断", yaml: staticVarsPB, wantErr: wizard.ErrNonInteractiveBlocked},
		{name: "静态模板_非交互显式ExpandPlaybookVars通过并保留Warning", yaml: staticVarsPB, opts: transform.PlaybookTransformOptions{ExpandPlaybookVars: true}, wantExpandFlag: true, wantWarn: true},
		{
			name:        "静态模板_JSON模式即使Interactive仍阻断",
			yaml:        staticVarsPB,
			interactive: true,
			jsonOut:     true,
			prompter:    &stubPrompter{interactive: true, confirms: []bool{true}},
			wantErr:     wizard.ErrNonInteractiveBlocked,
		},
		{
			name:           "静态模板_TTY确认预展开成功并产出v2Playbook",
			yaml:           staticVarsPB,
			interactive:    true,
			prompter:       &stubPrompter{interactive: true, confirms: []bool{true}},
			wantExpandFlag: true,
			wantWarn:       true,
			wantOutContain: "playbook_template(steps[0].shell)",
		},
		{name: "静态模板_TTY拒绝展开返回ErrCanceled", yaml: staticVarsPB, interactive: true, prompter: &stubPrompter{interactive: true, confirms: []bool{false}}, wantErr: wizard.ErrCanceled},
		{
			name:           "动态未定义模板_TTY同意展开后仍无法静态求值故FailClosed",
			yaml:           dynamicVarsPB,
			interactive:    true,
			prompter:       &stubPrompter{interactive: true, confirms: []bool{true}},
			wantErr:        wizard.ErrNonInteractiveBlocked,
			wantExpandFlag: true,
			wantOutContain: "playbook_template(steps[0].shell)",
		},
		{name: "copy_sudo_CI恒阻断", yaml: sudoCopyPB, wantErr: wizard.ErrNonInteractiveBlocked},
		{
			name:           "copy_sudo_TTY恒阻断并输出精确步骤位置",
			yaml:           sudoCopyPB,
			interactive:    true,
			prompter:       &stubPrompter{interactive: true, confirms: []bool{true}},
			wantErr:        wizard.ErrNonInteractiveBlocked,
			wantOutContain: "playbook_sudo_copy(steps[0].sudo)",
		},
		{
			name:           "template继承settings_sudo_TTY恒阻断",
			yaml:           inheritedSudoTemplatePB,
			interactive:    true,
			prompter:       &stubPrompter{interactive: true, confirms: []bool{true}},
			wantErr:        wizard.ErrNonInteractiveBlocked,
			wantOutContain: "playbook_sudo_copy(steps[0].sudo)",
		},
		{
			name:           "targets_hosts缺config_TTY恒阻断并输出位置",
			yaml:           hostsTargetPB,
			interactive:    true,
			prompter:       &stubPrompter{interactive: true, confirms: []bool{true}},
			wantErr:        wizard.ErrNonInteractiveBlocked,
			wantOutContain: "playbook_hosts_target(targets.hosts)",
		},
		{name: "targets_hosts提供HostToNodeIDs展开通过", yaml: hostsTargetPB, opts: transform.PlaybookTransformOptions{HostToNodeIDs: map[string][]string{"web-host": {"web1"}}}},
		{
			name:           "混合静态模板与copy_sudo_TTY不得展开绕过须恒阻断",
			yaml:           mixedSudoAndTemplatePB,
			interactive:    true,
			prompter:       &stubPrompter{interactive: true, confirms: []bool{true}},
			wantErr:        wizard.ErrNonInteractiveBlocked,
			wantOutContain: "playbook_sudo_copy(steps[1].sudo)",
		},
	}
}

func assertPlaybookWizardCase(t *testing.T, loc *i18n.Localizer, tc playbookWizardCase) {
	t.Helper()
	pb := mustDecodePlaybook(t, tc.yaml)
	var out bytes.Buffer
	outcome, err := wizard.ResolvePlaybookPlan(context.Background(), wizard.PlaybookWizardRequest{
		Legacy:      pb,
		BaseOptions: tc.opts,
		Interactive: tc.interactive,
		Prompter:    tc.prompter,
		Out:         &out,
		Localizer:   loc,
		JSONOutput:  tc.jsonOut,
	})
	if tc.wantErr != nil {
		assertPlaybookWizardError(t, tc, err, out.String())
		return
	}
	if err != nil {
		t.Fatalf("期望成功，实际错误: %v", err)
	}
	if outcome.FinalOptions.ExpandPlaybookVars != tc.wantExpandFlag {
		t.Fatalf("ExpandPlaybookVars 不符: got=%v want=%v", outcome.FinalOptions.ExpandPlaybookVars, tc.wantExpandFlag)
	}
	if tc.wantWarn && outcome.Plan.Report.WarningCount() == 0 {
		t.Fatalf("期望保留模板预展开 Warning")
	}
	if !outcome.Plan.Playbook.IsSome() {
		t.Fatalf("成功时应产出合法 v2 Playbook AST")
	}
	if _, encErr := outcome.Plan.EncodePlaybookYAML(); encErr != nil {
		t.Fatalf("EncodePlaybookYAML 失败: %v", encErr)
	}
}

func assertPlaybookWizardError(t *testing.T, tc playbookWizardCase, err error, outText string) {
	t.Helper()
	if !errors.Is(err, tc.wantErr) {
		t.Fatalf("期望错误 %v，实际 %v", tc.wantErr, err)
	}
	if errors.Is(tc.wantErr, wizard.ErrNonInteractiveBlocked) && !errors.Is(err, transform.ErrTransformFailed) {
		t.Fatalf("阻断错误应同时包装 transform.ErrTransformFailed: %v", err)
	}
	if tc.wantOutContain != "" && !strings.Contains(outText, tc.wantOutContain) {
		t.Fatalf("输出缺少精确步骤指引 %q，实际:\n%s", tc.wantOutContain, outText)
	}
}

func TestResolvePlaybookPlanNonInteractiveAndTTYMatrix(t *testing.T) {
	enLoc, zhLoc := mustLocalizers(t)
	for i, tc := range playbookWizardCases() {
		loc := enLoc
		if i%2 == 1 {
			loc = zhLoc
		}
		t.Run(tc.name, func(t *testing.T) {
			assertPlaybookWizardCase(t, loc, tc)
		})
	}
}

func TestResolvePlaybookPlanContextGuards(t *testing.T) {
	pb := mustDecodePlaybook(t, "name: p\ntargets:\n  nodes: [web1]\nsteps:\n  - name: s\n    shell: \"echo ok\"\n")
	var nilCtx context.Context
	if _, err := wizard.ResolvePlaybookPlan(nilCtx, wizard.PlaybookWizardRequest{Legacy: pb}); err == nil {
		t.Fatal("nil ctx 必须失败")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := wizard.ResolvePlaybookPlan(ctx, wizard.PlaybookWizardRequest{Legacy: pb}); !errors.Is(err, context.Canceled) {
		t.Fatalf("已取消 ctx 必须返回 context.Canceled: %v", err)
	}
}
