package transform_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	jsonv2 "encoding/json/v2"

	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/internal/migrate/legacyschema"
	"github.com/wentf9/xops-cli/internal/migrate/transform"
	"go.yaml.in/yaml/v3"
)

// decodeV2PlaybookYAML 严格镜像 internal/entry/cli/cmdops.DecodePlaybookDocument（YAML -> JSON -> playbook.Playbook）。
func decodeV2PlaybookYAML(t *testing.T, raw []byte) playbook.Playbook {
	t.Helper()
	var generic any
	if err := yaml.Unmarshal(raw, &generic); err != nil {
		t.Fatalf("YAML 解码失败: %v\nYAML:\n%s", err, raw)
	}
	jsonBytes, err := jsonv2.Marshal(generic, jsonv2.Deterministic(true))
	if err != nil {
		t.Fatalf("JSON 桥接编码失败: %v", err)
	}
	var pb playbook.Playbook
	if err := jsonv2.Unmarshal(jsonBytes, &pb); err != nil {
		t.Fatalf("v2 playbook.Playbook 解码校验失败: %v\nJSON:\n%s\nYAML:\n%s", err, jsonBytes, raw)
	}
	if !pb.IsValid() || pb.Version() != playbook.VersionV2 {
		t.Fatalf("解码产出的 Playbook 无效或非 v2: valid=%v ver=%d", pb.IsValid(), pb.Version())
	}
	return pb
}

func TestTransformPlaybookFullRoundTripWithConfigContext(t *testing.T) {
	// 先转换一份配置，拿到真实的 HostToNodeIDs / NodeIDRemaps / TagRemaps。
	cfgLegacy, err := legacyschema.DecodeLegacyConfigYAML([]byte(`
schema_version: 2
hosts:
  web_host:
    alias: [web-alias]
    address: 192.168.10.20
identities:
  ops: { user: ops, auth_type: agent }
nodes:
  "旧节点":
    host_ref: web_host
    identity_ref: ops
    tags: ["线上/服务"]
`))
	if err != nil {
		t.Fatalf("DecodeLegacyConfigYAML 失败: %v", err)
	}
	cfgPlan, err := transform.TransformConfig(context.Background(), cfgLegacy, transform.ConfigTransformOptions{
		AcceptIDRemap: true,
	})
	if err != nil || cfgPlan.Report.HasBlocking() {
		t.Fatalf("TransformConfig 失败: err=%v findings=%+v", err, cfgPlan.Report.Findings)
	}

	const pbYAML = `
name: "Deploy App v2"
description: "rolling upgrade"
targets:
  hosts: ["web_host", "web-alias", "192.168.10.20"]
  nodes: ["旧节点"]
  tags: ["线上/服务"]
vars:
  env: prod
  app_port: "8080"
settings:
  concurrency: 4
  sudo: true
  on_error: abort_all
  timeout: 2m
  execution:
    interpreter: bash
    launch_dialect: posix
    login: true
steps:
  - name: "Check Health"
    shell: "systemctl status app"
    ignore_error: true
    retries: 2
    retry_delay: 3s
  - name: "Check Health"
    script: "scripts/deploy.sh"
    args: ["--env", "prod"]
    sudo: false
  - name: "Copy Static"
    copy:
      src: "files/app.conf"
      dest: "/etc/app/app.conf"
      mode: "0644"
    sudo: false
  - name: "Render Config"
    template:
      src: "templates/app.tmpl"
      dest: "/etc/app/rendered.conf"
      mode: "0640"
    sudo: false
  - name: "Ensure Running"
    ensure:
      check: "pgrep app"
      action: "systemctl start app"
    retries: 3
extra_unknown_pb_field: "kept-as-warning"
`
	legacyPB, err := legacyschema.DecodeLegacyPlaybookYAML([]byte(pbYAML))
	if err != nil {
		t.Fatalf("DecodeLegacyPlaybookYAML 失败: %v", err)
	}

	plan, err := transform.TransformPlaybook(legacyPB, transform.PlaybookTransformOptions{
		SourceName:    "playbooks/deploy.yaml",
		HostToNodeIDs: cfgPlan.HostToNodeIDs,
		NodeIDRemaps:  cfgPlan.NodeIDRemaps,
		TagRemaps:     cfgPlan.TagRemaps,
	})
	if err != nil {
		t.Fatalf("TransformPlaybook 失败: %v", err)
	}
	if plan.Report.HasBlocking() {
		t.Fatalf("合法 Playbook 不应阻断: %+v", plan.Report.Findings)
	}
	if plan.Report.WarningCount() != 1 {
		t.Fatalf("未知字段应产出 1 条 Warning，实得 %+v", plan.Report.Findings)
	}
	assertReportBilingual(t, plan.Report)

	rawYAML, err := plan.EncodePlaybookYAML()
	if err != nil {
		t.Fatalf("EncodePlaybookYAML 失败: %v", err)
	}
	pb := decodeV2PlaybookYAML(t, rawYAML)
	assertPlaybookFullRoundTripAST(t, pb)
}

func assertPlaybookFullRoundTripAST(t *testing.T, pb playbook.Playbook) {
	t.Helper()
	if pb.OnError() != playbook.OnErrorAbort {
		t.Fatalf("abort_all 应映射为 OnErrorAbort: got=%v", pb.OnError())
	}
	if len(pb.Target().Nodes()) != 1 || len(pb.Target().Tags()) != 1 {
		t.Fatalf("目标展开去重异常: nodes=%v tags=%v", pb.Target().Nodes(), pb.Target().Tags())
	}
	steps := pb.Steps().Slice()
	if len(steps) != 5 {
		t.Fatalf("步骤数异常: got=%d", len(steps))
	}
	if steps[0].ID() == steps[1].ID() {
		t.Fatalf("同名步骤必须分配互异 StepID: %q", steps[0].ID())
	}
	if onErr, ok := steps[0].OnError().Get(); !ok || onErr != playbook.OnErrorContinue {
		t.Fatalf("ignore_error 应映射为 step on_error: continue")
	}
	if steps[0].Retries() != 2 {
		t.Fatalf("普通步骤 retries 映射异常: got=%d", steps[0].Retries())
	}
	ensureAct, okEnsure := steps[4].Action().(*playbook.StepEnsure)
	if !okEnsure || ensureAct.MaxRetries() != 3 || steps[4].Retries() != 0 {
		t.Fatalf("ensure 步骤重试应写入 MaxRetries 而非 Step.Retries: act=%+v stepRetries=%d", ensureAct, steps[4].Retries())
	}
}

func TestTransformPlaybookHostsContextAndUnmatchedBlocking(t *testing.T) {
	legacyPB, err := legacyschema.DecodeLegacyPlaybookYAML([]byte(`
name: hosts-only
targets:
  hosts: ["missing-host"]
steps:
  - name: ping
    shell: "echo ok"
`))
	if err != nil {
		t.Fatalf("DecodeLegacyPlaybookYAML 失败: %v", err)
	}

	// 1. HostToNodeIDs == nil（未提供 --config）：Blocking KeyMigrateTransformPlaybookHostsNeedCfg。
	planNoCfg, err := transform.TransformPlaybook(legacyPB, transform.PlaybookTransformOptions{})
	if err != nil {
		t.Fatalf("TransformPlaybook 失败: %v", err)
	}
	if !planNoCfg.Report.HasBlockingCategory(transform.IncompatPlaybookHostsTarget) || planNoCfg.Playbook.IsSome() {
		t.Fatalf("缺少配置上下文时 targets.hosts 必须阻断: %+v", planNoCfg.Report.Findings)
	}
	if _, encErr := planNoCfg.EncodePlaybookYAML(); !errors.Is(encErr, transform.ErrTransformFailed) {
		t.Fatalf("含阻断项时 EncodePlaybookYAML 必须 fail-closed: %v", encErr)
	}

	// 2. HostToNodeIDs 非 nil 但未命中主机名：Blocking KeyMigrateTransformPlaybookHostUnmatched。
	planUnmatched, err := transform.TransformPlaybook(legacyPB, transform.PlaybookTransformOptions{
		HostToNodeIDs: map[string][]string{"other-host": {"node1"}},
	})
	if err != nil {
		t.Fatalf("TransformPlaybook 失败: %v", err)
	}
	if !planUnmatched.Report.HasBlockingCategory(transform.IncompatPlaybookHostsTarget) {
		t.Fatalf("未匹配主机必须阻断: %+v", planUnmatched.Report.Findings)
	}
	assertReportBilingual(t, planNoCfg.Report)
	assertReportBilingual(t, planUnmatched.Report)
}

func TestTransformPlaybookStaticTemplateScanAndExpand(t *testing.T) {
	const staticYAML = `
name: static-vars
targets:
  nodes: ["web1"]
vars:
  svc: nginx
  dir: /etc/nginx
  mode: "0644"
steps:
  - name: s1
    shell: "systemctl reload {{ .svc }}"
  - name: s2
    script: "scripts/{{ .svc }}.sh"
    args: ["--dir", "{{ .dir }}"]
  - name: s3
    copy:
      src: "files/{{ .svc }}.conf"
      dest: "{{ .dir }}/nginx.conf"
      mode: "{{ .mode }}"
  - name: s4
    template:
      src: "templates/{{ .svc }}.tmpl"
      dest: "{{ .dir }}/site.conf"
  - name: s5
    ensure:
      check: "test -d {{ .dir }}"
      action: "mkdir -p {{ .dir }}"
`
	staticPB, err := legacyschema.DecodeLegacyPlaybookYAML([]byte(staticYAML))
	if err != nil {
		t.Fatalf("DecodeLegacyPlaybookYAML 失败: %v", err)
	}

	// 默认 ExpandPlaybookVars: false -> 全部 10 处模板字段阻断！
	planBlock, err := transform.TransformPlaybook(staticPB, transform.PlaybookTransformOptions{})
	if err != nil {
		t.Fatalf("TransformPlaybook 失败: %v", err)
	}
	if !planBlock.Report.HasBlockingCategory(transform.IncompatPlaybookTemplate) || planBlock.Report.BlockingCount() != 10 {
		t.Fatalf("默认应拦截 10 处静态模板字段: count=%d findings=%+v", planBlock.Report.BlockingCount(), planBlock.Report.Findings)
	}

	// 显式开启 ExpandPlaybookVars: true -> 静态 {{ .var }} 全部展开，降为 Warning，且通过 v2 往返！
	planExp, err := transform.TransformPlaybook(staticPB, transform.PlaybookTransformOptions{
		ExpandPlaybookVars: true,
	})
	if err != nil || planExp.Report.HasBlocking() || planExp.Report.WarningCount() != 10 {
		t.Fatalf("纯静态变量展开应 0 阻断且 10 告警: err=%v findings=%+v", err, planExp.Report.Findings)
	}
	raw, err := planExp.EncodePlaybookYAML()
	if err != nil {
		t.Fatalf("EncodePlaybookYAML 失败: %v", err)
	}
	pb := decodeV2PlaybookYAML(t, raw)
	if sh, ok := pb.Steps().Slice()[0].Action().(*playbook.StepShell); !ok || sh.Command() != "systemctl reload nginx" {
		t.Fatalf("shell 静态变量未正确展开: %+v", sh)
	}

	assertDynamicTemplatesAlwaysBlock(t)
}

func assertDynamicTemplatesAlwaysBlock(t *testing.T) {
	t.Helper()
	// 无法静态求值的模板表达式（管道、函数、未定义变量、未闭合、嵌套属性）即使 ExpandPlaybookVars: true 仍必须 Blocking！
	for _, tc := range []struct {
		name string
		cmd  string
	}{
		{"pipeline", `echo {{ .svc | upper }}`},
		{"func", `echo {{ env "HOME" }}`},
		{"undefined", `echo {{ .missing }}`},
		{"unclosed", `echo {{ .svc`},
		{"nested", `echo {{ .a.b }}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pbRaw := "name: bad\ntargets:\n  nodes: [web1]\nvars:\n  svc: ok\nsteps:\n  - name: s\n    shell: '" + tc.cmd + "'\n"
			dynPB, pErr := legacyschema.DecodeLegacyPlaybookYAML([]byte(pbRaw))
			if pErr != nil {
				t.Fatalf("DecodeLegacyPlaybookYAML 失败: %v", pErr)
			}
			planDyn, tErr := transform.TransformPlaybook(dynPB, transform.PlaybookTransformOptions{ExpandPlaybookVars: true})
			if tErr != nil {
				t.Fatalf("TransformPlaybook 失败: %v", tErr)
			}
			if !planDyn.Report.HasBlockingCategory(transform.IncompatPlaybookTemplate) {
				t.Fatalf("动态表达式 %q 即使 ExpandPlaybookVars=true 仍必须 Blocking: %+v", tc.cmd, planDyn.Report.Findings)
			}
		})
	}
}

func TestTransformPlaybookSudoCopyAndTemplateBlocked(t *testing.T) {
	// 1. 显式 step.sudo: true 的 copy 与继承 settings.sudo: true 的 template 均必须 Blocking！
	const sudoYAML = `
name: sudo-transfer
targets:
  nodes: ["web1"]
settings:
  sudo: true
steps:
  - name: cp-explicit
    copy: { src: "a.txt", dest: "/etc/a.txt" }
    sudo: true
  - name: tmpl-inherited
    template: { src: "b.tmpl", dest: "/etc/b.conf" }
`
	legacyPB, err := legacyschema.DecodeLegacyPlaybookYAML([]byte(sudoYAML))
	if err != nil {
		t.Fatalf("DecodeLegacyPlaybookYAML 失败: %v", err)
	}
	plan, err := transform.TransformPlaybook(legacyPB, transform.PlaybookTransformOptions{
		ExpandPlaybookVars: true,
	})
	if err != nil {
		t.Fatalf("TransformPlaybook 失败: %v", err)
	}
	if !plan.Report.HasBlockingCategory(transform.IncompatPlaybookSudoCopy) || plan.Report.BlockingCount() != 2 {
		t.Fatalf("copy/template 显式与继承 sudo 均必须阻断: count=%d findings=%+v", plan.Report.BlockingCount(), plan.Report.Findings)
	}
	if _, encErr := plan.EncodePlaybookYAML(); !errors.Is(encErr, transform.ErrTransformFailed) {
		t.Fatalf("含 sudo copy/template 时 EncodePlaybookYAML 必须 fail-closed: %v", encErr)
	}
	assertReportBilingual(t, plan.Report)
	assertPlaybookSourceNameAndOnError(t)
}

func assertPlaybookSourceNameAndOnError(t *testing.T) {
	t.Helper()
	// 名称为空时从 SourceName 派生确定性 PlaybookID，on_error 映射 stop/continue。
	for _, tc := range []struct {
		raw  string
		want playbook.OnErrorPolicy
	}{
		{"stop", playbook.OnErrorFailFast},
		{"continue", playbook.OnErrorContinue},
	} {
		rawPB := "targets:\n  tags: [prod]\nsettings:\n  on_error: " + tc.raw + "\nsteps:\n  - name: run\n    shell: echo 1\n"
		lp, dErr := legacyschema.DecodeLegacyPlaybookYAML([]byte(rawPB))
		if dErr != nil {
			t.Fatalf("DecodeLegacyPlaybookYAML 失败: %v", dErr)
		}
		res, tErr := transform.TransformPlaybook(lp, transform.PlaybookTransformOptions{
			SourceName: "/opt/ops/部署脚本.yaml",
		})
		if tErr != nil || res.Report.HasBlocking() {
			t.Fatalf("转换失败: err=%v findings=%+v", tErr, res.Report.Findings)
		}
		enc, eErr := res.EncodePlaybookYAML()
		if eErr != nil {
			t.Fatalf("EncodePlaybookYAML 失败: %v", eErr)
		}
		pb := decodeV2PlaybookYAML(t, enc)
		if pb.OnError() != tc.want || !slices.Equal(res.Report.BlockingCategories(), nil) {
			t.Fatalf("on_error(%s) 映射异常: got=%v", tc.raw, pb.OnError())
		}
	}
}
