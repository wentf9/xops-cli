package legacyschema_test

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/internal/migrate/legacyschema"
)

func TestDecodeLegacyPlaybookYAML_FullFeaturesAndRawTemplates(t *testing.T) {
	raw := `
name: deploy-web
description: Legacy deployment playbook
targets:
  tags: [web, prod]
  nodes: [web-1]
  hosts: [192.168.1.10]
settings:
  concurrency: 3
  sudo: false
  on_error: abort_all
  timeout: 600s
  execution:
    interpreter: bash
    launch_dialect: posix
    login: true
vars:
  app_version: "2.0.0"
  app_dir: "/opt/myapp"
  http_port: 8080
steps:
  - name: ensure-dir
    ensure:
      check: "test -d {{ .app_dir }}"
      action: "mkdir -p {{ .app_dir }}"
    sudo: true
  - name: backup-old
    shell: "cp -r {{ .app_dir }} /opt/backups/app"
    sudo: true
    ignore_error: true
  - name: upload-config
    copy:
      src: "./configs/app.conf"
      dest: "{{ .app_dir }}/app.conf"
      mode: "0644"
    sudo: true
  - name: render-service
    template:
      src: "./templates/app.service.tmpl"
      dest: "/etc/systemd/system/app.service"
      mode: 0644
    sudo: false
  - name: run-install
    script: "./scripts/install.sh"
    args: ["--version", "{{ .app_version }}"]
    retries: 3
    retry_delay: 5s
    execution:
      interpreter: zsh
      launch_dialect: posix
`
	pb, err := legacyschema.DecodeLegacyPlaybookYAML([]byte(raw))
	if err != nil {
		t.Fatalf("DecodeLegacyPlaybookYAML 失败: %v", err)
	}
	if pb.HasVersion || pb.Version != 0 || pb.Name != "deploy-web" || pb.HasUnknownFields() {
		t.Fatalf("顶层元数据异常: %+v", pb)
	}
	if !slices.Equal(pb.Targets.Tags, []string{"web", "prod"}) ||
		!slices.Equal(pb.Targets.Nodes, []string{"web-1"}) ||
		!slices.Equal(pb.Targets.Hosts, []string{"192.168.1.10"}) {
		t.Fatalf("targets 异常: %+v", pb.Targets)
	}
	timeout, okTimeout := pb.Settings.Timeout.Get()
	if pb.Settings.Concurrency != 3 || pb.Settings.OnError != legacyschema.PlaybookOnErrorAbortAll ||
		!okTimeout || timeout.Std() != 600*time.Second ||
		pb.Settings.Execution == nil || pb.Settings.Execution.Interpreter != "bash" {
		t.Fatalf("settings 异常: %+v", pb.Settings)
	}
	if pb.Vars["app_version"] != "2.0.0" || pb.Vars["http_port"] != "8080" {
		t.Fatalf("vars 异常: %+v", pb.Vars)
	}
	assertDecodedPlaybookSteps(t, pb.Steps)
}

func assertDecodedPlaybookSteps(t *testing.T, steps []legacyschema.LegacyPlaybookStep) {
	t.Helper()
	if len(steps) != 5 {
		t.Fatalf("steps 数量=%d, 期望 5", len(steps))
	}
	// 必须原样保留 {{ ... }} 模板文本供 transform 静态扫描。
	if steps[0].ActionKind() != legacyschema.StepKindEnsure || steps[0].Ensure.Check != "test -d {{ .app_dir }}" {
		t.Fatalf("step 0 异常: %+v", steps[0])
	}
	if steps[1].ActionKind() != legacyschema.StepKindShell || !steps[1].IgnoreError || steps[1].Shell != "cp -r {{ .app_dir }} /opt/backups/app" {
		t.Fatalf("step 1 异常: %+v", steps[1])
	}
	if steps[2].ActionKind() != legacyschema.StepKindCopy || steps[2].Sudo == nil || !*steps[2].Sudo || steps[2].Copy.Mode != "0644" {
		t.Fatalf("step 2 异常: %+v", steps[2])
	}
	if steps[3].ActionKind() != legacyschema.StepKindTemplate || steps[3].Sudo == nil || *steps[3].Sudo || steps[3].Template.Mode != "0644" {
		t.Fatalf("step 3 异常: %+v", steps[3])
	}
	retryDelay, okDelay := steps[4].RetryDelay.Get()
	if steps[4].ActionKind() != legacyschema.StepKindScript ||
		!slices.Equal(steps[4].Args, []string{"--version", "{{ .app_version }}"}) ||
		steps[4].Retries != 3 || !okDelay || retryDelay.Std() != 5*time.Second {
		t.Fatalf("step 4 异常: %+v", steps[4])
	}
}

func TestDecodeLegacyPlaybookYAML_ExplicitVersionAndOnErrorVariants(t *testing.T) {
	for _, onErr := range []string{"stop", "continue", "abort_all"} {
		raw := "version: 1\nname: p\ntargets:\n  hosts: [h1]\nsettings:\n  on_error: " + onErr + "\nsteps:\n  - name: s1\n    shell: uname -a\n"
		pb, err := legacyschema.DecodeLegacyPlaybookYAML([]byte(raw))
		if err != nil {
			t.Fatalf("on_error=%s 解码失败: %v", onErr, err)
		}
		if !pb.HasVersion || pb.Version != 1 || string(pb.Settings.OnError) != onErr {
			t.Fatalf("解码异常: %+v", pb)
		}
	}
}

func TestDecodeLegacyPlaybookYAML_InvalidAndV2Rejection(t *testing.T) {
	enLoc, zhLoc := mustLoadLocalizers(t)

	badCases := []struct {
		name string
		yaml string
	}{
		{"empty", ""},
		{"already_v2", "version: 2\nname: p\ntargets:\n  nodes: [n1]\nsteps:\n  - name: s\n    shell: id\n"},
		{"version_zero", "version: 0\nname: p\ntargets:\n  nodes: [n1]\nsteps:\n  - name: s\n    shell: id\n"},
		{"missing_targets", "name: p\nsteps:\n  - name: s\n    shell: id\n"},
		{"missing_steps", "name: p\ntargets:\n  tags: [web]\n"},
		{"step_missing_name", "name: p\ntargets:\n  tags: [web]\nsteps:\n  - shell: id\n"},
		{"step_no_action", "name: p\ntargets:\n  tags: [web]\nsteps:\n  - name: noop\n"},
		{"step_two_actions", "name: p\ntargets:\n  tags: [web]\nsteps:\n  - name: dup\n    shell: id\n    script: ./a.sh\n"},
		{"copy_missing_dest", "name: p\ntargets:\n  tags: [web]\nsteps:\n  - name: c\n    copy:\n      src: a\n"},
		{"ensure_missing_action", "name: p\ntargets:\n  tags: [web]\nsteps:\n  - name: e\n    ensure:\n      check: true\n"},
		{"invalid_on_error", "name: p\ntargets:\n  tags: [web]\nsettings:\n  on_error: panic\nsteps:\n  - name: s\n    shell: id\n"},
		{"negative_retries", "name: p\ntargets:\n  tags: [web]\nsteps:\n  - name: s\n    shell: id\n    retries: -1\n"},
		{"negative_retry_delay", "name: p\ntargets:\n  tags: [web]\nsteps:\n  - name: s\n    shell: id\n    retry_delay: -2s\n"},
		{"negative_concurrency", "name: p\ntargets:\n  tags: [web]\nsettings:\n  concurrency: -1\nsteps:\n  - name: s\n    shell: id\n"},
		{"multi_doc", "name: p\ntargets:\n  tags: [web]\nsteps:\n  - name: s\n    shell: id\n---\nname: p2\n"},
		{"yaml_alias", "name: p\ntargets: &t\n  tags: [web]\nsteps:\n  - name: s\n    shell: id\n"},
	}

	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := legacyschema.DecodeLegacyPlaybookYAML([]byte(tc.yaml))
			if !errors.Is(err, legacyschema.ErrInvalidLegacyPlaybook) {
				t.Fatalf("期望 ErrInvalidLegacyPlaybook, 实际 %v", err)
			}
			assertErrorBilingualParity(t, enLoc, zhLoc, err)
		})
	}
}

func TestDecodeLegacyPlaybookYAML_UnknownFieldsRecorded(t *testing.T) {
	raw := `
name: p
legacy_note: keep-me-visible
targets:
  tags: [web]
steps:
  - name: s1
    shell: echo hi
    extra_flag: true
`
	pb, err := legacyschema.DecodeLegacyPlaybookYAML([]byte(raw))
	if err != nil {
		t.Fatalf("带未知字段应记录而非失败: %v", err)
	}
	if !pb.HasUnknownFields() || len(pb.UnknownFields) != 2 {
		t.Fatalf("期望记录 2 个未知字段, 实际 %+v", pb.UnknownFields)
	}
}
