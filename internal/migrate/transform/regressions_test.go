package transform_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/internal/host/store/yamlcodec"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/migrate/legacyschema"
	"github.com/wentf9/xops-cli/internal/migrate/transform"
)

func mustDecodeLegacyCfg(t *testing.T, raw string) legacyschema.LegacyConfig {
	t.Helper()
	cfg, err := legacyschema.DecodeLegacyConfigYAML([]byte(raw))
	if err != nil {
		t.Fatalf("DecodeLegacyConfigYAML 失败: %v", err)
	}
	return cfg
}

func TestRegressionKeyboardInteractiveLoginPasswordAndInvalidRules(t *testing.T) {
	// P0-1: 独立 keyboard-interactive 携带 login_password_ref 时保留为纯 keyboard_interactive（不放宽成 composite），
	// 且未命名 login_password 规则自动补全合法规则名并投影为 secret_ref，纳入 SecretMigrations。
	cfgOK := mustDecodeLegacyCfg(t, `
schema_version: 2
credential:
  default_store: local
  stores:
    local: { type: system }
hosts:
  h1: { address: 10.10.0.1 }
identities:
  ki_login:
    user: ops
    auth_type: keyboard-interactive
    login_password_ref: { store_id: local, item_id: ki_pw }
    keyboard_interactive:
      rules:
        - prompt_pattern: '(?i)password:'
          source: login_password
nodes:
  n1: { host_ref: h1, identity_ref: ki_login }
`)
	planOK, err := transform.TransformConfig(context.Background(), cfgOK, transform.ConfigTransformOptions{})
	if err != nil || planOK.Report.HasBlocking() {
		t.Fatalf("合法 keyboard-interactive + login_password_ref 不应阻断: err=%v findings=%+v", err, planOK.Report.Findings)
	}
	doc, _ := mustDecodeV2Config(t, planOK)
	auth := doc.Inventory.Identities["ki_login"].Auth
	if auth.Kind != "keyboard_interactive" || len(auth.Rules) != 1 || auth.Rules[0].Kind != "secret_ref" ||
		auth.Rules[0].Name == "" || auth.Rules[0].SecretRef == nil || auth.Rules[0].SecretRef.Item != "ki_pw" {
		t.Fatalf("keyboard-interactive 规则投影异常: %+v", auth)
	}
	if len(planOK.SecretMigrations) != 1 || planOK.SecretMigrations[0].Purpose != transform.SecretPurposeLoginPassword {
		t.Fatalf("login_password_ref 未进入 SecretMigrations: %+v", planOK.SecretMigrations)
	}

	// P0-1 + P1-6: 缺 login_password_ref、secret 缺 secret_ref、command 缺 command 及最终有效规则为空均须 Blocking。
	cfgBad := mustDecodeLegacyCfg(t, `
schema_version: 2
hosts:
  h1: { address: 10.10.0.1 }
identities:
  ki_bad:
    user: ops
    auth_type: keyboard-interactive
    keyboard_interactive:
      rules:
        - name: r_login
          prompt_pattern: '(?i)password:'
          source: login_password
        - name: r_secret
          prompt_pattern: '(?i)pin:'
          source: secret
        - name: r_cmd
          prompt_pattern: '(?i)token:'
          source: command
nodes:
  n1: { host_ref: h1, identity_ref: ki_bad }
`)
	planBad, err := transform.TransformConfig(context.Background(), cfgBad, transform.ConfigTransformOptions{})
	if err != nil {
		t.Fatalf("TransformConfig 失败: %v", err)
	}
	if planBad.Report.BlockingCount() != 4 {
		t.Fatalf("期望 4 条 Blocking（3 条缺参规则 + 1 条空规则集），实得 %d: %+v",
			planBad.Report.BlockingCount(), planBad.Report.Findings)
	}
	assertReportBilingual(t, planBad.Report)
}

func TestRegressionGuardrailAuditLogNeverCopied(t *testing.T) {
	cfg := mustDecodeLegacyCfg(t, `
schema_version: 2
guardrail:
  audit_log: ~/xops-legacy-audit.jsonl
  approval_threshold: moderate
hosts:
  h1: { address: 10.10.0.2 }
identities:
  id1: { user: ops, auth_type: agent }
nodes:
  n1: { host_ref: h1, identity_ref: id1 }
`)
	plan, err := transform.TransformConfig(context.Background(), cfg, transform.ConfigTransformOptions{})
	if err != nil || plan.Report.HasBlocking() {
		t.Fatalf("audit_log 忽略应仅发射 Warning 而非 Blocking: err=%v findings=%+v", err, plan.Report.Findings)
	}
	doc, _ := mustDecodeV2Config(t, plan)
	if doc.Policy.Guardrail.AuditLog != "" {
		t.Fatalf("v2 GuardrailConfigDTO.AuditLog 必须为空: %q", doc.Policy.Guardrail.AuditLog)
	}
	rawYAML, err := plan.EncodeConfigYAML()
	if err != nil || strings.Contains(string(rawYAML), "xops-legacy-audit.jsonl") {
		t.Fatalf("写出 YAML 不得包含旧 audit_log: err=%v yaml=%s", err, rawYAML)
	}
	foundWarn := false
	for _, f := range plan.Report.Findings {
		if f.Path == "guardrail.audit_log" && f.Severity == transform.SeverityWarning &&
			f.Category == transform.IncompatIgnoredField && f.Message.ID() == i18n.KeyMigrateTransformIgnoredAuditLog {
			foundWarn = true
		}
	}
	if !foundWarn {
		t.Fatalf("未发射 guardrail.audit_log 忽略告警: %+v", plan.Report.Findings)
	}
	assertReportBilingual(t, plan.Report)
}

func TestRegressionTwoPhaseSecretItemReservation(t *testing.T) {
	// P1-5: 字典序靠前的非法条目 sys/foo:bar 与重入条目 pass_src/shared_pw，
	// 均不得挤占原生同仓已合规条目 sys/foo-bar 与 off_main/shared_pw！
	cfg := mustDecodeLegacyCfg(t, `
schema_version: 2
credential:
  default_store: off_main
  stores:
    sys: { type: system }
    off_main:
      type: encrypted-file
      path: /old/off
      unlock: prompt
    pass_src: { type: pass, prefix: xops }
hosts:
  h1: { address: 10.10.0.3 }
identities:
  a_illegal_sys:
    user: u1
    auth_type: password
    login_password_ref: { store_id: sys, item_id: "foo:bar" }
  a_rehomed_pass:
    user: u2
    auth_type: password
    login_password_ref: { store_id: pass_src, item_id: "shared_pw" }
  z_native_sys:
    user: u3
    auth_type: password
    login_password_ref: { store_id: sys, item_id: "foo-bar" }
  z_native_off:
    user: u4
    auth_type: password
    login_password_ref: { store_id: off_main, item_id: "shared_pw" }
nodes:
  n1: { host_ref: h1, identity_ref: a_illegal_sys }
  n2: { host_ref: h1, identity_ref: a_rehomed_pass }
  n3: { host_ref: h1, identity_ref: z_native_sys }
  n4: { host_ref: h1, identity_ref: z_native_off }
`)
	plan, err := transform.TransformConfig(context.Background(), cfg, transform.ConfigTransformOptions{
		TargetOfflineVaultDir:    "/v2/vault",
		RehomeLegacyStoresTarget: "off_main",
		AcceptIDRemap:            true,
	})
	if err != nil || plan.Report.HasBlocking() {
		t.Fatalf("TransformConfig 失败: err=%v findings=%+v", err, plan.Report.Findings)
	}
	doc, _ := mustDecodeV2Config(t, plan)
	if got := doc.Inventory.Identities["z_native_sys"].Auth.PasswordRef.Item; got != "foo-bar" {
		t.Fatalf("原生合规 macOS 同槽位 sys/foo-bar 绝不可被非法兄弟项挤占: got=%q", got)
	}
	if got := doc.Inventory.Identities["a_illegal_sys"].Auth.PasswordRef.Item; got != "foo-bar-2" {
		t.Fatalf("非法兄弟项 sys/foo:bar 应消歧为 foo-bar-2: got=%q", got)
	}
	if got := doc.Inventory.Identities["z_native_off"].Auth.PasswordRef.Item; got != "shared_pw" {
		t.Fatalf("原生同仓 off_main/shared_pw 绝不可被跨仓重入项挤占: got=%q", got)
	}
	if got := doc.Inventory.Identities["a_rehomed_pass"].Auth.PasswordRef.Item; got != "shared_pw-2" {
		t.Fatalf("跨仓重入项 pass_src/shared_pw 应消歧为 shared_pw-2: got=%q", got)
	}
}

func TestRegressionScopedAliasesAmbiguousHostRefAndGuardrailOverrides(t *testing.T) {
	// P1-2 + P1-5 + P2-9:
	//  - 跨 Host 同名旧别名 ("shared") 确定性消歧且通过 HostIndex；
	//  - app 的自引用别名仅剔除自身，不影响 web 的 alias: ["app"] 消歧为 app-2；
	//  - 非法别名 h_bad 的 "ok:name" 不得挤占合法别名 h_good 的 "ok-name"；
	//  - guardrail.nodes 同时重映射被改名的节点 ID 与节点别名！
	cfg := mustDecodeLegacyCfg(t, `
schema_version: 2
hosts:
  app:
    alias: ["app", "shared"]
    address: 10.20.0.1
  web:
    alias: ["app", "shared"]
    address: 10.20.0.2
  a_bad:
    alias: ["ok:name"]
    address: 10.20.0.3
  z_good:
    alias: ["ok-name"]
    address: 10.20.0.4
identities:
  ops: { user: ops, auth_type: agent }
nodes:
  "旧节点":
    alias: ["生产 别名", "dup_alias"]
    host_ref: app
    identity_ref: ops
  n_other:
    alias: ["dup_alias"]
    host_ref: web
    identity_ref: ops
guardrail:
  nodes:
    "生产 别名":
      approval_threshold: dangerous
`)
	planBlock, err := transform.TransformConfig(context.Background(), cfg, transform.ConfigTransformOptions{})
	if err != nil || !planBlock.Report.HasBlockingCategory(transform.IncompatIdentifierRemap) {
		t.Fatalf("跨实体别名消歧默认应触发 Blocking IncompatIdentifierRemap: err=%v findings=%+v", err, planBlock.Report.Findings)
	}
	plan, err := transform.TransformConfig(context.Background(), cfg, transform.ConfigTransformOptions{AcceptIDRemap: true})
	if err != nil || plan.Report.HasBlocking() {
		t.Fatalf("AcceptIDRemap 后不应阻断: err=%v findings=%+v", err, plan.Report.Findings)
	}
	doc, _ := mustDecodeV2Config(t, plan)
	if !slices.Equal(doc.Inventory.Hosts["app"].Aliases, []string{"shared"}) {
		t.Fatalf("app 应剔除自别名并保留 shared: %v", doc.Inventory.Hosts["app"].Aliases)
	}
	if !slices.Equal(doc.Inventory.Hosts["web"].Aliases, []string{"app-2", "shared-2"}) {
		t.Fatalf("web 应独立消歧为 [app-2 shared-2]: %v", doc.Inventory.Hosts["web"].Aliases)
	}
	if !slices.Equal(doc.Inventory.Hosts["z_good"].Aliases, []string{"ok-name"}) ||
		!slices.Equal(doc.Inventory.Hosts["a_bad"].Aliases, []string{"ok-name-2"}) {
		t.Fatalf("两阶段别名预留异常: good=%v bad=%v", doc.Inventory.Hosts["z_good"].Aliases, doc.Inventory.Hosts["a_bad"].Aliases)
	}
	newNodeID := plan.NodeIDRemaps["旧节点"]
	assertGuardrailAliasOverrideMapped(t, doc.Inventory.Nodes[newNodeID].Aliases, doc.Policy.Guardrail.NodeOverrides)
	assertAmbiguousHostRefBlocked(t)
}

func assertGuardrailAliasOverrideMapped(t *testing.T, aliases []string, overrides map[string]yamlcodec.NodeOverrideDTO) {
	t.Helper()
	if len(aliases) == 0 {
		t.Fatalf("旧节点别名缺失")
	}
	for _, a := range aliases {
		if ov, ok := overrides[a]; ok && ov.ApprovalThreshold == "dangerous" {
			return
		}
	}
	t.Fatalf("guardrail.nodes 未重映射节点别名键: aliases=%v overrides=%+v", aliases, overrides)
}

func assertAmbiguousHostRefBlocked(t *testing.T) {
	t.Helper()
	// node.host_ref 命中多 Host 共享旧别名时必须发射 Blocking KeyMigrateTransformAmbiguousRef！
	cfgAmb := mustDecodeLegacyCfg(t, `
schema_version: 2
hosts:
  h1: { alias: ["shared"], address: 10.20.0.1 }
  h2: { alias: ["shared"], address: 10.20.0.2 }
identities:
  ops: { user: ops, auth_type: agent }
nodes:
  n_amb: { host_ref: shared, identity_ref: ops }
guardrail:
  nodes:
    n_amb: { approval_threshold: safe }
`)
	planAmb, err := transform.TransformConfig(context.Background(), cfgAmb, transform.ConfigTransformOptions{AcceptIDRemap: true})
	if err != nil {
		t.Fatalf("TransformConfig 失败: %v", err)
	}
	hasAmb := slices.ContainsFunc(planAmb.Report.Findings, func(f transform.Finding) bool {
		return f.Severity == transform.SeverityBlocking && f.Category == transform.IncompatInvalidReference &&
			f.Message.ID() == i18n.KeyMigrateTransformAmbiguousRef
	})
	if !hasAmb {
		t.Fatalf("歧义 node.host_ref 必须发射 Blocking KeyMigrateTransformAmbiguousRef: %+v", planAmb.Report.Findings)
	}
	assertReportBilingual(t, planAmb.Report)
}

func TestRegressionPathAnchoringSandboxAndCombinedStores(t *testing.T) {
	// P1-3 + P2-9:
	//  - SourcePathResolver 锚定相对 key_path 与 mcp.token_file，跳过 ~/、绝对路径、none 与 % 模板；
	//  - TargetDir 规范化相对 mcp.state_dir；
	//  - 同时组合 RehomeLegacyStoresTarget 与 KeepHelpersAsV2（pass 入库，helper 保留为 external_helper）！
	cfg := mustDecodeLegacyCfg(t, `
schema_version: 2
credential:
  default_store: pass_main
  stores:
    off_main: { type: encrypted-file, path: /old/off, unlock: key-file, key_file: /old/credentials.key }
    pass_main: { type: pass, prefix: xops }
    helper_v1: { type: helper, command: /usr/local/bin/xops-helper }
hosts:
  h1: { address: 10.30.0.1 }
identities:
  k_rel: { user: u1, auth_type: key, key_path: keys/id_ed25519 }
  k_tilde: { user: u2, auth_type: key, key_path: ~/.ssh/id_ed25519 }
  k_abs: { user: u3, auth_type: key, key_path: /etc/ssh/id_ed25519 }
  pw_pass: { user: u4, auth_type: password, login_password_ref: { store_id: pass_main, item_id: p1 } }
  pw_helper: { user: u5, auth_type: password, login_password_ref: { store_id: helper_v1, item_id: h1 } }
nodes:
  n1: { host_ref: h1, identity_ref: k_rel }
  n2: { host_ref: h1, identity_ref: k_tilde }
  n3: { host_ref: h1, identity_ref: k_abs }
  n4: { host_ref: h1, identity_ref: pw_pass }
  n5: { host_ref: h1, identity_ref: pw_helper }
mcp:
  transport: http
  listen: 127.0.0.1:8088
  token_file: tokens/mcp.token
  state_dir: mcp-transfers
`)
	plan, err := transform.TransformConfig(context.Background(), cfg, transform.ConfigTransformOptions{
		TargetDir:                "/v2/state",
		TargetOfflineVaultDir:    "/v2/state/vault",
		TargetVaultKeyPath:       "/v2/state/vault.key",
		RehomeLegacyStoresTarget: "off_main",
		KeepHelpersAsV2:          true,
		SourcePathResolver: func(raw string) (string, error) {
			return "/legacy/src/" + raw, nil
		},
	})
	if err != nil || plan.Report.HasBlocking() {
		t.Fatalf("组合存储策略与路径锚定不应阻断: err=%v findings=%+v", err, plan.Report.Findings)
	}
	doc, _ := mustDecodeV2Config(t, plan)
	if got := doc.Inventory.Identities["k_rel"].Auth.KeyPaths[0]; got != "/legacy/src/keys/id_ed25519" {
		t.Fatalf("相对 key_path 未锚定: got=%q", got)
	}
	if got := doc.Inventory.Identities["k_tilde"].Auth.KeyPaths[0]; got != "~/.ssh/id_ed25519" {
		t.Fatalf("波浪号 key_path 不应被改写: got=%q", got)
	}
	if got := doc.Inventory.Identities["k_abs"].Auth.KeyPaths[0]; got != "/etc/ssh/id_ed25519" {
		t.Fatalf("绝对 key_path 不应被改写: got=%q", got)
	}
	if doc.MCP.TransferRoot != "/v2/state/mcp-transfers" || doc.MCP.Auth.TokenFile != "/legacy/src/tokens/mcp.token" {
		t.Fatalf("MCP 路径锚定/规范化异常: %+v", doc.MCP)
	}
	if doc.Vault.Stores["helper_v1"].Kind != "external_helper" || doc.Inventory.Identities["pw_pass"].Auth.PasswordRef.Store != "off_main" ||
		doc.Inventory.Identities["pw_helper"].Auth.PasswordRef.Store != "helper_v1" {
		t.Fatalf("Rehome + KeepHelpersAsV2 组合结果异常: vault=%+v pass=%+v helper=%+v",
			doc.Vault.Stores, doc.Inventory.Identities["pw_pass"].Auth.PasswordRef, doc.Inventory.Identities["pw_helper"].Auth.PasswordRef)
	}

	// 验证 none 与含 '%' 模板的 key_path 绝不触发 SourcePathResolver 改写。
	cfgSkip := mustDecodeLegacyCfg(t, `
schema_version: 2
hosts: { h1: { address: 10.30.0.1 } }
identities:
  k_none: { user: u1, auth_type: key, key_path: none }
  k_tpl: { user: u2, auth_type: key, key_path: "keys/%r_%h" }
nodes:
  n1: { host_ref: h1, identity_ref: k_none }
  n2: { host_ref: h1, identity_ref: k_tpl }
`)
	resolverCalled := false
	planSkip, err := transform.TransformConfig(context.Background(), cfgSkip, transform.ConfigTransformOptions{
		SourcePathResolver: func(raw string) (string, error) {
			resolverCalled = true
			return "/should-not-run/" + raw, nil
		},
	})
	if err != nil || resolverCalled ||
		planSkip.Document.Inventory.Identities["k_none"].Auth.KeyPaths[0] != "none" ||
		planSkip.Document.Inventory.Identities["k_tpl"].Auth.KeyPaths[0] != "keys/%r_%h" {
		t.Fatalf("none 与 %% 模板 key_path 不得调用 SourcePathResolver: err=%v called=%v idents=%+v",
			err, resolverCalled, planSkip.Document.Inventory.Identities)
	}

	// MCP 沙箱互斥阻断（state_dir: "." 包含 TargetDir 内的 vault.key）与 SourcePathResolver 报错 fail-closed。
	cfgSandbox := mustDecodeLegacyCfg(t, `
schema_version: 2
credential:
  stores:
    off: { type: encrypted-file, path: creds, unlock: key-file, key_file: credentials.key }
hosts: { h1: { address: 10.30.0.2 } }
identities: { k1: { user: ops, auth_type: key, key_path: bad/rel_key } }
nodes: { n1: { host_ref: h1, identity_ref: k1 } }
mcp:
  transport: http
  listen: 127.0.0.1:8088
  state_dir: "."
`)
	planSB, err := transform.TransformConfig(context.Background(), cfgSandbox, transform.ConfigTransformOptions{
		TargetDir:          "/v2/state",
		TargetVaultKeyPath: "vault.key",
		SourcePathResolver: func(string) (string, error) { return "", errors.New("boom") },
	})
	if err != nil {
		t.Fatalf("TransformConfig 失败: %v", err)
	}
	if planSB.Report.BlockingCount() != 2 {
		t.Fatalf("期望 2 条 Blocking（MCP 沙箱冲突 + key_path 解析失败），实得 %d: %+v",
			planSB.Report.BlockingCount(), planSB.Report.Findings)
	}
	assertReportBilingual(t, planSB.Report)
}

func TestRegressionPlaybookScriptLaunchProfileAndDefaultRetryDelay(t *testing.T) {
	// P2-6 & P2-9:
	//  - retries > 0 且省略 retry_delay -> 显式保留旧版默认 1s 退避；
	//  - script 步骤仅配 launch_dialect（无 interpreter）不静默丢弃，按方言投影有效 LaunchProfile。
	pbOK, err := legacyschema.DecodeLegacyPlaybookYAML([]byte(`
name: script-and-retry
targets:
  nodes: ["web1"]
steps:
  - name: retry-default-delay
    shell: "echo retry"
    retries: 2
  - name: script-posix-dialect
    script: "scripts/run.sh"
    execution:
      launch_dialect: posix
  - name: script-fish-login
    script: "scripts/run.fish"
    execution:
      launch_dialect: fish
      login: true
`))
	if err != nil {
		t.Fatalf("DecodeLegacyPlaybookYAML 失败: %v", err)
	}
	planOK, err := transform.TransformPlaybook(pbOK, transform.PlaybookTransformOptions{})
	if err != nil || planOK.Report.HasBlocking() {
		t.Fatalf("TransformPlaybook 失败: err=%v findings=%+v", err, planOK.Report.Findings)
	}
	raw, err := planOK.EncodePlaybookYAML()
	if err != nil {
		t.Fatalf("EncodePlaybookYAML 失败: %v", err)
	}
	ast := decodeV2PlaybookYAML(t, raw)
	steps := ast.Steps().Slice()
	if d, ok := steps[0].RetryDelay().Get(); !ok || d.Std() != time.Second {
		t.Fatalf("retries>0 省略 retry_delay 应显式保留 1s 默认退避: ok=%v d=%v", ok, d)
	}
	s1 := steps[1].Action().(*playbook.StepScript)
	if prof, ok := s1.Profile().Get(); !ok || prof.Dialect() != execution.DialectPOSIX || prof.Interpreter() != execution.InterpreterSH {
		t.Fatalf("script 仅配 launch_dialect=posix 应投影 posix/sh: ok=%v prof=%+v", ok, prof)
	}
	s2 := steps[2].Action().(*playbook.StepScript)
	if prof, ok := s2.Profile().Get(); !ok || prof.Dialect() != execution.DialectFish ||
		prof.Interpreter() != execution.InterpreterFish || prof.LoginMode() != execution.LoginModeLogin {
		t.Fatalf("script 仅配 launch_dialect=fish + login=true 投影异常: ok=%v prof=%+v", ok, prof)
	}

	// script 步骤仅配 login: true（无 interpreter 与 launch_dialect）绝不可静默丢弃，必须显式告警/阻断。
	pbLoginOnly, err := legacyschema.DecodeLegacyPlaybookYAML([]byte(`
name: script-login-only
targets:
  nodes: ["web1"]
steps:
  - name: s_login
    script: "scripts/run.sh"
    execution:
      login: true
`))
	if err != nil {
		t.Fatalf("DecodeLegacyPlaybookYAML 失败: %v", err)
	}
	planLogin, err := transform.TransformPlaybook(pbLoginOnly, transform.PlaybookTransformOptions{})
	if err != nil || !planLogin.Report.HasBlocking() {
		t.Fatalf("script 仅配 login=true 无解释器时不得静默丢弃，必须阻断: err=%v findings=%+v", err, planLogin.Report.Findings)
	}
	assertReportBilingual(t, planLogin.Report)
}

func TestRegressionLegacyUserHostPortProxyJumpAndPlanValidation(t *testing.T) {
	// 1. 复现真实旧配置：默认 user@host:port 节点 ID（root@10.0.0.2:22）被 proxy_jump / ssh_options.proxy_jump 引用，
	//    必须整体级联重映射为 root-10.0.0.2-22，且完整通过 yamlcodec.DecodeConfigDocumentYAML 与 ValidateProxyDAG！
	cfgReal := mustDecodeLegacyCfg(t, `
schema_version: 2
credential:
  default_store: file
  stores:
    file: { type: encrypted-file, path: credentials, unlock: key-file, key_file: credentials.key }
hosts:
  "10.0.0.2:22": { address: 10.0.0.2, port: 22 }
  "10.0.99.2:22": { address: 10.0.99.2, port: 22 }
  "custom_gw": { address: 10.0.0.8, port: 22, alias: ["gw_host"] }
identities:
  "root@10.0.0.2":
    user: root
    auth_type: password
    login_password_ref: { store_id: file, item_id: pw_jump }
  "node:root@10.0.99.2:22:identity":
    user: root
    auth_type: key
    key_path: ~/.ssh/id_ed25519
nodes:
  "root@10.0.0.2:22":
    alias: ["pve", "2"]
    host_ref: "10.0.0.2:22"
    identity_ref: "root@10.0.0.2"
    sudo_mode: auto
  "pve_gw":
    host_ref: "custom_gw"
    identity_ref: "root@10.0.0.2"
  "root@10.0.99.2:22":
    host_ref: "10.0.99.2:22"
    identity_ref: "node:root@10.0.99.2:22:identity"
    proxy_jump: "root@10.0.0.2:22"
    sudo_mode: auto
    ssh_options:
      proxy_jump: "root@10.0.0.2:22"
  "via_endpoint":
    host_ref: "10.0.99.2:22"
    identity_ref: "node:root@10.0.99.2:22:identity"
    proxy_jump: "root@10.0.0.8:22"
ssh_options:
  proxy_jump: "root@10.0.0.2:22"
`)
	planOK, err := transform.TransformConfig(context.Background(), cfgReal, transform.ConfigTransformOptions{
		TargetOfflineVaultDir: "vault",
		TargetVaultKeyPath:    "vault.key",
		AcceptIDRemap:         true,
	})
	if err != nil || planOK.Report.HasBlocking() {
		t.Fatalf("合法 user@host:port 与端点 proxy_jump 应 0 阻断: err=%v findings=%+v", err, planOK.Report.Findings)
	}
	doc, _ := mustDecodeV2Config(t, planOK)
	targetNode := doc.Inventory.Nodes["root-10.0.99.2-22"]
	if targetNode.Proxy == nil || !slices.Equal(targetNode.Proxy.Hops, []string{"root-10.0.0.2-22"}) {
		t.Fatalf("root-10.0.99.2-22 proxy.hops 未重映射至 root-10.0.0.2-22: %+v", targetNode.Proxy)
	}
	if targetNode.Options == nil || targetNode.Options.Proxy == nil || !slices.Equal(targetNode.Options.Proxy.Hops, []string{"root-10.0.0.2-22"}) {
		t.Fatalf("节点 ssh_options.proxy_jump 未重映射至 root-10.0.0.2-22: %+v", targetNode.Options)
	}
	if doc.Options == nil || doc.Options.Proxy == nil || !slices.Equal(doc.Options.Proxy.Hops, []string{"root-10.0.0.2-22"}) {
		t.Fatalf("全局 ssh_options.proxy_jump 未重映射至 root-10.0.0.2-22: %+v", doc.Options)
	}
	if epNode := doc.Inventory.Nodes["via_endpoint"]; epNode.Proxy == nil || !slices.Equal(epNode.Proxy.Hops, []string{"pve_gw"}) {
		t.Fatalf("端点回退 proxy_jump 应映射至 pve_gw: %+v", epNode.Proxy)
	}
	assertReportBilingual(t, planOK.Report)

	// 2. 规划期即拦截悬空跳板、ProxyJump 环路（即便同时存在未决 pass 存储）、歧义别名与非法 protected_paths Glob！
	assertPlanBlocksInvalidProxyAndGlob(t)
}

func assertPlanBlocksInvalidProxyAndGlob(t *testing.T) {
	t.Helper()
	cases := []struct {
		name      string
		yaml      string
		wantPath  string
		wantMsgID domi18n.MessageID
	}{
		{
			name: "dangling_proxy_jump",
			yaml: `
schema_version: 2
hosts: { h1: { address: 10.0.0.1 } }
identities: { id1: { user: root, auth_type: agent } }
nodes: { n1: { host_ref: h1, identity_ref: id1, proxy_jump: 10.9.9.9 } }
`,
			wantPath:  "nodes.n1.proxy_jump",
			wantMsgID: i18n.KeyMigrateTransformInvalidRef,
		},
		{
			name: "dangling_ssh_options_proxy_jump",
			yaml: `
schema_version: 2
hosts: { h1: { address: 10.0.0.1 } }
identities: { id1: { user: root, auth_type: agent } }
nodes: { n1: { host_ref: h1, identity_ref: id1, ssh_options: { proxy_jump: missing_hop } } }
`,
			wantPath:  "nodes.n1.ssh_options.proxy_jump",
			wantMsgID: i18n.KeyMigrateTransformInvalidRef,
		},
		{
			name: "proxy_jump_cycle_even_with_legacy_store",
			yaml: `
schema_version: 2
credential:
  default_store: p1
  stores: { p1: { type: pass, prefix: xops } }
hosts: { h1: { address: 10.0.0.1 } }
identities: { id1: { user: root, auth_type: password, login_password_ref: { store_id: p1, item_id: pw } } }
nodes:
  n1: { host_ref: h1, identity_ref: id1, proxy_jump: n2 }
  n2: { host_ref: h1, identity_ref: id1, proxy_jump: n1 }
`,
			wantPath: "nodes",
		},
		{
			name: "ambiguous_alias_in_proxy_jump",
			yaml: `
schema_version: 2
hosts: { h1: { address: 10.0.0.1 } }
identities: { id1: { user: root, auth_type: agent } }
nodes:
  j1: { host_ref: h1, identity_ref: id1, alias: ["dup"] }
  j2: { host_ref: h1, identity_ref: id1, alias: ["dup"] }
  app: { host_ref: h1, identity_ref: id1, proxy_jump: dup }
`,
			wantPath:  "nodes.app.proxy_jump",
			wantMsgID: i18n.KeyMigrateTransformAmbiguousRef,
		},
		{
			name: "invalid_protected_paths_glob",
			yaml: `
schema_version: 2
guardrail:
  protected_paths: ["/etc/[unclosed"]
hosts: { h1: { address: 10.0.0.1 } }
identities: { id1: { user: root, auth_type: agent } }
nodes: { n1: { host_ref: h1, identity_ref: id1 } }
`,
			wantPath:  "guardrail.protected_paths",
			wantMsgID: i18n.KeyMigrateSchemaInvalidFieldValue,
		},
		{
			name: "dangling_hop_matching_remapped_host_id_not_misbound",
			yaml: `
schema_version: 2
hosts:
  "10.0.0.2:22": { address: 10.0.0.2, port: 22 }
  "10.0.99.2:22": { address: 10.0.99.2, port: 22 }
identities: { id1: { user: root, auth_type: agent } }
nodes:
  "bastion": { host_ref: "10.0.0.2:22", identity_ref: id1 }
  "app": { host_ref: "10.0.99.2:22", identity_ref: id1, proxy_jump: "10.0.0.2-22" }
`,
			wantPath:  "nodes.app.proxy_jump",
			wantMsgID: i18n.KeyMigrateTransformInvalidRef,
		},
		{
			name: "non_canonical_ipv6_ambiguous_endpoint_no_duplicate_invalid_ref",
			yaml: `
schema_version: 2
hosts: { hv6: { address: "2001:db8::1", port: 22 } }
identities:
  u1: { user: root, auth_type: agent }
  u2: { user: ops, auth_type: agent }
nodes:
  n1: { host_ref: hv6, identity_ref: u1 }
  n2: { host_ref: hv6, identity_ref: u2 }
  app: { host_ref: hv6, identity_ref: u1, proxy_jump: "[2001:0db8::1]:22" }
`,
			wantPath:  "nodes.app.proxy_jump",
			wantMsgID: i18n.KeyMigrateTransformAmbiguousRef,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertSinglePlanBlockingCase(t, tc.yaml, tc.wantPath, tc.wantMsgID, tc.name == "non_canonical_ipv6_ambiguous_endpoint_no_duplicate_invalid_ref")
		})
	}
}

func assertSinglePlanBlockingCase(t *testing.T, rawYAML, wantPath string, wantMsgID domi18n.MessageID, wantExactOne bool) {
	t.Helper()
	cfg := mustDecodeLegacyCfg(t, rawYAML)
	plan, err := transform.TransformConfig(context.Background(), cfg, transform.ConfigTransformOptions{AcceptIDRemap: true})
	if err != nil {
		t.Fatalf("TransformConfig 返回意外错误: %v", err)
	}
	matched := slices.ContainsFunc(plan.Report.Findings, func(f transform.Finding) bool {
		return f.Severity == transform.SeverityBlocking &&
			f.Category == transform.IncompatInvalidReference &&
			f.Path == wantPath &&
			(wantMsgID == "" || f.Message.ID() == wantMsgID)
	})
	if !matched {
		t.Fatalf("期望在规划期产生 Blocking(path=%q msg=%q)，实际: %+v", wantPath, wantMsgID, plan.Report.Findings)
	}
	if wantExactOne && plan.Report.BlockingCount() != 1 {
		t.Fatalf("非规范 IPv6 歧义端点不应额外产出重复 invalid_ref: %+v", plan.Report.Findings)
	}
	assertReportBilingual(t, plan.Report)
}
