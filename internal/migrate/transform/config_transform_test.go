package transform_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	jsonv2 "encoding/json/v2"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/internal/host/store/yamlcodec"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/migrate/legacyschema"
	"github.com/wentf9/xops-cli/internal/migrate/transform"
)

func mustLocalizers(t *testing.T) (enLoc, zhLoc *i18n.Localizer) {
	t.Helper()
	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog 失败: %v", err)
	}
	return cat.For(domi18n.LocaleEn), cat.For(domi18n.LocaleZh)
}

func assertReportBilingual(t *testing.T, rep transform.MigrationReport) {
	t.Helper()
	enLoc, zhLoc := mustLocalizers(t)
	for i, f := range rep.Findings {
		if !f.Severity.IsValid() || !f.Category.IsValid() || !f.Message.IsValid() {
			t.Fatalf("第 %d 条 Finding 含非法零值: %+v", i, f)
		}
		gotEn := enLoc.Render(f.Message)
		if gotEn != f.Message.Canonical() {
			t.Fatalf("第 %d 条 Finding 英文渲染偏离 Canonical: en=%q canonical=%q (id=%s)",
				i, gotEn, f.Message.Canonical(), f.Message.ID())
		}
		gotZh := zhLoc.Render(f.Message)
		if strings.TrimSpace(gotZh) == "" || strings.Contains(gotZh, "{") || strings.Contains(gotZh, "}") {
			t.Fatalf("第 %d 条 Finding 中文渲染异常: zh=%q (id=%s)", i, gotZh, f.Message.ID())
		}
	}
}

func mustDecodeV2Config(t *testing.T, plan transform.ConfigMigrationPlan) (yamlcodec.ConfigDocument, inventory.Graph) {
	t.Helper()
	raw, err := plan.EncodeConfigYAML()
	if err != nil {
		t.Fatalf("EncodeConfigYAML 失败: %v", err)
	}
	doc, graph, err := yamlcodec.DecodeConfigDocumentYAML(raw)
	if err != nil {
		t.Fatalf("yamlcodec.DecodeConfigDocumentYAML 往返失败: %v\nYAML:\n%s", err, raw)
	}
	if !graph.IsValid() {
		t.Fatalf("解码产出的 inventory.Graph 无效")
	}
	return doc, graph
}

func TestTransformConfigFullRoundTrip(t *testing.T) {
	const legacyYAML = `
schema_version: 2
password_prompt_pattern: '(?i)root password:'
credential:
  default_store: local
  remember_prompted: ask
  stores:
    local:
      type: encrypted-file
      path: /old/.xops/credentials
      unlock: key-file
      key_file: /old/.xops/credentials.key
      unlock_idle_ttl: 15m
      prompt_timeout: 30s
      unlock_timeout: 45s
      cache_ttl: 5m
      non_interactive: true
      read_only: false
    sys:
      type: system
      read_only: true
hosts:
  bastion:
    alias: [jump, gw]
    address: 10.0.0.1
    port: 2222
  web1:
    alias: app-primary
    address: 10.0.1.10
identities:
  ops_key:
    user: ops
    auth_type: key
    key_path: ~/.ssh/id_ed25519
    key_fingerprint: SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU
    passphrase_ref: { store_id: local, item_id: ops_key_pass }
  pw_opt:
    user: deploy
    auth_type: password
  pw_ref:
    user: dbadmin
    auth_type: password
    login_password_ref: { store_id: sys, item_id: db_pass }
  agent_id:
    user: ci
    auth_type: agent
  otp_id:
    user: sec
    auth_type: otp
    otp:
      totp_secret_ref: { store_id: local, item_id: sec_totp }
  kbd_id:
    user: multi
    auth_type: keyboard-interactive
    login_password_ref: { store_id: local, item_id: kbd_login_pw }
    otp:
      command: /usr/local/bin/otp-gen
      args: ["--totp"]
      timeout: 5s
    keyboard_interactive:
      rules:
        - name: login-step
          prompt_pattern: '(?i)password:'
          source: login_password
        - name: static-pin
          prompt_pattern: '(?i)pin:'
          source: secret
          secret_ref: { store_id: local, item_id: user_pin }
        - name: cmd-step
          prompt_pattern: '(?i)challenge:'
          source: command
          command: /usr/local/bin/resp
          timeout: 3s
        - name: otp-step
          prompt_pattern: '(?i)code:'
          source: otp
  auto_id:
    user: auto
    auth_type: auto
    key_path: ~/.ssh/id_rsa
    login_password_ref: { store_id: local, item_id: auto_pass }
nodes:
  bastion_node:
    host_ref: bastion
    identity_ref: ops_key
    sudo_mode: none
    tags: [edge, prod]
  web_sudo:
    host_ref: web1
    identity_ref: pw_opt
    proxy_jump: bastion_node
    sudo_mode: sudo
    privilege_password_ref: { store_id: local, item_id: web_sudo_pw }
    tags: [web, prod]
  web_sudoer:
    host_ref: app-primary
    identity_ref: pw_ref
    sudo_mode: sudoer
  web_su:
    host_ref: web1
    identity_ref: agent_id
    sudo_mode: su
  web_su_custom:
    host_ref: web1
    identity_ref: otp_id
    sudo_mode: su
    password_prompt_pattern: '(?i)custom su:'
  web_root:
    host_ref: web1
    identity_ref: kbd_id
    sudo_mode: root
    password_prompt_pattern: '(?i)ignored-root:'
  web_auto:
    host_ref: web1
    identity_ref: auto_id
    sudo_mode: auto
    password_prompt_pattern: '(?i)ignored-auto:'
execution:
  interpreter: bash
  launch_dialect: posix
  login: true
ssh_options:
  connect_timeout: 10
  server_alive_interval: 30
  server_alive_count_max: 3
  address_family: inet
  tcp_keep_alive: yes
  strict_host_key_checking: accept-new
  hash_known_hosts: yes
  verify_host_key_dns: ask
  forward_agent: no
  local_forward:
    - "127.0.0.1:8080 10.0.1.10:80"
  send_env: [LANG, LC_*]
  set_env: ["FOO=bar"]
  ciphers: [aes256-gcm@openssh.com, chacha20-poly1305@openssh.com]
  preferred_authentications: [publickey, password]
  port: 2222
  user: fallback
  hostname: 10.9.9.9
  proxy_jump: bastion_node
  proxy_command: ssh -W %h:%p legacy
guardrail:
  approval_threshold: critical
  no_elicit_fallback: deny
  audit_log: ~/.xops/audit.jsonl
  protected_paths: ["/etc/**"]
  blocked_patterns: ["*rm -rf*"]
  nodes:
    web_sudo:
      approval_threshold: dangerous
mcp:
  transport: http
  listen: 127.0.0.1:8088
  public_url: https://mcp.example.com
  token_file: ~/.xops/mcp.token
  token_env: XOPS_MCP_TOKEN
  state_dir: ~/.xops/mcp-transfers
  allowed_hosts: ["127.0.0.1:8088"]
  allowed_origins: ["https://mcp.example.com"]
  header_timeout: 10s
  shutdown_timeout: 15s
  max_sessions: 32
  body_timeout: 30s
  stream_idle_timeout: 5m
  tool_timeout: 60s
  session_timeout: 1h
  transfer_start_window: 2m
  transfer_retention: 10m
  transfer_timeout: 5m
  commit_timeout: 30s
  max_requests: 100
  max_file_bytes: 1048576
  max_active_transfers: 4
  max_transfers_per_target: 2
  max_ready_transfers: 8
  max_transfer_records: 100
legacy_extra_unknown: true
`
	legacy, err := legacyschema.DecodeLegacyConfigYAML([]byte(legacyYAML))
	if err != nil {
		t.Fatalf("DecodeLegacyConfigYAML 失败: %v", err)
	}
	plan, err := transform.TransformConfig(context.Background(), legacy, transform.ConfigTransformOptions{
		TargetVaultKeyPath:    "/new/.xops/vault.key",
		TargetOfflineVaultDir: "/new/.xops/vault",
	})
	if err != nil {
		t.Fatalf("TransformConfig 失败: %v", err)
	}
	if plan.Report.HasBlocking() {
		t.Fatalf("合法旧配置不应产生 Blocking: %+v", plan.Report.Findings)
	}
	assertReportBilingual(t, plan.Report)

	doc, graph := mustDecodeV2Config(t, plan)
	assertVaultAndPolicyRoundTrip(t, doc)
	assertNodesAndAuthRoundTrip(t, doc, graph, plan)
	assertMCPIgnoredWarnings(t, plan.Report)
	assertNoFallbackKeyInV2YAML(t, plan)
	for _, f := range plan.Report.Findings {
		if f.Category == transform.IncompatGuardrailFallback {
			t.Fatalf("no_elicit_fallback: deny 应静默省略且不产生 IncompatGuardrailFallback: %+v", f)
		}
	}
}

func assertVaultAndPolicyRoundTrip(t *testing.T, doc yamlcodec.ConfigDocument) {
	t.Helper()
	local := doc.Vault.Stores["local"]
	if local.Kind != "offline_aead" || local.Unlock != "key_file" || local.KeyFile != "/new/.xops/vault.key" || local.Path != "/new/.xops/vault" {
		t.Fatalf("offline_aead 映射异常: %+v", local)
	}
	if strings.Contains(local.KeyFile, "credentials.key") {
		t.Fatalf("严禁复用旧 credentials.key: %q", local.KeyFile)
	}
	if doc.Vault.Stores["sys"].Kind != "os_keychain" || !doc.Vault.Stores["sys"].ReadOnly {
		t.Fatalf("os_keychain 映射异常: %+v", doc.Vault.Stores["sys"])
	}
	if doc.Policy == nil || doc.Policy.Guardrail == nil || doc.Policy.Guardrail.ApprovalThreshold != "dangerous" {
		t.Fatalf("critical 未归一化为 dangerous: %+v", doc.Policy)
	}
	if doc.Policy.Guardrail.AuditLog != "" {
		t.Fatalf("ADR-018 §1.1 严禁拷贝旧 guardrail.audit_log 至 v2: %q", doc.Policy.Guardrail.AuditLog)
	}
	if doc.MCP == nil || doc.MCP.TransferRoot != "~/.xops/mcp-transfers" || doc.MCP.Auth == nil ||
		doc.MCP.Auth.TokenFile != "~/.xops/mcp.token" || doc.MCP.Auth.TokenEnv != "" {
		t.Fatalf("MCP 映射异常: %+v", doc.MCP)
	}
	if doc.Options == nil || doc.Options.Proxy == nil || doc.Options.Proxy.Kind != "jump" {
		t.Fatalf("ProxyJump 应优先于同层 ProxyCommand: %+v", doc.Options)
	}
	if doc.Options.Port == nil || *doc.Options.Port != 2222 || doc.Options.User != "fallback" || doc.Options.HostName != "10.9.9.9" {
		t.Fatalf("TargetDirective 选项映射异常: %+v", doc.Options)
	}
}

func assertNodesAndAuthRoundTrip(t *testing.T, doc yamlcodec.ConfigDocument, graph inventory.Graph, plan transform.ConfigMigrationPlan) {
	t.Helper()
	if got := doc.Inventory.Hosts["bastion"].Aliases; !slices.Equal(got, []string{"gw", "jump"}) {
		t.Fatalf("Host.aliases 映射异常: %v", got)
	}
	assertIdentitiesAuthDTO(t, doc.Inventory.Identities)
	assertNodesPrivilegeDTO(t, doc.Inventory.Nodes)
	if len(graph.Nodes()) != 7 {
		t.Fatalf("图节点总数不符: got=%d", len(graph.Nodes()))
	}
	if len(plan.HostToNodeIDs["10.0.1.10"]) != 6 || len(plan.HostToNodeIDs["app-primary"]) != 6 {
		t.Fatalf("HostToNodeIDs 反向索引缺失: %+v", plan.HostToNodeIDs)
	}
	if len(plan.SecretMigrations) != 7 {
		t.Fatalf("SecretMigrations 数量异常: got=%d tasks=%+v", len(plan.SecretMigrations), plan.SecretMigrations)
	}
}

func assertIdentitiesAuthDTO(t *testing.T, idents map[string]yamlcodec.IdentityDTO) {
	t.Helper()
	if idents["pw_opt"].Auth.Kind != "password" || idents["pw_opt"].Auth.PasswordRef != nil {
		t.Fatalf("可选口令密码认证映射异常: %+v", idents["pw_opt"].Auth)
	}
	if idents["auto_id"].Auth.Kind != "composite" || len(idents["auto_id"].Auth.Methods) < 3 {
		t.Fatalf("auto -> composite 映射异常: %+v", idents["auto_id"].Auth)
	}
	if idents["otp_id"].Auth.Kind != "keyboard_interactive" || len(idents["otp_id"].Auth.Rules) != 1 {
		t.Fatalf("otp -> keyboard_interactive 映射异常: %+v", idents["otp_id"].Auth)
	}
	kbd := idents["kbd_id"].Auth
	if kbd.Kind != "keyboard_interactive" || len(kbd.Rules) != 4 ||
		kbd.Rules[0].Kind != "secret_ref" || kbd.Rules[0].SecretRef == nil ||
		kbd.Rules[0].SecretRef.Store != "local" || kbd.Rules[0].SecretRef.Item != "kbd_login_pw" {
		t.Fatalf("keyboard-interactive login_password_ref 投影异常: %+v", kbd)
	}
}

func assertNodesPrivilegeDTO(t *testing.T, nodes map[string]yamlcodec.NodeDTO) {
	t.Helper()
	if nodes["web_su"].Privilege.Method != "su" || nodes["web_su"].Privilege.PromptPattern != "(?i)root password:" {
		t.Fatalf("su 应继承顶层 password_prompt_pattern: %+v", nodes["web_su"].Privilege)
	}
	if nodes["web_su_custom"].Privilege.PromptPattern != "(?i)custom su:" {
		t.Fatalf("节点级 su prompt_pattern 应优先于顶层: %+v", nodes["web_su_custom"].Privilege)
	}
	if nodes["web_sudoer"].Privilege.Method != "sudo" || !nodes["web_sudoer"].Privilege.NonInteractive {
		t.Fatalf("sudoer 映射异常: %+v", nodes["web_sudoer"].Privilege)
	}
	for _, nid := range []string{"web_sudo", "web_sudoer", "web_root", "web_auto"} {
		if nodes[nid].Privilege.PromptPattern != "" {
			t.Fatalf("非 su 节点 %s 严禁携带 prompt_pattern", nid)
		}
	}
}

func assertMCPIgnoredWarnings(t *testing.T, rep transform.MigrationReport) {
	t.Helper()
	var mcpPaths []string
	for _, f := range rep.Findings {
		if strings.HasPrefix(f.Path, "mcp.") && f.Severity == transform.SeverityWarning {
			mcpPaths = append(mcpPaths, f.Path)
		}
	}
	if len(mcpPaths) != 15 {
		t.Fatalf("期望 15 条 MCP Warning，实得 %d: %v", len(mcpPaths), mcpPaths)
	}
}

func TestTransformConfigGuardrailAndCanonicalizeMatrix(t *testing.T) {
	const legacyYAML = `
schema_version: 2
guardrail:
  disabled: true
  no_elicit_fallback: allow
ssh_options:
  canonicalize_hostname: yes
  canonical_domains: example.com
  canonicalize_max_dots: 1
  canonicalize_fallback_local: yes
  canonicalize_permitted_cnames: "*.a.com:*.b.com"
  connect_timeout: 5
hosts:
  h1: { address: 10.0.0.2 }
identities:
  id1: { user: ops, auth_type: agent }
nodes:
  n1:
    host_ref: h1
    identity_ref: id1
    ssh_options:
      canonicalize_hostname: always
`
	legacy, err := legacyschema.DecodeLegacyConfigYAML([]byte(legacyYAML))
	if err != nil {
		t.Fatalf("DecodeLegacyConfigYAML 失败: %v", err)
	}

	planBlock, err := transform.TransformConfig(context.Background(), legacy, transform.ConfigTransformOptions{})
	if err != nil {
		t.Fatalf("TransformConfig 失败: %v", err)
	}
	for _, cat := range []transform.IncompatCategory{
		transform.IncompatGuardrailDisabled,
		transform.IncompatGuardrailFallback,
	} {
		if !planBlock.Report.HasBlockingCategory(cat) {
			t.Fatalf("期望阻断分类 %s 未命中: %+v", cat, planBlock.Report.Findings)
		}
	}
	if planBlock.Report.BlockingCount() != 2 {
		t.Fatalf("期望 2 条阻断(disabled+fallback)，实得 %d", planBlock.Report.BlockingCount())
	}
	if !errors.Is(planBlock.Report.BlockingError(), transform.ErrTransformFailed) {
		t.Fatalf("BlockingError 必须包装 ErrTransformFailed: %v", planBlock.Report.BlockingError())
	}

	planConsent, err := transform.TransformConfig(context.Background(), legacy, transform.ConfigTransformOptions{
		AcceptGuardrailTighten: true,
	})
	if err != nil {
		t.Fatalf("TransformConfig(consent) 失败: %v", err)
	}
	if planConsent.Report.HasBlocking() || planConsent.Report.WarningCount() != 8 {
		t.Fatalf("分项同意后应 0 阻断且 8 告警(2 护栏 + 6 canonicalize): %+v", planConsent.Report.Findings)
	}
	assertCanonicalizeIgnoredWarnings(t, planConsent.Report, []string{
		"nodes.n1.ssh_options.canonicalize_hostname",
		"ssh_options.canonical_domains",
		"ssh_options.canonicalize_fallback_local",
		"ssh_options.canonicalize_hostname",
		"ssh_options.canonicalize_max_dots",
		"ssh_options.canonicalize_permitted_cnames",
	})
	doc, _ := mustDecodeV2Config(t, planConsent)
	if doc.Policy == nil || doc.Policy.Guardrail == nil {
		t.Fatalf("收紧后的 Policy/Guardrail 缺失: %+v", doc.Policy)
	}
	if doc.Options == nil || doc.Options.ConnectTimeout == nil || doc.Options.ConnectTimeout.Std().Seconds() != 5 {
		t.Fatalf("全局有效选项 connect_timeout 应保留: %+v", doc.Options)
	}
	if doc.Inventory.Nodes["n1"].Options != nil {
		t.Fatalf("仅含 canonicalize_* 的节点选项层应整体剥离为空: %+v", doc.Inventory.Nodes["n1"].Options)
	}
	assertNoCanonicalizeKeysInV2YAML(t, planConsent)
	assertNoFallbackKeyInV2YAML(t, planConsent)
	assertReportBilingual(t, planConsent.Report)
	assertGuardrailFallbackTighteningMatrix(t)
}

func assertGuardrailFallbackTighteningMatrix(t *testing.T) {
	t.Helper()
	for _, val := range []string{"allow", "downgrade", "challenge"} {
		t.Run("tighten_"+val, func(t *testing.T) {
			assertSingleFallbackTightened(t, val)
		})
	}
	t.Run("silent_omit_deny", assertSilentOmitDenyFallback)
}

func assertSingleFallbackTightened(t *testing.T, val string) {
	t.Helper()
	legacy, err := legacyschema.DecodeLegacyConfigYAML([]byte("schema_version: 2\nguardrail:\n  no_elicit_fallback: " + val + "\n"))
	if err != nil {
		t.Fatalf("DecodeLegacyConfigYAML(%s): %v", val, err)
	}
	blocked, err := transform.TransformConfig(context.Background(), legacy, transform.ConfigTransformOptions{})
	if err != nil {
		t.Fatalf("TransformConfig(%s, default): %v", val, err)
	}
	if !blocked.Report.HasBlockingCategory(transform.IncompatGuardrailFallback) {
		t.Fatalf("no_elicit_fallback=%s 默认必须触发 IncompatGuardrailFallback 阻断: %+v", val, blocked.Report.Findings)
	}
	consented, err := transform.TransformConfig(context.Background(), legacy, transform.ConfigTransformOptions{
		AcceptGuardrailTighten: true,
	})
	if err != nil {
		t.Fatalf("TransformConfig(%s, consent): %v", val, err)
	}
	if consented.Report.HasBlocking() || consented.Report.WarningCount() != 1 ||
		consented.Report.Findings[0].Category != transform.IncompatGuardrailFallback {
		t.Fatalf("no_elicit_fallback=%s 同意收紧后应降为 1 条 IncompatGuardrailFallback 告警: %+v", val, consented.Report.Findings)
	}
	mustDecodeV2Config(t, consented)
	assertNoFallbackKeyInV2YAML(t, consented)
	assertReportBilingual(t, consented.Report)
}

func assertSilentOmitDenyFallback(t *testing.T) {
	t.Helper()
	legacy, err := legacyschema.DecodeLegacyConfigYAML([]byte("schema_version: 2\nguardrail:\n  no_elicit_fallback: deny\n"))
	if err != nil {
		t.Fatalf("DecodeLegacyConfigYAML(deny): %v", err)
	}
	plan, err := transform.TransformConfig(context.Background(), legacy, transform.ConfigTransformOptions{})
	if err != nil {
		t.Fatalf("TransformConfig(deny): %v", err)
	}
	if plan.Report.HasBlocking() || plan.Report.WarningCount() != 0 {
		t.Fatalf("no_elicit_fallback=deny 应静默省略无阻断无告警: %+v", plan.Report.Findings)
	}
	mustDecodeV2Config(t, plan)
	assertNoFallbackKeyInV2YAML(t, plan)
}

func assertNoFallbackKeyInV2YAML(t *testing.T, plan transform.ConfigMigrationPlan) {
	t.Helper()
	raw, err := plan.EncodeConfigYAML()
	if err != nil {
		t.Fatalf("EncodeConfigYAML 失败: %v", err)
	}
	if strings.Contains(strings.ToLower(string(raw)), "no_elicit_fallback") {
		t.Fatalf("生成的 v2 config.yaml 严禁残留 no_elicit_fallback 键:\n%s", raw)
	}
}

func TestTransformConfigAll57LegacySSHOptions(t *testing.T) {
	const legacyYAML = `
schema_version: 2
hosts:
  h1: { address: 10.0.0.10 }
identities:
  id1: { user: ops, auth_type: agent }
nodes:
  n1:
    host_ref: h1
    identity_ref: id1
    ssh_options:
      canonicalize_hostname: yes
      canonical_domains: "corp.example.com"
      canonicalize_max_dots: 2
      canonicalize_fallback_local: yes
      canonicalize_permitted_cnames: "*.example.com:*.corp.example.com"
      control_master: auto
      control_path: ~/.ssh/cm-%r@%h:%p
      control_persist: 10m
      address_family: inet6
      connect_timeout: 15
      server_alive_interval: 20
      server_alive_count_max: 4
      tcp_keep_alive: no
      strict_host_key_checking: yes
      user_known_hosts_file: "~/.ssh/known_hosts ~/.ssh/known_hosts2"
      global_known_hosts_file: "/etc/ssh/ssh_known_hosts"
      hash_known_hosts: yes
      verify_host_key_dns: yes
      identity_file: ["~/.ssh/id_ed25519"]
      certificate_file: ["~/.ssh/id_ed25519-cert.pub"]
      identity_agent: none
      pubkey_authentication: yes
      password_authentication: no
      kbd_interactive_authentication: yes
      identities_only: yes
      preferred_authentications: [publickey, keyboard-interactive]
      batch_mode: yes
      host_key_algorithms: [ssh-ed25519]
      ciphers: [aes256-gcm@openssh.com]
      macs: [hmac-sha2-256-etm@openssh.com]
      kex_algorithms: [curve25519-sha256]
      exit_on_forward_failure: yes
      clear_all_forwardings: no
      forward_agent: yes
      gateway_ports: clientspecified
      stream_local_bind_unlink: yes
      stream_local_bind_mask: "0177"
      fork_after_authentication: no
      stdin_null: yes
      session_type: default
      tunnel: point-to-point
      tunnel_device: "0:any"
      request_tty: force
      send_env: [LANG]
      set_env: ["APP=prod"]
      remote_command: uname -a
      escape_char: none
      local_forward: ["127.0.0.1:8443 10.0.0.10:443"]
      remote_forward: ["127.0.0.1:9000 127.0.0.1:8000"]
      dynamic_forward: ["127.0.0.1:1080"]
      local_command: echo ready
      permit_local_command: yes
      port: 2200
      user: admin
      hostname: 10.0.0.99
      proxy_jump: none
`
	legacy, err := legacyschema.DecodeLegacyConfigYAML([]byte(legacyYAML))
	if err != nil {
		t.Fatalf("DecodeLegacyConfigYAML 失败: %v", err)
	}
	plan, err := transform.TransformConfig(context.Background(), legacy, transform.ConfigTransformOptions{})
	if err != nil {
		t.Fatalf("TransformConfig 失败: %v", err)
	}
	if plan.Report.HasBlocking() {
		t.Fatalf("52 项支持选项 + 5 项 canonicalize_* 均不应阻断: %+v", plan.Report.Findings)
	}
	doc, _ := mustDecodeV2Config(t, plan)
	if doc.Inventory.Nodes["n1"].Options == nil || doc.Inventory.Nodes["n1"].Options.Control == nil {
		t.Fatalf("节点 52 项支持选项层丢失: %+v", doc.Inventory.Nodes["n1"].Options)
	}
	assertCanonicalizeIgnoredWarnings(t, plan.Report, []string{
		"nodes.n1.ssh_options.canonical_domains",
		"nodes.n1.ssh_options.canonicalize_fallback_local",
		"nodes.n1.ssh_options.canonicalize_hostname",
		"nodes.n1.ssh_options.canonicalize_max_dots",
		"nodes.n1.ssh_options.canonicalize_permitted_cnames",
	})
	assertNoCanonicalizeKeysInV2YAML(t, plan)
	assertReportBilingual(t, plan.Report)
}

func TestTransformConfigCanonicalizeDowngradedToNonBlockingWarning(t *testing.T) {
	const legacyYAML = `
schema_version: 2
ssh_options:
  canonicalize_hostname: "yes"
  canonical_domains: "corp.internal prod.internal"
  canonicalize_max_dots: 2
  canonicalize_fallback_local: "no"
  canonicalize_permitted_cnames: "*.a.internal:*.b.internal"
  server_alive_interval: 30
hosts:
  h1: { address: 10.20.0.10 }
identities:
  id1: { user: ops, auth_type: agent }
nodes:
  n1:
    host_ref: h1
    identity_ref: id1
    ssh_options:
      CanonicalizeHostname: "always"
      CanonicalDomains: "edge.internal"
      CanonicalizeMaxDots: "1"
      CanonicalizeFallbackLocal: "yes"
      CanonicalizePermittedCNAMEs: "*.edge.internal:*.svc.internal"
`
	legacy, err := legacyschema.DecodeLegacyConfigYAML([]byte(legacyYAML))
	if err != nil {
		t.Fatalf("DecodeLegacyConfigYAML 失败: %v", err)
	}
	plan, err := transform.TransformConfig(context.Background(), legacy, transform.ConfigTransformOptions{})
	if err != nil {
		t.Fatalf("TransformConfig 失败: %v", err)
	}
	if plan.Report.HasBlocking() || plan.Report.WarningCount() != 10 {
		t.Fatalf("10 条 canonicalize_* 应 0 阻断且产出 10 条非阻塞告警: %+v", plan.Report.Findings)
	}
	assertCanonicalizeIgnoredWarnings(t, plan.Report, []string{
		"nodes.n1.ssh_options.canonical_domains",
		"nodes.n1.ssh_options.canonicalize_fallback_local",
		"nodes.n1.ssh_options.canonicalize_hostname",
		"nodes.n1.ssh_options.canonicalize_max_dots",
		"nodes.n1.ssh_options.canonicalize_permitted_cnames",
		"ssh_options.canonical_domains",
		"ssh_options.canonicalize_fallback_local",
		"ssh_options.canonicalize_hostname",
		"ssh_options.canonicalize_max_dots",
		"ssh_options.canonicalize_permitted_cnames",
	})
	doc, _ := mustDecodeV2Config(t, plan)
	if doc.Options == nil || doc.Options.ServerAliveInterval == nil || doc.Options.ServerAliveInterval.Std().Seconds() != 30 {
		t.Fatalf("全局非 canonicalize 选项应无损保留: %+v", doc.Options)
	}
	if doc.Inventory.Nodes["n1"].Options != nil {
		t.Fatalf("纯 canonicalize 节点选项层应清空: %+v", doc.Inventory.Nodes["n1"].Options)
	}
	assertNoCanonicalizeKeysInV2YAML(t, plan)
	assertReportBilingual(t, plan.Report)
}

func assertCanonicalizeIgnoredWarnings(t *testing.T, rep transform.MigrationReport, wantPaths []string) {
	t.Helper()
	enLoc, zhLoc := mustLocalizers(t)
	var gotPaths []string
	for _, f := range rep.Findings {
		if f.Message.ID() != i18n.KeyMigrateTransformIgnoredCanonicalize {
			continue
		}
		if f.Severity != transform.SeverityWarning || f.Category != transform.IncompatIgnoredField {
			t.Fatalf("canonicalize_* 诊断级别或分类错误: %+v", f)
		}
		if !strings.Contains(enLoc.Render(f.Message), "dns.search_domains") ||
			!strings.Contains(zhLoc.Render(f.Message), "dns.search_domains") {
			t.Fatalf("canonicalize_* 告警须中英双语提示迁移至 dns.search_domains: en=%q zh=%q",
				enLoc.Render(f.Message), zhLoc.Render(f.Message))
		}
		gotPaths = append(gotPaths, f.Path)
	}
	slices.Sort(gotPaths)
	slices.Sort(wantPaths)
	if !slices.Equal(gotPaths, wantPaths) {
		t.Fatalf("canonicalize_* 忽略告警路径不匹配: got=%v want=%v", gotPaths, wantPaths)
	}
}

func assertNoCanonicalizeKeysInV2YAML(t *testing.T, plan transform.ConfigMigrationPlan) {
	t.Helper()
	raw, err := plan.EncodeConfigYAML()
	if err != nil {
		t.Fatalf("EncodeConfigYAML 失败: %v", err)
	}
	text := strings.ToLower(string(raw))
	if strings.Contains(text, "canonicalize") || strings.Contains(text, "canonical_domains") {
		t.Fatalf("生成的 v2 config.yaml 严禁残留 canonicalize_* 键:\n%s", raw)
	}
}

func TestTransformConfigContextAndEnumReportJSON(t *testing.T) {
	var nilCtx context.Context
	if _, err := transform.TransformConfig(nilCtx, legacyschema.LegacyConfig{}, transform.ConfigTransformOptions{}); !errors.Is(err, transform.ErrTransformFailed) {
		t.Fatalf("nil ctx 必须 fail-closed 返回 ErrTransformFailed: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := transform.TransformConfig(ctx, legacyschema.LegacyConfig{}, transform.ConfigTransformOptions{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("已取消 ctx 必须返回 context.Canceled: %v", err)
	}

	var badCat transform.IncompatCategory
	if _, err := badCat.MarshalText(); err == nil {
		t.Fatal("零值 IncompatCategory.MarshalText 必须失败")
	}
	if err := badCat.UnmarshalText([]byte("unknown_cat")); err == nil || !badCat.IsZero() {
		t.Fatalf("非法 IncompatCategory 反序列化必须失败并置零: err=%v val=%q", err, badCat)
	}
	if err := badCat.UnmarshalText([]byte("legacy_store")); err != nil || badCat != transform.IncompatLegacyStore {
		t.Fatalf("合法 IncompatCategory 反序列化失败: err=%v val=%q", err, badCat)
	}

	legacy, _ := legacyschema.DecodeLegacyConfigYAML([]byte("schema_version: 2\nguardrail:\n  disabled: true\n"))
	plan, err := transform.TransformConfig(context.Background(), legacy, transform.ConfigTransformOptions{})
	if err != nil {
		t.Fatalf("TransformConfig 失败: %v", err)
	}
	rawJSON, err := plan.Report.CanonicalJSON()
	if err != nil {
		t.Fatalf("CanonicalJSON 失败: %v", err)
	}
	var decoded transform.MigrationReport
	if err := jsonv2.Unmarshal(rawJSON, &decoded); err != nil {
		t.Fatalf("MigrationReport JSON 反序列化失败: %v\nJSON: %s", err, rawJSON)
	}
	if decoded.BlockingCount() != 1 || len(decoded.Findings) != 1 || !decoded.Findings[0].Message.Equal(plan.Report.Findings[0].Message) {
		t.Fatalf("MigrationReport JSON 往返失真: got=%+v want=%+v", decoded, plan.Report)
	}
	if cats := decoded.BlockingCategories(); !slices.Equal(cats, []transform.IncompatCategory{transform.IncompatGuardrailDisabled}) {
		t.Fatalf("BlockingCategories 异常: %v", cats)
	}
}
