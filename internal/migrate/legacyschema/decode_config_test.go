package legacyschema_test

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/migrate/legacyschema"
)

func TestDecodeLegacyConfigYAML_SchemaV1AndVersionRejection(t *testing.T) {
	enLoc, zhLoc := mustLoadLocalizers(t)

	cases := []struct {
		name         string
		yaml         string
		wantSentinel error
		wantV1       bool
	}{
		{
			name: "missing_schema_version_treated_as_v1",
			yaml: `
hosts:
  web1:
    address: 192.168.1.10
    port: 22
`,
			wantSentinel: legacyschema.ErrLegacySchemaV1Unsupported,
			wantV1:       true,
		},
		{
			name: "missing_schema_version_with_plaintext_still_reports_v1",
			yaml: `
identities:
  root-pw:
    user: root
    password: legacy-plaintext-password
`,
			wantSentinel: legacyschema.ErrLegacySchemaV1Unsupported,
			wantV1:       true,
		},
		{
			name: "explicit_schema_version_1",
			yaml: `
schema_version: 1
hosts:
  h1:
    address: 10.0.0.1
`,
			wantSentinel: legacyschema.ErrLegacySchemaV1Unsupported,
			wantV1:       true,
		},
		{
			name: "schema_version_0_fails_closed_as_v1",
			yaml: `
schema_version: 0
`,
			wantSentinel: legacyschema.ErrLegacySchemaV1Unsupported,
			wantV1:       true,
		},
		{
			name: "unknown_future_schema_version_3",
			yaml: `
schema_version: 3
`,
			wantSentinel: legacyschema.ErrUnsupportedSchemaVersion,
			wantV1:       false,
		},
		{
			name: "non_integer_schema_version",
			yaml: `
schema_version: "2"
`,
			wantSentinel: legacyschema.ErrInvalidLegacyConfig,
			wantV1:       false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := legacyschema.DecodeLegacyConfigYAML([]byte(tc.yaml))
			if err == nil {
				t.Fatal("预期失败关闭，实际返回 nil")
			}
			if !errors.Is(err, tc.wantSentinel) {
				t.Fatalf("期望匹配 %v, 实际 %v", tc.wantSentinel, err)
			}
			if errors.Is(err, legacyschema.ErrLegacySchemaV1Unsupported) != tc.wantV1 {
				t.Fatalf("ErrLegacySchemaV1Unsupported 匹配结果=%v, 期望 %v (err=%v)",
					errors.Is(err, legacyschema.ErrLegacySchemaV1Unsupported), tc.wantV1, err)
			}
			assertErrorBilingualParity(t, enLoc, zhLoc, err)
		})
	}
}

func TestDecodeLegacyConfigYAML_FullRealisticV2Sample(t *testing.T) {
	raw := `
schema_version: 2
password_prompt_pattern: "(?i)password:"

execution:
  interpreter: fish
  launch_dialect: fish
  login: true

credential:
  default_store: file
  remember_prompted: always
  stores:
    file:
      type: encrypted-file
      path: credentials
      unlock: key-file
      key_file: credentials.key
      unlock_idle_ttl: 10m
      prompt_timeout: 90s
      unlock_timeout: 45s
      timeout: 15s
      cache_ttl: 5m
      non_interactive: true
      read_only: false
    prompt-vault:
      type: encrypted-file
      path: /srv/xops/creds
      unlock: prompt
    system:
      type: system
      timeout: 5s
      cache_ttl: 0s
    ops-pass:
      type: pass
      prefix: xops
      timeout: 15s
      cache_ttl: 10m
    corp-helper:
      type: helper
      command: /usr/local/bin/xops-cred-helper
      args: ["--env", "prod"]
      timeout: 10s
      read_only: true
    disabled:
      type: none

identities:
  id-key-missing-fp:
    user: deploy
    auth_type: key
    key_path: ~/.ssh/id_ed25519
    passphrase_ref:
      store_id: file
      item_id: deploy-passphrase
  id-password-no-ref:
    user: root
    auth_type: password
  id-password-with-ref:
    user: admin
    auth_type: password
    login_password_ref:
      store_id: system
      item_id: admin-pw
  id-agent:
    user: ubuntu
    auth_type: agent
  id-auto:
    user: ops
    auth_type: auto
    key_path: ~/.ssh/ops_id
    key_fingerprint: SHA256:abcdef0123456789
  id-otp:
    user: secops
    auth_type: otp
    otp:
      totp_secret_ref:
        store_id: file
        item_id: totp-seed
      timeout: 10s
      prompt_pattern: "(?i)verification code"
  id-kbd:
    user: mfa
    auth_type: keyboard-interactive
    keyboard_interactive:
      rules:
        - name: pw-step
          prompt_pattern: "(?i)password:"
          source: login_password
        - name: otp-step
          prompt_pattern: "(?i)otp:"
          instruction_pattern: "(?i)authenticator"
          source: otp
        - name: pin-step
          prompt_pattern: "(?i)pin:"
          source: secret
          secret_ref:
            store_id: file
            item_id: pin-code
        - name: cmd-step
          prompt_pattern: "(?i)token:"
          source: command
          command: /usr/bin/oathtool
          args: ["--totp", "-b"]
          timeout: 5s

hosts:
  host-list-alias:
    address: 192.168.1.10
    port: 22
    alias:
      - web1
      - frontend-1
  host-scalar-alias:
    address: bastion.example.com
    port: 2222
    alias: jump-box

nodes:
  node-none:
    host_ref: host-list-alias
    identity_ref: id-agent
    sudo_mode: none
    alias: single-node-alias
    tags: [web, prod]
  node-sudo:
    host_ref: host-list-alias
    identity_ref: id-key-missing-fp
    sudo_mode: sudo
    privilege_password_ref:
      store_id: file
      item_id: sudo-pw
    password_prompt_pattern: "(?i)mot de passe:"
    execution:
      interpreter: csh
      launch_dialect: csh
      login: false
  node-sudoer:
    host_ref: host-list-alias
    identity_ref: id-password-no-ref
    sudo_mode: sudoer
  node-su:
    host_ref: host-scalar-alias
    identity_ref: id-auto
    sudo_mode: su
    proxy_jump: node-none
  node-root:
    host_ref: host-scalar-alias
    identity_ref: id-otp
    sudo_mode: root
  node-auto:
    host_ref: host-scalar-alias
    identity_ref: id-kbd
    sudo_mode: auto
    alias: [a1, a2]
    ssh_options:
      ControlMaster: auto
      ChallengeResponseAuthentication: "no"
      canonicalize_hostname: "yes"

guardrail:
  disabled: true
  audit_log: ~/.xops/mcp-audit.jsonl
  approval_threshold: moderate
  blocked_patterns:
    - "rm -rf /*"
    - "*.sh"
  protected_paths:
    - /etc/**
  no_elicit_fallback: downgrade
  nodes:
    "prod-*":
      approval_threshold: dangerous

mcp:
  transport: http
  listen: 127.0.0.1:8080
  public_url: https://mcp.example.com
  token_file: ~/.xops/mcp.token
  token_env: XOPS_MCP_TOKEN
  state_dir: ~/.xops/mcp-transfers
  allowed_hosts: ["mcp.example.com"]
  allowed_origins: ["https://console.example.com"]
  header_timeout: 5s
  body_timeout: 30s
  stream_idle_timeout: 15m
  tool_timeout: 5m
  session_timeout: 30m
  shutdown_timeout: 10s
  transfer_start_window: 2m
  transfer_retention: 1h
  transfer_timeout: 10m
  commit_timeout: 30s
  max_sessions: 16
  max_requests: 64
  max_file_bytes: 104857600
  max_active_transfers: 8
  max_transfers_per_target: 4
  max_ready_transfers: 12
  max_transfer_records: 100

ssh_options:
  control_master: auto
  canonicalize_hostname: "yes"
  canonical_domains: "corp.example.com"
  identity_file:
    - ~/.ssh/id_ed25519
    - ~/.ssh/id_rsa
`

	cfg, err := legacyschema.DecodeLegacyConfigYAML([]byte(raw))
	if err != nil {
		t.Fatalf("DecodeLegacyConfigYAML 失败: %v", err)
	}
	if cfg.SchemaVersion != 2 || cfg.HasUnknownFields() {
		t.Fatalf("schema_version=%d unknown=%+v", cfg.SchemaVersion, cfg.UnknownFields)
	}
	assertCredentialStores(t, cfg.Credential)
	assertIdentitiesHostsAndNodes(t, cfg)
	assertGuardrailAndMCP(t, cfg)
}

func assertCredentialStores(t *testing.T, cred legacyschema.LegacyCredentialConfig) {
	t.Helper()
	if cred.DefaultStore != "file" || cred.RememberPrompted != "always" || len(cred.Stores) != 6 {
		t.Fatalf("credential 段解析异常: %+v", cred)
	}
	fileStore := cred.Stores["file"]
	cacheTTL, okCache := fileStore.CacheTTL.Get()
	idleTTL, okIdle := fileStore.UnlockIdleTTL.Get()
	if fileStore.Type != legacyschema.StoreTypeEncryptedFile || fileStore.Unlock != legacyschema.UnlockModeKeyFile ||
		fileStore.KeyFile != "credentials.key" || !fileStore.NonInteractive ||
		!okCache || cacheTTL.Std() != 5*time.Minute ||
		!okIdle || idleTTL.Std() != 10*time.Minute {
		t.Fatalf("file store 解析异常: %+v", fileStore)
	}
	if cred.Stores["prompt-vault"].Unlock != legacyschema.UnlockModePrompt {
		t.Fatalf("prompt-vault unlock 异常: %+v", cred.Stores["prompt-vault"])
	}
	if cred.Stores["ops-pass"].Type != legacyschema.StoreTypePass || cred.Stores["ops-pass"].Prefix != "xops" {
		t.Fatalf("pass store 异常: %+v", cred.Stores["ops-pass"])
	}
	if h := cred.Stores["corp-helper"]; h.Type != legacyschema.StoreTypeHelper || !h.ReadOnly || !slices.Equal(h.Args, []string{"--env", "prod"}) {
		t.Fatalf("helper store 异常: %+v", h)
	}
}

func assertIdentitiesHostsAndNodes(t *testing.T, cfg legacyschema.LegacyConfig) {
	t.Helper()
	assertIdentitiesAndHosts(t, cfg)
	assertSixStateNodes(t, cfg)
}

func assertIdentitiesAndHosts(t *testing.T, cfg legacyschema.LegacyConfig) {
	t.Helper()
	idKey := cfg.Identities["id-key-missing-fp"]
	if idKey.KeyFingerprint != "" || idKey.PassphraseRef == nil || idKey.PassphraseRef.String() != "file/deploy-passphrase" {
		t.Fatalf("id-key-missing-fp 解析异常: %+v", idKey)
	}
	idPw := cfg.Identities["id-password-no-ref"]
	if idPw.AuthType != legacyschema.AuthTypePassword || idPw.LoginPasswordRef != nil {
		t.Fatalf("id-password-no-ref 解析异常: %+v", idPw)
	}
	if len(cfg.Identities["id-kbd"].KeyboardInteractive.Rules) != 4 {
		t.Fatalf("keyboard_interactive rules 数量异常")
	}
	if !slices.Equal(cfg.Hosts["host-list-alias"].Alias, []string{"web1", "frontend-1"}) {
		t.Fatalf("host-list-alias 异常: %+v", cfg.Hosts["host-list-alias"])
	}
	if !slices.Equal(cfg.Hosts["host-scalar-alias"].Alias, []string{"jump-box"}) || cfg.Hosts["host-scalar-alias"].Port != 2222 {
		t.Fatalf("host-scalar-alias 异常: %+v", cfg.Hosts["host-scalar-alias"])
	}
}

func assertSixStateNodes(t *testing.T, cfg legacyschema.LegacyConfig) {
	t.Helper()
	wantModes := map[string]legacyschema.LegacySudoMode{
		"node-none":   legacyschema.SudoModeNone,
		"node-sudo":   legacyschema.SudoModeSudo,
		"node-sudoer": legacyschema.SudoModeSudoer,
		"node-su":     legacyschema.SudoModeSu,
		"node-root":   legacyschema.SudoModeRoot,
		"node-auto":   legacyschema.SudoModeAuto,
	}
	for name, want := range wantModes {
		if got := cfg.Nodes[name].SudoMode; got != want {
			t.Fatalf("node %s sudo_mode=%q, 期望 %q", name, got, want)
		}
	}
	if cfg.PasswordPromptPattern != "(?i)password:" || cfg.Nodes["node-sudo"].PasswordPromptPattern != "(?i)mot de passe:" {
		t.Fatalf("password_prompt_pattern 解析异常")
	}
	if !slices.Equal(cfg.Nodes["node-none"].Alias, []string{"single-node-alias"}) {
		t.Fatalf("单字符串 node.alias 异常: %+v", cfg.Nodes["node-none"].Alias)
	}
	if opt, ok := cfg.Nodes["node-auto"].SSHOptions.Get("ChallengeResponseAuthentication"); !ok || opt.CanonicalKey != legacyschema.OptionKbdInteractiveAuthentication {
		t.Fatalf("ChallengeResponseAuthentication 别名映射失败: %+v %v", opt, ok)
	}
}

func assertGuardrailAndMCP(t *testing.T, cfg legacyschema.LegacyConfig) {
	t.Helper()
	if cfg.Guardrail == nil || !cfg.Guardrail.Disabled || cfg.Guardrail.NoElicitFallback != "downgrade" ||
		!slices.Equal(cfg.Guardrail.BlockedPatterns, []string{"rm -rf /*", "*.sh"}) ||
		cfg.Guardrail.NodeOverrides["prod-*"].ApprovalThreshold != "dangerous" {
		t.Fatalf("guardrail 解析异常: %+v", cfg.Guardrail)
	}
	if cfg.MCP == nil || cfg.MCP.Transport != "http" || cfg.MCP.PublicURL != "https://mcp.example.com" ||
		cfg.MCP.MaxSessions == nil || *cfg.MCP.MaxSessions != 16 ||
		cfg.MCP.MaxFileBytes == nil || *cfg.MCP.MaxFileBytes != 104857600 ||
		cfg.MCP.CommitTimeout != "30s" || cfg.MCP.MaxTransferRecords == nil || *cfg.MCP.MaxTransferRecords != 100 {
		t.Fatalf("mcp 解析异常: %+v", cfg.MCP)
	}
	if cfg.Execution == nil || cfg.Execution.Interpreter != "fish" || cfg.Execution.Login == nil || !*cfg.Execution.Login {
		t.Fatalf("全局 execution 解析异常: %+v", cfg.Execution)
	}
	if !slices.Equal(cfg.SSHOptions.CanonicalizeKeys(), []string{legacyschema.OptionCanonicalDomains, legacyschema.OptionCanonicalizeHostname}) {
		t.Fatalf("canonicalize_* 识别异常: %v", cfg.SSHOptions.CanonicalizeKeys())
	}
}

func mustLoadLocalizers(t *testing.T) (*i18n.Localizer, *i18n.Localizer) {
	t.Helper()
	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog 失败: %v", err)
	}
	return cat.For(domi18n.LocaleEn), cat.For(domi18n.LocaleZh)
}

func assertErrorBilingualParity(t *testing.T, enLoc, zhLoc *i18n.Localizer, err error) {
	t.Helper()
	if gotEn := enLoc.RenderError(err); gotEn != err.Error() {
		t.Errorf("enLoc.RenderError=%q != err.Error()=%q", gotEn, err.Error())
	}
	if gotZh := zhLoc.RenderError(err); gotZh == "" || strings.ContainsAny(gotZh, "{}") {
		t.Errorf("zhLoc.RenderError 异常或残留占位符: %q", gotZh)
	}
}
