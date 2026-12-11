package yamlcodec_test

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/store/yamlcodec"
)

func TestYAMLCodecRoundTripAndFailClosedBoundaries(t *testing.T) {
	defer goleak.VerifyNone(t)

	rawYAML := []byte(`version: 2
vault:
  default_store: extra
  stores:
    extra:
      kind: offline_aead
inventory:
  known_stores:
    - primary
  hosts:
    h1:
      address: 192.0.2.10
      port: 2222
      aliases: [h1-a, h1-b]
  identities:
    i1:
      user: ops
      auth:
        kind: agent
  nodes:
    n1:
      host: h1
      identity: i1
      options:
        connect_timeout: 15s
        user_known_hosts_files:
          state: set
          items:
            - "C:/Users/Alice Smith/.ssh/known_hosts"
`)
	assertIdempotentYAMLDocument(t, rawYAML)

	if _, _, err := yamlcodec.DecodeConfigDocumentYAML([]byte("version: 1\ninventory: {}\n")); !errors.Is(err, yamlcodec.ErrUnsupportedSchemaVersion) {
		t.Fatalf("version: 1 返回 %v, 期望 ErrUnsupportedSchemaVersion", err)
	}
	badAlgo := []byte(
		"version: 2\ninventory:\n  hosts:\n    h1: { address: 192.0.2.1 }\n  identities:\n    i1: { user: ops, auth: { kind: agent } }\n" +
			"  nodes:\n    n1:\n      host: h1\n      identity: i1\n      options:\n        ciphers: { op: exact, tokens: ['^aes256-gcm@openssh.com'] }\n",
	)
	if _, _, err := yamlcodec.DecodeConfigDocumentYAML(badAlgo); !errors.Is(err, ports.ErrCorruptData) {
		t.Fatalf("伪造 algo exact 判别式返回 %v, 期望 ErrCorruptData", err)
	}
	for _, tc := range []struct {
		name string
		opt  string
	}{
		{"node_opt_hostname", "hostname: 10.0.0.9"},
		{"node_opt_port", "port: 2222"},
		{"node_opt_user", "user: other"},
		{"node_opt_proxy", "proxy: { kind: disabled }"},
	} {
		raw := []byte(
			"version: 2\ninventory:\n  hosts:\n    h1: { address: 192.0.2.1 }\n  identities:\n    i1: { user: ops, auth: { kind: agent } }\n" +
				"  nodes:\n    n1:\n      host: h1\n      identity: i1\n      options:\n        " + tc.opt + "\n",
		)
		if _, _, err := yamlcodec.DecodeConfigDocumentYAML(raw); !errors.Is(err, ports.ErrCorruptData) {
			t.Fatalf("%s 返回 %v, 期望 ErrCorruptData", tc.name, err)
		}
	}
}

func TestConfigExampleYAMLDecodesAndRoundTrips(t *testing.T) {
	defer goleak.VerifyNone(t)
	examplePath := filepath.Join("..", "..", "..", "..", "config.example.yaml")
	raw, err := os.ReadFile(examplePath)
	if err != nil {
		t.Fatalf("读取 %s 失败: %v", examplePath, err)
	}
	doc, g := assertIdempotentYAMLDocument(t, raw)
	if doc.Execution == nil || doc.MCP == nil || doc.Policy == nil || doc.Policy.Guardrail == nil ||
		len(doc.Policy.Guardrail.BlockedPatterns) == 0 || doc.Vault == nil || doc.Options == nil ||
		doc.DNS == nil || len(doc.AdHocRules) == 0 {
		t.Fatalf("config.example.yaml 缺少预期顶层扩展配置段: %+v", doc)
	}
	if doc.Execution.Interpreter != "server" || doc.Execution.Login != "inherit" || doc.Execution.LaunchDialect != "" {
		t.Fatalf("config.example.yaml 顶层 execution 应保持跨平台安全默认 server+inherit: %+v", doc.Execution)
	}
	if g.DefaultIdentity().IsNone() || len(g.Profiles()) < 2 {
		t.Fatalf("config.example.yaml 应包含 default_identity 与 profiles 示例: def=%v profiles=%d", g.DefaultIdentity(), len(g.Profiles()))
	}
	if len(g.Hosts()) < 3 || len(g.Identities()) < 5 || len(g.Nodes()) < 3 {
		t.Fatalf("config.example.yaml 资产数量异常: hosts=%d idents=%d nodes=%d", len(g.Hosts()), len(g.Identities()), len(g.Nodes()))
	}
}

func TestGuardrailProtectedPathsExplicitEmptyRoundTrip(t *testing.T) {
	defer goleak.VerifyNone(t)

	emptyRaw := []byte("version: 2\npolicy:\n  guardrail:\n    protected_paths: []\ninventory: {}\n")
	docEmpty, _ := assertIdempotentYAMLDocument(t, emptyRaw)
	if docEmpty.Policy == nil || docEmpty.Policy.Guardrail == nil ||
		docEmpty.Policy.Guardrail.ProtectedPaths == nil || len(docEmpty.Policy.Guardrail.ProtectedPaths) != 0 {
		t.Fatalf("显式 protected_paths: [] 必须保留非 nil 空切片: %#v", docEmpty.Policy)
	}
	reEncoded, err := yamlcodec.EncodeConfigDocumentYAML(docEmpty)
	if err != nil {
		t.Fatalf("EncodeConfigDocumentYAML(empty protected_paths): %v", err)
	}
	if !bytes.Contains(reEncoded, []byte("protected_paths: []")) {
		t.Fatalf("编码输出必须保留 protected_paths: []，实际:\n%s", string(reEncoded))
	}

	omittedRaw := []byte("version: 2\npolicy:\n  guardrail:\n    approval_threshold: moderate\ninventory: {}\n")
	docOmitted, _ := assertIdempotentYAMLDocument(t, omittedRaw)
	if docOmitted.Policy == nil || docOmitted.Policy.Guardrail == nil || docOmitted.Policy.Guardrail.ProtectedPaths != nil {
		t.Fatalf("省略 protected_paths 应保持 nil: %#v", docOmitted.Policy)
	}
	reEncodedOmitted, err := yamlcodec.EncodeConfigDocumentYAML(docOmitted)
	if err != nil {
		t.Fatalf("EncodeConfigDocumentYAML(omitted protected_paths): %v", err)
	}
	if bytes.Contains(reEncodedOmitted, []byte("protected_paths")) {
		t.Fatalf("省略 protected_paths 编码后不应出现该键，实际:\n%s", string(reEncodedOmitted))
	}

	invalidGlobYAML := []byte("version: 2\npolicy:\n  guardrail:\n    protected_paths:\n      - \"/etc/[unclosed\"\ninventory: {}\n")
	if _, _, err := yamlcodec.DecodeConfigDocumentYAML(invalidGlobYAML); err == nil {
		t.Fatal("DecodeConfigDocumentYAML 必须拒绝非法 protected_paths Glob")
	}
	invalidGlobDoc := yamlcodec.ConfigDocument{
		Version: yamlcodec.SchemaVersionV2,
		Policy:  &yamlcodec.PolicyConfigDTO{Guardrail: &yamlcodec.GuardrailConfigDTO{ProtectedPaths: []string{"/etc/[unclosed"}}},
	}
	if _, err := yamlcodec.EncodeConfigDocumentYAML(invalidGlobDoc); err == nil {
		t.Fatal("EncodeConfigDocumentYAML 必须拒绝非法 protected_paths Glob")
	}
}

func TestM2SchemaExtensionsValidationAndFailClosed(t *testing.T) {
	defer goleak.VerifyNone(t)
	assertM2ValidRichDocument(t)
	assertM2FailClosedPolicyVaultAndMCP(t)
	assertM2FailClosedVaultKindFieldOwnership(t)
	assertM2FailClosedInventoryAndOptions(t)
}

func assertM2ValidRichDocument(t *testing.T) {
	t.Helper()
	richYAML := []byte(`version: 2
vault:
  default_store: offline
  remember_prompted: ask
  stores:
    offline:
      kind: offline_aead
      path: ~/.xops/vault
      unlock: key_file
      key_file: ~/.xops/vault.key
      read_only: true
      non_interactive: true
      unlock_idle_ttl: 10m
      prompt_timeout: 30s
      unlock_timeout: 15s
policy:
  cli_default: direct_operator
  mcp_default: strict_agent
  guardrail:
    approval_threshold: dangerous
    audit_command_mode: full
    blocked_patterns:
      - "*.sh"
      - "curl*"
      - "中文*危险"
execution:
  launch_dialect: csh
  interpreter: tcsh
  login: disabled
mcp:
  transport: http
  listen: "[::1]:8443"
  public_url: "https://mcp.example.com:8443/"
  transfer_root: ~/.xops/transfers
  artifact_root: ~/.xops/artifacts
  allow_non_loopback: false
  allowed_origins: ["https://mcp.example.com:8443"]
  allowed_hosts: ["mcp.example.com:8443"]
  header_timeout: 10s
  shutdown_timeout: 5s
  max_sessions: 16
  max_tracked_handles: 64
  max_auth_concurrency: 32
  max_message_bytes: 1048576
  http_chunk_size: 65536
  prune_superseded_journals: true
  fail_on_corrupt_journal: false
  auth:
    token_env: XOPS_MCP_BEARER
options:
  address_family: inet6
  tcp_keep_alive: false
  global_known_hosts_files:
    state: set
    items: ["/etc/ssh/ssh_known_hosts"]
  hash_known_hosts: true
  verify_host_key_dns: ask
  identity_agent: "$CUSTOM_AGENT"
  pubkey_authentication: true
  password_authentication: false
  kbd_interactive_authentication: false
  preferred_authentications: [publickey, keyboard-interactive]
  local_forwards: ["8080 127.0.0.1:80", "\"/tmp/my a.sock\" /tmp/b.sock"]
  remote_forwards: ["9000 127.0.0.1:9000", "127.0.0.1:1080"]
  dynamic_forwards: ["*:1080"]
  gateway_ports: clientspecified
  exit_on_forward_failure: true
  clear_all_forwardings: false
  stream_local_bind_unlink: true
  stream_local_bind_mask: "0077"
  tunnel: ethernet
  tunnel_device: "1:2"
  request_tty: force
  set_env:
    - name: Z_KEY
      value: "last"
    - name: A_KEY
      value: "first"
  remote_command: "tmux attach -t %h"
  escape_char: "^a"
  session_type: subsystem
  stdin_null: true
  fork_after_authentication: true
inventory:
  hosts:
    h1:
      address: 192.0.2.10
      aliases: [web-b, web-a]
  identities:
    i-prompt:
      user: ops
      auth:
        kind: password
    i-ref:
      user: app
      auth:
        kind: password
        password_ref: { store: offline, item: pw1 }
  nodes:
    n1:
      host: h1
      identity: i-prompt
      execution:
        launch_dialect: fish
        interpreter: fish
        login: login
      privilege:
        method: doas
        non_interactive: false
        prompt_pattern: "(?i)doas password:"
    n2:
      host: h1
      identity: i-ref
      privilege:
        method: auto
        non_interactive: true
`)
	doc, g := assertIdempotentYAMLDocument(t, richYAML)
	assertM2ExecutionAndOptions(t, doc)
	assertM2InventoryEntities(t, g)
}

func assertM2ExecutionAndOptions(t *testing.T, doc yamlcodec.ConfigDocument) {
	t.Helper()
	lpOpt, err := yamlcodec.DecodeLaunchProfileDTO(doc.Execution)
	if err != nil {
		t.Fatalf("DecodeLaunchProfileDTO(csh/tcsh) 失败: %v", err)
	}
	if lp, ok := lpOpt.Get(); !ok || lp.Dialect() != execution.DialectCsh || lp.Interpreter() != execution.InterpreterTcsh {
		t.Fatalf("顶层 Execution(csh/tcsh) 解码异常: %+v", lp)
	}
	optLayer, err := yamlcodec.DecodeOptionLayerDTO(doc.Options)
	if err != nil {
		t.Fatalf("DecodeOptionLayerDTO 失败: %v", err)
	}
	setItems := optLayer.SetEnv().Items()
	if len(setItems) != 2 || setItems[0].Name() != "Z_KEY" || setItems[1].Name() != "A_KEY" {
		t.Fatalf("SetEnv 顺序未保真: %+v", setItems)
	}
	encOpt, err := yamlcodec.EncodeOptionLayerDTO(optLayer)
	if err != nil {
		t.Fatalf("EncodeOptionLayerDTO 失败: %v", err)
	}
	optLayer2, err := yamlcodec.DecodeOptionLayerDTO(encOpt)
	if err != nil || !optLayer.Equal(optLayer2) {
		t.Fatalf("52 项 OptionLayer 编解码往返不等: err=%v", err)
	}
}

func assertM2InventoryEntities(t *testing.T, g inventory.Graph) {
	t.Helper()
	h1 := g.Hosts()[0]
	if got := []string{h1.Aliases()[0].String(), h1.Aliases()[1].String()}; !slices.Equal(got, []string{"web-a", "web-b"}) {
		t.Fatalf("Host.Aliases 规范排序失配: %v", got)
	}
	assertM2PromptIdentity(t, g.Identities())
	assertM2DoasNode(t, g.Nodes())
}

func assertM2PromptIdentity(t *testing.T, ids []inventory.Identity) {
	t.Helper()
	for _, id := range ids {
		if id.ID().String() != "i-prompt" {
			continue
		}
		pw, ok := id.Auth().(*inventory.AuthPassword)
		if !ok || pw.PasswordRef().IsSome() {
			t.Fatalf("i-prompt 期望无 password_ref 的 AuthPassword: %T", id.Auth())
		}
		return
	}
	t.Fatal("未找到 i-prompt 身份")
}

func assertM2DoasNode(t *testing.T, nodes []inventory.Node) {
	t.Helper()
	for _, n := range nodes {
		if n.ID().String() != "n1" {
			continue
		}
		priv, ok := n.Privilege().Get()
		if !ok || priv.Method() != inventory.PrivilegePolicyDoas || priv.PromptPattern().OrElse("") != "(?i)doas password:" {
			t.Fatalf("n1 Privilege 解码失配: (%+v, %v)", priv, ok)
		}
		return
	}
	t.Fatal("未找到 n1 节点")
}

func assertM2FailClosedPolicyVaultAndMCP(t *testing.T) {
	t.Helper()
	cases := []struct {
		name string
		raw  string
	}{
		{"reject_critical_threshold", "version: 2\npolicy:\n  guardrail:\n    approval_threshold: critical\ninventory: {}\n"},
		{"reject_invalid_audit_command_mode", "version: 2\npolicy:\n  guardrail:\n    audit_command_mode: verbose\ninventory: {}\n"},
		{"reject_blank_audit_command_mode", "version: 2\npolicy:\n  guardrail:\n    audit_command_mode: '   '\ninventory: {}\n"},
		{"reject_removed_no_elicit_fallback_deny", "version: 2\npolicy:\n  guardrail:\n    no_elicit_fallback: deny\ninventory: {}\n"},
		{"reject_removed_no_elicit_fallback_challenge", "version: 2\npolicy:\n  guardrail:\n    no_elicit_fallback: challenge\ninventory: {}\n"},
		{"reject_invalid_glob_blocked_pattern", "version: 2\npolicy:\n  guardrail:\n    blocked_patterns: ['[unclosed']\ninventory: {}\n"},
		{"reject_empty_blocked_pattern", "version: 2\npolicy:\n  guardrail:\n    blocked_patterns: ['']\ninventory: {}\n"},
		{"reject_vault_cache_ttl", "version: 2\nvault:\n  stores:\n    off:\n      kind: offline_aead\n      cache_ttl: 5m\ninventory: {}\n"},
		{"reject_vault_key_file_missing_path", "version: 2\nvault:\n  stores:\n    off:\n      kind: offline_aead\n      unlock: key_file\ninventory: {}\n"},
		{"reject_vault_passphrase_with_key_file", "version: 2\nvault:\n  stores:\n    off:\n      kind: offline_aead\n      unlock: passphrase\n      key_file: ~/.xops/vault.key\ninventory: {}\n"},
		{"reject_vault_default_passphrase_with_key_file", "version: 2\nvault:\n  stores:\n    off:\n      kind: offline_aead\n      key_file: ~/.xops/vault.key\ninventory: {}\n"},
		{"reject_vault_keychain_with_unlock", "version: 2\nvault:\n  stores:\n    kc:\n      kind: os_keychain\n      unlock: key_file\n      key_file: ~/.xops/vault.key\ninventory: {}\n"},
		{"reject_vault_zero_idle_ttl", "version: 2\nvault:\n  stores:\n    off:\n      kind: offline_aead\n      unlock_idle_ttl: 0s\ninventory: {}\n"},
		{"reject_vault_neg_prompt_timeout", "version: 2\nvault:\n  stores:\n    off:\n      kind: offline_aead\n      prompt_timeout: -5s\ninventory: {}\n"},
		{"reject_vault_zero_unlock_timeout", "version: 2\nvault:\n  stores:\n    off:\n      kind: offline_aead\n      unlock_timeout: 0s\ninventory: {}\n"},
		{"reject_mcp_plaintext_token", "version: 2\nmcp:\n  auth:\n    token: secret-leak\ninventory: {}\n"},
		{"reject_mcp_empty_auth", "version: 2\nmcp:\n  auth: {}\ninventory: {}\n"},
		{"reject_mcp_dual_auth_sources", "version: 2\nmcp:\n  auth:\n    token_file: ~/.xops/mcp.token\n    token_env: XOPS_MCP_TOKEN\ninventory: {}\n"},
		{"reject_mcp_bad_token_env", "version: 2\nmcp:\n  auth:\n    token_env: 1INVALID\ninventory: {}\n"},
		{"reject_mcp_bad_public_url_userinfo", "version: 2\nmcp:\n  public_url: https://u:p@mcp.example.com\ninventory: {}\n"},
		{"reject_mcp_bad_public_url_subpath", "version: 2\nmcp:\n  public_url: https://mcp.example.com/sub\ninventory: {}\n"},
		{"reject_mcp_zero_header_timeout", "version: 2\nmcp:\n  header_timeout: 0s\ninventory: {}\n"},
		{"reject_mcp_neg_shutdown_timeout", "version: 2\nmcp:\n  shutdown_timeout: -1s\ninventory: {}\n"},
		{"reject_mcp_zero_max_sessions", "version: 2\nmcp:\n  max_sessions: 0\ninventory: {}\n"},
		{"reject_mcp_bad_transport", "version: 2\nmcp:\n  transport: grpc\ninventory: {}\n"},
		{"reject_mcp_small_http_chunk", "version: 2\nmcp:\n  http_chunk_size: 1024\ninventory: {}\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := yamlcodec.DecodeConfigDocumentYAML([]byte(tc.raw)); !errors.Is(err, ports.ErrCorruptData) {
				t.Fatalf("%s 返回 %v, 期望 ErrCorruptData", tc.name, err)
			}
		})
	}
}

func assertM2FailClosedVaultKindFieldOwnership(t *testing.T) {
	t.Helper()
	validStores := []struct {
		name  string
		block string
	}{
		{"valid_os_keychain_ro", "      kind: os_keychain\n      read_only: true\n"},
		{"valid_external_helper_full", "      kind: external_helper\n      command: /usr/bin/xops-helper\n      args: ['--prod']\n      timeout: 5s\n      read_only: true\n"},
		{"valid_none_minimal", "      kind: none\n"},
	}
	for _, tc := range validStores {
		t.Run(tc.name, func(t *testing.T) {
			raw := "version: 2\nvault:\n  stores:\n    s1:\n" + tc.block + "inventory: {}\n"
			if _, _, err := yamlcodec.DecodeConfigDocumentYAML([]byte(raw)); err != nil {
				t.Fatalf("%s 期望合法解码，实际返回 %v", tc.name, err)
			}
		})
	}

	rejectCases := []struct {
		name  string
		block string
	}{
		{"offline_reject_command", "      kind: offline_aead\n      command: /bin/true\n"},
		{"offline_reject_args", "      kind: offline_aead\n      args: ['--x']\n"},
		{"offline_reject_empty_args", "      kind: offline_aead\n      args: []\n"},
		{"offline_reject_timeout", "      kind: offline_aead\n      timeout: 5s\n"},
		{"keychain_reject_path", "      kind: os_keychain\n      path: ~/.xops/v\n"},
		{"keychain_reject_unlock", "      kind: os_keychain\n      unlock: passphrase\n"},
		{"keychain_reject_key_file", "      kind: os_keychain\n      key_file: ~/.xops/k\n"},
		{"keychain_reject_command", "      kind: os_keychain\n      command: /bin/true\n"},
		{"keychain_reject_args", "      kind: os_keychain\n      args: ['--a']\n"},
		{"keychain_reject_timeout", "      kind: os_keychain\n      timeout: 5s\n"},
		{"keychain_reject_non_interactive", "      kind: os_keychain\n      non_interactive: true\n"},
		{"keychain_reject_unlock_idle_ttl", "      kind: os_keychain\n      unlock_idle_ttl: 5m\n"},
		{"keychain_reject_prompt_timeout", "      kind: os_keychain\n      prompt_timeout: 5s\n"},
		{"keychain_reject_unlock_timeout", "      kind: os_keychain\n      unlock_timeout: 5s\n"},
		{"helper_reject_missing_command", "      kind: external_helper\n      timeout: 5s\n"},
		{"helper_reject_blank_command", "      kind: external_helper\n      command: '   '\n"},
		{"helper_reject_zero_timeout", "      kind: external_helper\n      command: /bin/true\n      timeout: 0s\n"},
		{"helper_reject_path", "      kind: external_helper\n      command: /bin/true\n      path: ~/.xops/v\n"},
		{"helper_reject_unlock", "      kind: external_helper\n      command: /bin/true\n      unlock: passphrase\n"},
		{"helper_reject_key_file", "      kind: external_helper\n      command: /bin/true\n      key_file: ~/.xops/k\n"},
		{"helper_reject_non_interactive", "      kind: external_helper\n      command: /bin/true\n      non_interactive: true\n"},
		{"helper_reject_unlock_idle_ttl", "      kind: external_helper\n      command: /bin/true\n      unlock_idle_ttl: 5m\n"},
		{"helper_reject_prompt_timeout", "      kind: external_helper\n      command: /bin/true\n      prompt_timeout: 5s\n"},
		{"helper_reject_unlock_timeout", "      kind: external_helper\n      command: /bin/true\n      unlock_timeout: 5s\n"},
		{"none_reject_read_only", "      kind: none\n      read_only: true\n"},
		{"none_reject_path", "      kind: none\n      path: ~/.xops/v\n"},
		{"none_reject_unlock", "      kind: none\n      unlock: passphrase\n"},
		{"none_reject_key_file", "      kind: none\n      key_file: ~/.xops/k\n"},
		{"none_reject_command", "      kind: none\n      command: /bin/true\n"},
		{"none_reject_args", "      kind: none\n      args: ['--a']\n"},
		{"none_reject_timeout", "      kind: none\n      timeout: 5s\n"},
		{"none_reject_non_interactive", "      kind: none\n      non_interactive: true\n"},
		{"none_reject_unlock_idle_ttl", "      kind: none\n      unlock_idle_ttl: 5m\n"},
		{"none_reject_prompt_timeout", "      kind: none\n      prompt_timeout: 5s\n"},
		{"none_reject_unlock_timeout", "      kind: none\n      unlock_timeout: 5s\n"},
	}
	for _, tc := range rejectCases {
		t.Run(tc.name, func(t *testing.T) {
			raw := "version: 2\nvault:\n  stores:\n    s1:\n" + tc.block + "inventory: {}\n"
			if _, _, err := yamlcodec.DecodeConfigDocumentYAML([]byte(raw)); !errors.Is(err, ports.ErrCorruptData) {
				t.Fatalf("%s 返回 %v, 期望 ErrCorruptData", tc.name, err)
			}
		})
	}
}

func assertM2FailClosedInventoryAndOptions(t *testing.T) {
	t.Helper()
	cases := []struct {
		name string
		raw  string
	}{
		{"reject_legacy_host_alias", "version: 2\ninventory:\n  hosts:\n    h1: { address: 192.0.2.1, alias: legacy }\n"},
		{
			"reject_sudo_prompt_pattern",
			"version: 2\ninventory:\n  hosts:\n    h1: { address: 192.0.2.1 }\n  identities:\n    i1: { user: ops, auth: { kind: agent } }\n" +
				"  nodes:\n    n1:\n      host: h1\n      identity: i1\n      privilege: { method: sudo, prompt_pattern: 'pass:' }\n",
		},
		{
			"reject_none_non_interactive",
			"version: 2\ninventory:\n  hosts:\n    h1: { address: 192.0.2.1 }\n  identities:\n    i1: { user: ops, auth: { kind: agent } }\n" +
				"  nodes:\n    n1:\n      host: h1\n      identity: i1\n      privilege: { method: none, non_interactive: true }\n",
		},
		{
			"reject_auto_prompt_pattern",
			"version: 2\ninventory:\n  hosts:\n    h1: { address: 192.0.2.1 }\n  identities:\n    i1: { user: ops, auth: { kind: agent } }\n" +
				"  nodes:\n    n1:\n      host: h1\n      identity: i1\n      privilege: { method: auto, prompt_pattern: 'pass:' }\n",
		},
		{"reject_csh_login_mode", "version: 2\nexecution:\n  launch_dialect: csh\n  interpreter: csh\n  login: login\ninventory: {}\n"},
		{"reject_password_auth_foreign_field", "version: 2\ninventory:\n  identities:\n    i1:\n      user: ops\n      auth: { kind: password, agent_spec: ssh-agent://x }\n"},
		{"reject_bad_address_family", "version: 2\noptions:\n  address_family: inet4\ninventory: {}\n"},
		{"reject_bad_streamlocal_mask", "version: 2\noptions:\n  stream_local_bind_mask: '0888'\ninventory: {}\n"},
		{"reject_bad_local_forward", "version: 2\noptions:\n  local_forwards: ['1080']\ninventory: {}\n"},
		{"reject_duplicate_set_env", "version: 2\noptions:\n  set_env:\n    - { name: FOO, value: '1' }\n    - { name: FOO, value: '2' }\ninventory: {}\n"},
		{"reject_bad_preferred_auth", "version: 2\noptions:\n  preferred_authentications: [publickey, bogus]\ninventory: {}\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := yamlcodec.DecodeConfigDocumentYAML([]byte(tc.raw)); !errors.Is(err, ports.ErrCorruptData) {
				t.Fatalf("%s 返回 %v, 期望 ErrCorruptData", tc.name, err)
			}
		})
	}
	if l, err := yamlcodec.DecodeOptionLayerDTO(nil); err != nil || !l.IsUnset() {
		t.Fatalf("DecodeOptionLayerDTO(nil) 异常: (%v, %v)", l, err)
	}
	if _, err := yamlcodec.DecodeOptionLayerDTO(&yamlcodec.OptionLayerDTO{EscapeChar: "^?"}); !errors.Is(err, option.ErrInvalidOption) {
		t.Fatalf("非法 EscapeChar 期望 ErrInvalidOption, 实际=%v", err)
	}
}

func assertIdempotentYAMLDocument(t *testing.T, raw []byte) (yamlcodec.ConfigDocument, inventory.Graph) {
	t.Helper()
	doc, g, err := yamlcodec.DecodeConfigDocumentYAML(raw)
	if err != nil {
		t.Fatalf("DecodeConfigDocumentYAML 失败: %v", err)
	}
	if !g.IsValid() {
		t.Fatalf("解码后的 InventoryGraph 无效")
	}
	invDTO, err := yamlcodec.EncodeInventoryGraphDTO(g)
	if err != nil {
		t.Fatalf("EncodeInventoryGraphDTO 失败: %v", err)
	}
	doc.Inventory = invDTO
	encoded, err := yamlcodec.EncodeConfigDocumentYAML(doc)
	if err != nil {
		t.Fatalf("EncodeConfigDocumentYAML 失败: %v", err)
	}
	doc2, g2, err := yamlcodec.DecodeConfigDocumentYAML(encoded)
	if err != nil {
		t.Fatalf("往返 DecodeConfigDocumentYAML 失败: %v\n%s", err, string(encoded))
	}
	invDTO2, err := yamlcodec.EncodeInventoryGraphDTO(g2)
	if err != nil {
		t.Fatalf("二次 EncodeInventoryGraphDTO 失败: %v", err)
	}
	doc2.Inventory = invDTO2
	encoded2, err := yamlcodec.EncodeConfigDocumentYAML(doc2)
	if err != nil {
		t.Fatalf("二次 EncodeConfigDocumentYAML 失败: %v", err)
	}
	if !bytes.Equal(encoded, encoded2) {
		t.Fatalf("YAML v2 规范编解码不幂等:\nfirst:\n%s\nsecond:\n%s", string(encoded), string(encoded2))
	}
	return doc2, g2
}

func TestYAMLCodecMCPEnabledToolsRoundTripAndFailClosed(t *testing.T) {
	defer goleak.VerifyNone(t)

	omittedRaw := []byte("version: 2\nmcp:\n  transport: stdio\ninventory: {}\n")
	docOmitted, _ := assertIdempotentYAMLDocument(t, omittedRaw)
	if docOmitted.MCP == nil || docOmitted.MCP.EnabledTools != nil {
		t.Fatalf("省略 mcp.enabled_tools 应保持 nil: %#v", docOmitted.MCP)
	}

	for _, tc := range []struct {
		name string
		raw  string
		want []string
	}{
		{"core", "version: 2\nmcp:\n  enabled_tools: [core]\ninventory: {}\n", []string{"core"}},
		{"all", "version: 2\nmcp:\n  enabled_tools: [all]\ninventory: {}\n", []string{"all"}},
		{"core_gui", "version: 2\nmcp:\n  enabled_tools: [core, gui]\ninventory: {}\n", []string{"core", "gui"}},
		{"subset", "version: 2\nmcp:\n  enabled_tools: [nodes, terminal_exec, file]\ninventory: {}\n", []string{"nodes", "terminal_exec", "file"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc, _ := assertIdempotentYAMLDocument(t, []byte(tc.raw))
			if doc.MCP == nil || !slices.Equal(doc.MCP.EnabledTools, tc.want) {
				t.Fatalf("mcp.enabled_tools 往返失配: got=%#v want=%v", doc.MCP, tc.want)
			}
		})
	}

	for _, tc := range []struct {
		name string
		raw  string
		dto  []string
	}{
		{"explicit_empty", "version: 2\nmcp:\n  enabled_tools: []\ninventory: {}\n", []string{}},
		{"unknown_tool", "version: 2\nmcp:\n  enabled_tools: [nodes, bogus]\ninventory: {}\n", []string{"nodes", "bogus"}},
		{"empty_item", "version: 2\nmcp:\n  enabled_tools: [\"\"]\ninventory: {}\n", []string{""}},
		{"blank_item", "version: 2\nmcp:\n  enabled_tools: [\"   \"]\ninventory: {}\n", []string{"   "}},
		{"bidi_item", "version: 2\nmcp:\n  enabled_tools: [\"nodes\u202e\"]\ninventory: {}\n", []string{"nodes\u202e"}},
	} {
		t.Run("reject_"+tc.name, func(t *testing.T) {
			if _, _, err := yamlcodec.DecodeConfigDocumentYAML([]byte(tc.raw)); !errors.Is(err, ports.ErrCorruptData) {
				t.Fatalf("DecodeConfigDocumentYAML(%s) 期望 ErrCorruptData，实际=%v", tc.name, err)
			}
			badDoc := yamlcodec.ConfigDocument{
				Version: yamlcodec.SchemaVersionV2,
				MCP:     &yamlcodec.MCPConfigDTO{EnabledTools: tc.dto},
			}
			if _, err := yamlcodec.EncodeConfigDocumentYAML(badDoc); err == nil {
				t.Fatalf("EncodeConfigDocumentYAML(%s) 必须失败关闭", tc.name)
			}
		})
	}
}
