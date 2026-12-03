package legacyschema_test

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/wentf9/xops-cli/internal/migrate/legacyschema"
)

func TestAll57LegacySSHOptionsClassificationAndDecoding(t *testing.T) {
	specs := legacyschema.AllLegacySSHOptionSpecs()
	if len(specs) != 57 {
		t.Fatalf("旧版 OpenSSH 选项总数=%d, 期望 57", len(specs))
	}
	yamlDoc := buildAndCheck57SSHOptionsYAML(t, specs)
	cfg, err := legacyschema.DecodeLegacyConfigYAML([]byte(yamlDoc))
	if err != nil {
		t.Fatalf("全部 57 项 ssh_options 解码失败: %v", err)
	}
	if len(cfg.SSHOptions.Keys()) != 57 || len(cfg.SSHOptions.SupportedKeys()) != 52 ||
		len(cfg.SSHOptions.CanonicalizeKeys()) != 5 || len(cfg.SSHOptions.TargetDirectiveKeys()) != 4 {
		t.Fatalf("解码后分组计数错误: all=%d sup=%d canon=%d target=%d",
			len(cfg.SSHOptions.Keys()), len(cfg.SSHOptions.SupportedKeys()),
			len(cfg.SSHOptions.CanonicalizeKeys()), len(cfg.SSHOptions.TargetDirectiveKeys()))
	}
	for _, ck := range legacyschema.CanonicalizeOptionKeys() {
		if !legacyschema.IsCanonicalizeOption(ck) {
			t.Fatalf("IsCanonicalizeOption(%q) 期望 true", ck)
		}
		if spec, ok := legacyschema.LookupLegacySSHOption(ck); !ok || spec.SupportedInV2 {
			t.Fatalf("canonicalize 选项 %q 应标记 SupportedInV2=false: ok=%v spec=%+v", ck, ok, spec)
		}
		if val, ok := cfg.SSHOptions.Get(ck); !ok || val.SupportedInV2 || !val.Canonicalize {
			t.Fatalf("已解码 canonicalize 选项 %q 分类异常: ok=%v val=%+v", ck, ok, val)
		}
	}
}

func buildAndCheck57SSHOptionsYAML(t *testing.T, specs []legacyschema.SSHOptionSpec) string {
	t.Helper()
	supported, canonicalize, target := 0, 0, 0
	var b strings.Builder
	b.WriteString("schema_version: 2\nssh_options:\n")
	for _, spec := range specs {
		supported += boolInt(spec.SupportedInV2)
		canonicalize += boolInt(spec.Canonicalize)
		target += boolInt(spec.TargetDirective)
		if got, ok := legacyschema.LookupLegacySSHOption(spec.OpenSSHName); !ok || got.CanonicalKey != spec.CanonicalKey {
			t.Fatalf("LookupLegacySSHOption(%q) 失败: %+v %v", spec.OpenSSHName, got, ok)
		}
		if spec.MultiValue {
			b.WriteString("  " + spec.CanonicalKey + ": [\"val1\", \"val2\"]\n")
		} else {
			b.WriteString("  " + spec.CanonicalKey + ": \"val\"\n")
		}
	}
	if supported != 52 || canonicalize != 5 || target != 4 {
		t.Fatalf("57 项分类计数错误: supported=%d canonicalize=%d target=%d", supported, canonicalize, target)
	}
	return b.String()
}

func boolInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

func TestDecodeLegacyConfigYAML_PlaintextAndMalformedFailClosed(t *testing.T) {
	enLoc, zhLoc := mustLoadLocalizers(t)

	badCases := []struct {
		name string
		yaml string
	}{
		{"empty", "   \n# comment only\n"},
		{"root_sequence", "- a\n- b\n"},
		{"multi_document", "schema_version: 2\n---\nschema_version: 2\n"},
		{"yaml_anchor_alias", "schema_version: 2\nhosts:\n  a: &h\n    address: 1.2.3.4\n  b: *h\n"},
		{"duplicate_top_key", "schema_version: 2\nhosts: {}\nhosts: {}\n"},
		{"plaintext_identity_password", "schema_version: 2\nidentities:\n  a:\n    user: u\n    password: secret\n"},
		{"plaintext_identity_passphrase", "schema_version: 2\nidentities:\n  a:\n    user: u\n    passphrase: secret\n"},
		{"plaintext_otp_secret", "schema_version: 2\nidentities:\n  a:\n    otp:\n      totp_secret: JBSWY3DPEHPK3PXP\n"},
		{"plaintext_ki_answer", "schema_version: 2\nidentities:\n  a:\n    keyboard_interactive:\n      rules:\n        - prompt_pattern: pin\n          answer: '1234'\n"},
		{"plaintext_node_su_pwd", "schema_version: 2\nnodes:\n  n1:\n    su_pwd: rootpw\n"},
		{"plaintext_mcp_token", "schema_version: 2\nmcp:\n  token: hardcoded-token\n"},
		{"invalid_sudo_mode", "schema_version: 2\nnodes:\n  n1:\n    sudo_mode: doas-invalid\n"},
		{"invalid_auth_type", "schema_version: 2\nidentities:\n  i1:\n    auth_type: kerberos\n"},
		{"invalid_store_type", "schema_version: 2\ncredential:\n  stores:\n    s1:\n      type: redis\n"},
		{"invalid_unlock_mode", "schema_version: 2\ncredential:\n  stores:\n    s1:\n      type: encrypted-file\n      unlock: biometric\n"},
		{"negative_cache_ttl", "schema_version: 2\ncredential:\n  stores:\n    s1:\n      type: system\n      cache_ttl: -5s\n"},
		{"zero_encrypted_file_timeout", "schema_version: 2\ncredential:\n  stores:\n    s1:\n      type: encrypted-file\n      timeout: 0s\n"},
		{"invalid_port_overflow", "schema_version: 2\nhosts:\n  h1:\n    port: 70000\n"},
		{"duplicate_ssh_option_alias", "schema_version: 2\nssh_options:\n  KbdInteractiveAuthentication: 'yes'\n  ChallengeResponseAuthentication: 'no'\n"},
		{"scalar_ssh_option_given_list", "schema_version: 2\nssh_options:\n  control_master: [auto, 'yes']\n"},
		{"half_secret_ref", "schema_version: 2\nidentities:\n  i1:\n    login_password_ref:\n      store_id: file\n"},
		{"invalid_execution_interpreter", "schema_version: 2\nexecution:\n  interpreter: python3\n"},
	}

	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := legacyschema.DecodeLegacyConfigYAML([]byte(tc.yaml))
			if !errors.Is(err, legacyschema.ErrInvalidLegacyConfig) {
				t.Fatalf("期望 ErrInvalidLegacyConfig, 实际 %v", err)
			}
			assertErrorBilingualParity(t, enLoc, zhLoc, err)
		})
	}
}

func TestDecodeLegacyConfigYAML_CapturesUnknownFieldsDeterministically(t *testing.T) {
	raw := `
schema_version: 2
legacy_extra_root: 123
guardrail:
  enabled: true
ssh_options:
  ControlMaster: auto
  UnknownCustomOption: foo
`
	cfg, err := legacyschema.DecodeLegacyConfigYAML([]byte(raw))
	if err != nil {
		t.Fatalf("带非明文未知字段应记录而非静默丢弃: %v", err)
	}
	if !cfg.HasUnknownFields() || len(cfg.UnknownFields) != 3 {
		t.Fatalf("期望记录 3 个未知字段, 实际 %+v", cfg.UnknownFields)
	}
	want := []string{"guardrail:enabled", "root:legacy_extra_root", "ssh_options:UnknownCustomOption"}
	got := []string{
		cfg.UnknownFields[0].Section + ":" + cfg.UnknownFields[0].Field,
		cfg.UnknownFields[1].Section + ":" + cfg.UnknownFields[1].Field,
		cfg.UnknownFields[2].Section + ":" + cfg.UnknownFields[2].Field,
	}
	if !slices.Equal(got, want) {
		t.Fatalf("未知字段排序不匹配: got=%v want=%v", got, want)
	}
}
