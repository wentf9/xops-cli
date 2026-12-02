package yamlcodec_test

import (
	"errors"
	"strings"
	"testing"

	"go.uber.org/goleak"
	"go.yaml.in/yaml/v3"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/store/yamlcodec"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// TestDeprecatedCanonicalizeAndOpenSSHOriginRejectedFailClosed 验证 ADR-021 Clean-Break 契约：
// KnownFields(true) 严格拒载 5 项已移除的 canonicalize_* 选项（覆盖顶层 options、节点 options 与模板 options）、
// 已移除的 OpenSSH NodeOrigin 变体与字段（openssh_virtual/openssh_derived/host_pattern/base_alias/source_file）、
// 以及严禁存在的 adhoc_rules[].allow_mcp 与 profiles.<id>.profiles 嵌套字段，且所有错误满足双语渲染一致。
func TestDeprecatedCanonicalizeAndOpenSSHOriginRejectedFailClosed(t *testing.T) {
	defer goleak.VerifyNone(t)
	cases := []struct {
		name string
		raw  string
	}{
		{"top_canonicalize_hostname", "version: 2\noptions:\n  canonicalize_hostname: always\ninventory: {}\n"},
		{"top_canonical_domains", "version: 2\noptions:\n  canonical_domains: { state: set, items: [corp.example] }\ninventory: {}\n"},
		{"top_canonicalize_max_dots", "version: 2\noptions:\n  canonicalize_max_dots: 1\ninventory: {}\n"},
		{"top_canonicalize_fallback_local", "version: 2\noptions:\n  canonicalize_fallback_local: true\ninventory: {}\n"},
		{"top_canonicalize_permitted_cnames", "version: 2\noptions:\n  canonicalize_permitted_cnames: { state: disabled }\ninventory: {}\n"},
		{"node_canonicalize_hostname", "version: 2\ninventory:\n  hosts:\n    h1: { address: 192.0.2.1 }\n  identities:\n    i1: { user: ops, auth: { kind: agent } }\n  nodes:\n    n1:\n      host: h1\n      identity: i1\n      options:\n        canonicalize_hostname: yes\n"},
		{"profile_canonical_domains", "version: 2\ninventory:\n  profiles:\n    p1:\n      options:\n        canonical_domains: { state: set, items: [corp.internal] }\n"},
		{"origin_openssh_virtual_kind", "version: 2\ninventory:\n  hosts:\n    h1: { address: 192.0.2.1 }\n  identities:\n    i1: { user: ops, auth: { kind: agent } }\n  nodes:\n    n1:\n      host: h1\n      identity: i1\n      origin: { kind: openssh_virtual }\n"},
		{"origin_openssh_derived_kind", "version: 2\ninventory:\n  hosts:\n    h1: { address: 192.0.2.1 }\n  identities:\n    i1: { user: ops, auth: { kind: agent } }\n  nodes:\n    n1:\n      host: h1\n      identity: i1\n      origin: { kind: openssh_derived }\n"},
		{"origin_host_pattern_field", "version: 2\ninventory:\n  hosts:\n    h1: { address: 192.0.2.1 }\n  identities:\n    i1: { user: ops, auth: { kind: agent } }\n  nodes:\n    n1:\n      host: h1\n      identity: i1\n      origin: { kind: managed, host_pattern: 'web-*' }\n"},
		{"origin_base_alias_field", "version: 2\ninventory:\n  hosts:\n    h1: { address: 192.0.2.1 }\n  identities:\n    i1: { user: ops, auth: { kind: agent } }\n  nodes:\n    n1:\n      host: h1\n      identity: i1\n      origin: { kind: managed, base_alias: web }\n"},
		{"origin_source_file_field", "version: 2\ninventory:\n  hosts:\n    h1: { address: 192.0.2.1 }\n  identities:\n    i1: { user: ops, auth: { kind: agent } }\n  nodes:\n    n1:\n      host: h1\n      identity: i1\n      origin: { kind: managed, source_file: ~/.ssh/config }\n"},
		{"adhoc_rule_allow_mcp_forbidden", "version: 2\nadhoc_rules:\n  - name: r1\n    cidrs: [10.0.0.0/8]\n    profile: p1\n    allow_mcp: true\ninventory: {}\n"},
		{"profile_nested_profiles_forbidden", "version: 2\ninventory:\n  profiles:\n    p1:\n      profiles: [p2]\n"},
	}
	assertDecodeFailClosedBilingual(t, cases)
}

type forwardAgentYAMLCase struct {
	name         string
	yamlLine     string
	wantKind     option.ForwardAgentKind
	wantStr      string
	wantYAMLFrag string
}

// TestForwardAgentYAMLBackwardsCompatAndCanonicalEncoding 验证 ForwardAgentYAML 对历史布尔写法
// （true/false）、OpenSSH 关键字字符串（yes/no/true/false）与自定义路径/$ENV 的双向兼容及规范编码。
func TestForwardAgentYAMLBackwardsCompatAndCanonicalEncoding(t *testing.T) {
	defer goleak.VerifyNone(t)
	cases := []forwardAgentYAMLCase{
		{"legacy_bool_false", "forward_agent: false", option.ForwardAgentDisabled, "no", "forward_agent: false"},
		{"legacy_bool_true", "forward_agent: true", option.ForwardAgentDefault, "yes", "forward_agent: true"},
		{"str_no", "forward_agent: \"no\"", option.ForwardAgentDisabled, "no", "forward_agent: false"},
		{"str_yes", "forward_agent: \"yes\"", option.ForwardAgentDefault, "yes", "forward_agent: true"},
		{"unquoted_no", "forward_agent: no", option.ForwardAgentDisabled, "no", "forward_agent: false"},
		{"unquoted_yes", "forward_agent: yes", option.ForwardAgentDefault, "yes", "forward_agent: true"},
		{"str_false", "forward_agent: \"false\"", option.ForwardAgentDisabled, "no", "forward_agent: false"},
		{"str_true", "forward_agent: \"true\"", option.ForwardAgentDefault, "yes", "forward_agent: true"},
		{"env_ssh_auth_sock", "forward_agent: \"$SSH_AUTH_SOCK\"", option.ForwardAgentCustomPath, "$SSH_AUTH_SOCK", "forward_agent: $SSH_AUTH_SOCK"},
		{"env_custom_sock", "forward_agent: \"$CUSTOM_SOCK\"", option.ForwardAgentCustomPath, "$CUSTOM_SOCK", "forward_agent: $CUSTOM_SOCK"},
		{"abs_path", "forward_agent: \"/path/agent.sock\"", option.ForwardAgentCustomPath, "/path/agent.sock", "forward_agent: /path/agent.sock"},
		{"tilde_path", "forward_agent: \"~/agent.sock\"", option.ForwardAgentCustomPath, "~/agent.sock", "forward_agent: ~/agent.sock"},
		{"braced_env_path", "forward_agent: \"${XDG_RUNTIME_DIR}/agent.sock\"", option.ForwardAgentCustomPath, "${XDG_RUNTIME_DIR}/agent.sock", "forward_agent: ${XDG_RUNTIME_DIR}/agent.sock"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertForwardAgentYAMLCase(t, tc)
		})
	}
	assertForwardAgentNullAndConstructors(t)
}

func assertForwardAgentYAMLCase(t *testing.T, tc forwardAgentYAMLCase) {
	t.Helper()
	raw := []byte("version: 2\noptions:\n  " + tc.yamlLine + "\ninventory: {}\n")
	doc, _ := assertIdempotentYAMLDocument(t, raw)
	layer, err := yamlcodec.DecodeOptionLayerDTO(doc.Options)
	if err != nil {
		t.Fatalf("DecodeOptionLayerDTO 失败: %v", err)
	}
	spec, ok := layer.ForwardAgentSpec().Get()
	if !ok || spec.Kind() != tc.wantKind || spec.String() != tc.wantStr {
		t.Fatalf("ForwardAgentSpec = (%v,%v), 期望 kind=%v str=%q", spec, ok, tc.wantKind, tc.wantStr)
	}
	encDTO, err := yamlcodec.EncodeOptionLayerDTO(layer)
	if err != nil {
		t.Fatalf("EncodeOptionLayerDTO 失败: %v", err)
	}
	doc.Options = encDTO
	out, err := yamlcodec.EncodeConfigDocumentYAML(doc)
	if err != nil {
		t.Fatalf("EncodeConfigDocumentYAML 失败: %v", err)
	}
	if !strings.Contains(string(out), tc.wantYAMLFrag) {
		t.Fatalf("规范 YAML 编码缺失 %q:\n%s", tc.wantYAMLFrag, string(out))
	}
}

func assertForwardAgentNullAndConstructors(t *testing.T) {
	t.Helper()
	// forward_agent: null 保持未设置（nil），与既有 *bool 兼容。
	doc, _, err := yamlcodec.DecodeConfigDocumentYAML([]byte("version: 2\noptions:\n  forward_agent: null\ninventory: {}\n"))
	if err != nil {
		t.Fatalf("forward_agent: null 解码失败: %v", err)
	}
	layer, err := yamlcodec.DecodeOptionLayerDTO(doc.Options)
	if err != nil || layer.ForwardAgentSpec().IsSome() {
		t.Fatalf("forward_agent: null 应为 Unset: spec=%v err=%v", layer.ForwardAgentSpec(), err)
	}

	// 构造器与零值失败关闭。
	if fa := yamlcodec.ForwardAgentYAMLFromBool(true); !fa.IsValid() || !fa.Spec().IsDefault() {
		t.Fatalf("ForwardAgentYAMLFromBool(true) 异常: %+v", fa)
	}
	if fa := yamlcodec.ForwardAgentYAMLFromBool(false); !fa.IsValid() || !fa.Spec().IsDisabled() {
		t.Fatalf("ForwardAgentYAMLFromBool(false) 异常: %+v", fa)
	}
	custom, err := option.ParseForwardAgent("$SSH_AUTH_SOCK")
	if err != nil {
		t.Fatal(err)
	}
	if fa, err := yamlcodec.NewForwardAgentYAML(custom); err != nil || !fa.IsValid() || !fa.Spec().Equal(custom) {
		t.Fatalf("NewForwardAgentYAML(custom) 异常: fa=%+v err=%v", fa, err)
	}
	if _, err := yamlcodec.NewForwardAgentYAML(option.UnsetForwardAgent()); !errors.Is(err, option.ErrInvalidOption) {
		t.Fatalf("NewForwardAgentYAML(unset) 期望 ErrInvalidOption, 实际=%v", err)
	}
	var zero yamlcodec.ForwardAgentYAML
	if zero.IsValid() {
		t.Fatal("零值 ForwardAgentYAML.IsValid() 必须为 false")
	}
	if _, err := yaml.Marshal(zero); !errors.Is(err, option.ErrInvalidOption) {
		t.Fatalf("零值 ForwardAgentYAML.MarshalYAML 期望 ErrInvalidOption, 实际=%v", err)
	}
	if _, err := yamlcodec.DecodeOptionLayerDTO(&yamlcodec.OptionLayerDTO{ForwardAgent: &zero}); !errors.Is(err, option.ErrInvalidOption) {
		t.Fatalf("零值 *ForwardAgentYAML 解码期望 ErrInvalidOption, 实际=%v", err)
	}
}

// TestForwardAgentFailClosedInvalidInputs 验证 ForwardAgentYAML 对所有非法值与非标量 YAML 节点的
// 严格失败关闭及双语渲染一致性。
func TestForwardAgentFailClosedInvalidInputs(t *testing.T) {
	defer goleak.VerifyNone(t)
	cases := []struct {
		name string
		raw  string
	}{
		{"forward_agent_none", "version: 2\noptions:\n  forward_agent: none\ninventory: {}\n"},
		{"forward_agent_quoted_none", "version: 2\noptions:\n  forward_agent: \"none\"\ninventory: {}\n"},
		{"forward_agent_empty_str", "version: 2\noptions:\n  forward_agent: \"\"\ninventory: {}\n"},
		{"forward_agent_bad_env", "version: 2\noptions:\n  forward_agent: \"$1BAD\"\ninventory: {}\n"},
		{"forward_agent_bad_percent", "version: 2\noptions:\n  forward_agent: \"/bad/%Z.sock\"\ninventory: {}\n"},
		{"forward_agent_int", "version: 2\noptions:\n  forward_agent: 123\ninventory: {}\n"},
		{"forward_agent_seq", "version: 2\noptions:\n  forward_agent: [true]\ninventory: {}\n"},
		{"forward_agent_map", "version: 2\noptions:\n  forward_agent: { path: /tmp/a.sock }\ninventory: {}\n"},
	}
	assertDecodeFailClosedBilingual(t, cases)
}

func assertDecodeFailClosedBilingual(t *testing.T, cases []struct {
	name string
	raw  string
}) {
	t.Helper()
	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog 失败: %v", err)
	}
	enLoc := cat.For(domi18n.LocaleEn)
	zhLoc := cat.For(domi18n.LocaleZh)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, decErr := yamlcodec.DecodeConfigDocumentYAML([]byte(tc.raw))
			if !errors.Is(decErr, ports.ErrCorruptData) {
				t.Fatalf("%s 返回 %v, 期望 ErrCorruptData", tc.name, decErr)
			}
			if gotEn := enLoc.RenderError(decErr); gotEn != decErr.Error() {
				t.Fatalf("%s EN 渲染与 err.Error() 漂移: en=%q raw=%q", tc.name, gotEn, decErr.Error())
			}
			if gotZh := zhLoc.RenderError(decErr); strings.ContainsAny(gotZh, "{}") {
				t.Fatalf("%s ZH 渲染含未替换占位符: %q", tc.name, gotZh)
			}
		})
	}
}
