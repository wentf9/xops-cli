package yamlcodec_test

import (
	"errors"
	"slices"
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

// TestCanonicalize5OptionsYAMLRoundTripAndThreeStates 验证 5 项 canonicalize_* 字段在 YAML vNext
// 中的 Unset / Disabled("none") / Set 三态无损往返与边界值（MaxDots=0/64）保真。
func TestCanonicalize5OptionsYAMLRoundTripAndThreeStates(t *testing.T) {
	defer goleak.VerifyNone(t)

	// 1. Set 态 + MaxDots=64 + FallbackLocal=false。
	setYAML := []byte(`version: 2
options:
  canonicalize_hostname: always
  canonical_domains:
    state: set
    items:
      - corp.example
      - dev.example
  canonicalize_max_dots: 64
  canonicalize_fallback_local: false
  canonicalize_permitted_cnames:
    state: set
    items:
      - "*.a.example,*.b.example:*.c.example"
      - "*.d.example:*.e.example"
inventory: {}
`)
	docSet, _ := assertIdempotentYAMLDocument(t, setYAML)
	lSet, err := yamlcodec.DecodeOptionLayerDTO(docSet.Options)
	if err != nil {
		t.Fatalf("DecodeOptionLayerDTO(set) 失败: %v", err)
	}
	if lSet.CanonicalizeHostname().OrElse(option.CanonicalizeUnset) != option.CanonicalizeAlways ||
		!slices.Equal(lSet.CanonicalDomains().Items(), []string{"corp.example", "dev.example"}) ||
		lSet.CanonicalizeMaxDots().OrElse(-1) != 64 ||
		lSet.CanonicalizeFallbackLocal().OrElse(true) ||
		!slices.Equal(lSet.CanonicalizePermittedCNAMEs().RawItems(), []string{"*.a.example,*.b.example:*.c.example", "*.d.example:*.e.example"}) {
		t.Fatalf("Set 态 canonicalize_* 解码失配: %+v", lSet)
	}

	// 2. Disabled("none") 态 + MaxDots=0 + FallbackLocal=true（确保 0 不被 omitempty 丢弃）。
	disYAML := []byte(`version: 2
options:
  canonicalize_hostname: no
  canonical_domains:
    state: disabled
  canonicalize_max_dots: 0
  canonicalize_fallback_local: true
  canonicalize_permitted_cnames:
    state: disabled
inventory: {}
`)
	docDis, _ := assertIdempotentYAMLDocument(t, disYAML)
	lDis, err := yamlcodec.DecodeOptionLayerDTO(docDis.Options)
	if err != nil {
		t.Fatalf("DecodeOptionLayerDTO(disabled) 失败: %v", err)
	}
	if lDis.CanonicalizeHostname().OrElse(option.CanonicalizeUnset) != option.CanonicalizeNo ||
		!lDis.CanonicalDomains().IsDisabled() ||
		lDis.CanonicalizeMaxDots().OrElse(-1) != 0 ||
		!lDis.CanonicalizeFallbackLocal().OrElse(false) ||
		!lDis.CanonicalizePermittedCNAMEs().IsDisabled() {
		t.Fatalf("Disabled 态与 MaxDots=0 解码失配: %+v", lDis)
	}
	encDis, err := yamlcodec.EncodeConfigDocumentYAML(docDis)
	if err != nil {
		t.Fatalf("EncodeConfigDocumentYAML(disabled) 失败: %v", err)
	}
	if !strings.Contains(string(encDis), "canonicalize_max_dots: 0") || !strings.Contains(string(encDis), "state: disabled") {
		t.Fatalf("Disabled 态与 MaxDots=0 编码产物缺失关键字段:\n%s", string(encDis))
	}

	// 3. 显式 Unset 态解码为 Unset 且重新编码时省略字段。
	unsetYAML := []byte(`version: 2
options:
  canonical_domains:
    state: unset
  canonicalize_permitted_cnames:
    state: unset
inventory: {}
`)
	docUnset, _, err := yamlcodec.DecodeConfigDocumentYAML(unsetYAML)
	if err != nil {
		t.Fatalf("DecodeConfigDocumentYAML(unset) 失败: %v", err)
	}
	lUnset, err := yamlcodec.DecodeOptionLayerDTO(docUnset.Options)
	if err != nil || !lUnset.IsUnset() {
		t.Fatalf("显式 state: unset 期望解码为 Unset OptionLayer: unset=%v err=%v", lUnset.IsUnset(), err)
	}
	if encDTO, err := yamlcodec.EncodeOptionLayerDTO(lUnset); err != nil || encDTO != nil {
		t.Fatalf("Unset OptionLayer 编码应返回 nil: dto=%+v err=%v", encDTO, err)
	}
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

// TestCanonicalizeAndForwardAgentFailClosedInvalidInputs 验证 5 项 canonicalize_* 与 ForwardAgentYAML
// 对所有非法判别式、越界数值、保留字走私及非标量 YAML 节点的严格失败关闭及双语渲染一致性。
func TestCanonicalizeAndForwardAgentFailClosedInvalidInputs(t *testing.T) {
	defer goleak.VerifyNone(t)
	cases := []struct {
		name string
		raw  string
	}{
		{"bad_canonicalize_hostname", "version: 2\noptions:\n  canonicalize_hostname: bogus\ninventory: {}\n"},
		{"neg_canonicalize_max_dots", "version: 2\noptions:\n  canonicalize_max_dots: -1\ninventory: {}\n"},
		{"over_canonicalize_max_dots", "version: 2\noptions:\n  canonicalize_max_dots: 65\ninventory: {}\n"},
		{"bad_canon_domains_state", "version: 2\noptions:\n  canonical_domains: { state: bogus }\ninventory: {}\n"},
		{"empty_canon_domains_set", "version: 2\noptions:\n  canonical_domains: { state: set, items: [] }\ninventory: {}\n"},
		{"disabled_canon_domains_with_items", "version: 2\noptions:\n  canonical_domains: { state: disabled, items: [corp.example] }\ninventory: {}\n"},
		{"unset_canon_domains_with_items", "version: 2\noptions:\n  canonical_domains: { state: unset, items: [corp.example] }\ninventory: {}\n"},
		{"smuggled_none_canon_domains", "version: 2\noptions:\n  canonical_domains: { state: set, items: [none] }\ninventory: {}\n"},
		{"whitespace_canon_domains", "version: 2\noptions:\n  canonical_domains: { state: set, items: [' corp.example '] }\ninventory: {}\n"},
		{"ip_canon_domains", "version: 2\noptions:\n  canonical_domains: { state: set, items: ['192.0.2.1'] }\ninventory: {}\n"},
		{"bad_cnames_state", "version: 2\noptions:\n  canonicalize_permitted_cnames: { state: bogus }\ninventory: {}\n"},
		{"empty_cnames_set", "version: 2\noptions:\n  canonicalize_permitted_cnames: { state: set }\ninventory: {}\n"},
		{"disabled_cnames_with_items", "version: 2\noptions:\n  canonicalize_permitted_cnames: { state: disabled, items: ['*.a:*.b'] }\ninventory: {}\n"},
		{"unset_cnames_with_items", "version: 2\noptions:\n  canonicalize_permitted_cnames: { state: unset, items: ['*.a:*.b'] }\ninventory: {}\n"},
		{"smuggled_none_cnames", "version: 2\noptions:\n  canonicalize_permitted_cnames: { state: set, items: [none] }\ninventory: {}\n"},
		{"whitespace_cnames", "version: 2\noptions:\n  canonicalize_permitted_cnames: { state: set, items: [' *.a:*.b '] }\ninventory: {}\n"},
		{"bad_rule_cnames", "version: 2\noptions:\n  canonicalize_permitted_cnames: { state: set, items: [missingcolon] }\ninventory: {}\n"},
		{"forward_agent_none", "version: 2\noptions:\n  forward_agent: none\ninventory: {}\n"},
		{"forward_agent_quoted_none", "version: 2\noptions:\n  forward_agent: \"none\"\ninventory: {}\n"},
		{"forward_agent_empty_str", "version: 2\noptions:\n  forward_agent: \"\"\ninventory: {}\n"},
		{"forward_agent_bad_env", "version: 2\noptions:\n  forward_agent: \"$1BAD\"\ninventory: {}\n"},
		{"forward_agent_bad_percent", "version: 2\noptions:\n  forward_agent: \"/bad/%Z.sock\"\ninventory: {}\n"},
		{"forward_agent_int", "version: 2\noptions:\n  forward_agent: 123\ninventory: {}\n"},
		{"forward_agent_seq", "version: 2\noptions:\n  forward_agent: [true]\ninventory: {}\n"},
		{"forward_agent_map", "version: 2\noptions:\n  forward_agent: { path: /tmp/a.sock }\ninventory: {}\n"},
	}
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
	// 直接验证 DecodeOptionLayerDTO 边界：MaxDots 越界返回 option.ErrInvalidOption。
	for _, badDots := range []int{-1, option.MaxCanonicalizeMaxDots + 1} {
		v := badDots
		if _, dErr := yamlcodec.DecodeOptionLayerDTO(&yamlcodec.OptionLayerDTO{CanonicalizeMaxDots: &v}); !errors.Is(dErr, option.ErrInvalidOption) {
			t.Fatalf("CanonicalizeMaxDots=%d 期望 ErrInvalidOption, 实际=%v", badDots, dErr)
		}
	}
}
