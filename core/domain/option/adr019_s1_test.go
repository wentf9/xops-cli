package option_test

import (
	jsonv2 "encoding/json/v2"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
)

// TestCanonicalizeMonoidCNAMEAndManagedClamp 验证 E1 5 项 Canonicalize* 幺半群律、CNAME 匹配与 OriginManaged 显式钳位。
func TestCanonicalizeMonoidCNAMEAndManagedClamp(t *testing.T) {
	assertCanonicalizeModeZeroAndParse(t)
	assertCanonicalDomainsMonoid(t)
	assertPermittedCNAMEsMonoidAndMatch(t)
	assertOriginManagedClampsCanonicalize(t)
}

func assertCanonicalizeModeZeroAndParse(t *testing.T) {
	t.Helper()
	var zero option.CanonicalizeMode
	if zero.IsSet() || zero.IsEnabled() || zero.String() != "" {
		t.Fatalf("零值 CanonicalizeMode 必须未设置且非启用: set=%v en=%v str=%q", zero.IsSet(), zero.IsEnabled(), zero.String())
	}
	if _, err := zero.MarshalText(); !errors.Is(err, option.ErrInvalidOption) {
		t.Fatalf("零值 CanonicalizeMode MarshalText 应返回 ErrInvalidOption，实际=%v", err)
	}
	for _, tc := range []struct {
		raw string
		exp option.CanonicalizeMode
		en  bool
	}{
		{"no", option.CanonicalizeNo, false},
		{"FALSE", option.CanonicalizeNo, false},
		{"yes", option.CanonicalizeYes, true},
		{"True", option.CanonicalizeYes, true},
		{"always", option.CanonicalizeAlways, true},
	} {
		got, err := option.ParseCanonicalizeMode(tc.raw)
		if err != nil || got != tc.exp || got.IsEnabled() != tc.en {
			t.Fatalf("ParseCanonicalizeMode(%q) 异常: got=%v en=%v err=%v", tc.raw, got, got.IsEnabled(), err)
		}
	}
	if _, err := option.ParseCanonicalizeMode("maybe"); !errors.Is(err, option.ErrInvalidOption) {
		t.Fatalf("非法 CanonicalizeMode 应拒绝，实际=%v", err)
	}
}

func assertCanonicalDomainsMonoid(t *testing.T) {
	t.Helper()
	u := option.UnsetCanonicalDomains()
	dis, err := option.ParseCanonicalDomains([]string{"none"})
	if err != nil || !dis.IsDisabled() || dis.String() != "none" {
		t.Fatalf("ParseCanonicalDomains(none) 异常: dis=%v err=%v", dis, err)
	}
	d1, err := option.ParseCanonicalDomains([]string{"Corp.Local.", "prod.internal", "corp.local"})
	if err != nil || !d1.IsSet() || !slices.Equal(d1.Items(), []string{"corp.local", "prod.internal"}) {
		t.Fatalf("CanonicalDomains 归一化/去重异常: items=%v err=%v", d1.Items(), err)
	}
	d2, err := option.NewCanonicalDomains("backup.example.com")
	if err != nil {
		t.Fatalf("NewCanonicalDomains 失败: %v", err)
	}
	if !u.Compose(d1).Equal(d1) || !d1.Compose(u).Equal(d1) || !dis.Compose(d1).Equal(dis) {
		t.Fatal("CanonicalDomains 幺半群单位元或 none 吸收律违例")
	}
	if !d1.Compose(d2).Compose(dis).Equal(d1.Compose(d2.Compose(dis))) {
		t.Fatal("CanonicalDomains 幺半群结合律违例")
	}
	for _, bad := range [][]string{{}, {"none", "a.b"}, {"192.0.2.1"}, {"bad_host.local"}, {"..a"}, {"."}, {"corp.local.."}} {
		if _, err := option.ParseCanonicalDomains(bad); !errors.Is(err, option.ErrInvalidOption) {
			t.Fatalf("非法 CanonicalDomains %v 应拒绝，实际=%v", bad, err)
		}
	}
	tooMany := make([]string, 33)
	for i := range tooMany {
		tooMany[i] = "d" + string(rune('a'+i%26)) + string(rune('a'+i/26)) + ".local"
	}
	if _, err := option.ParseCanonicalDomains(tooMany); !errors.Is(err, option.ErrInvalidOption) {
		t.Fatalf("超过 32 个 CanonicalDomains 应拒绝，实际=%v", err)
	}
}

func assertPermittedCNAMEsMonoidAndMatch(t *testing.T) {
	t.Helper()
	u := option.UnsetCanonicalizePermittedCNAMEs()
	dis, err := option.ParseCanonicalizePermittedCNAMEs([]string{"none"})
	if err != nil || !dis.IsDisabled() || dis.Permits("a.corp", "b.corp") {
		t.Fatalf("ParseCanonicalizePermittedCNAMEs(none) 异常: err=%v", err)
	}
	cs, err := option.ParseCanonicalizePermittedCNAMEs([]string{"*.corp.example,!bad.corp.example:*.prod.internal,app?.svc.local"})
	if err != nil || !cs.IsSet() {
		t.Fatalf("ParseCanonicalizePermittedCNAMEs 失败: err=%v", err)
	}
	if !cs.Permits("Web.Corp.Example.", "db01.prod.internal.") || !cs.Permits("web.corp.example", "app1.svc.local") {
		t.Fatal("合规 CNAME 放行规则应命中")
	}
	if cs.Permits("bad.corp.example", "db01.prod.internal") || cs.Permits("web.corp.example", "evil.external.com") {
		t.Fatal("取反规则或非白名单目标必须拒绝")
	}
	if !u.Compose(cs).Equal(cs) || !cs.Compose(u).Equal(cs) || !dis.Compose(cs).Equal(dis) {
		t.Fatal("CanonicalizePermittedCNAMEs 幺半群单位元或 none 吸收律违例")
	}
	for _, bad := range []string{"", "no-colon", ":*.b", "*.a:", "a:b:c", "*.a, :*.b", "!*.onlyneg:*.b", ".:*.b", "!.:*.b", "..:*.b", "!..:*.b", "a.example.com..:*.b", ".a.example.com.:*.b"} {
		if _, err := option.ParseCNAMEPermittedRule(bad); !errors.Is(err, option.ErrInvalidOption) {
			t.Fatalf("非法 CNAME 规则 %q 应拒绝，实际=%v", bad, err)
		}
	}
	assertPermittedCNAMETrailingDot(t)
	if _, err := option.ParseCanonicalizePermittedCNAMEs([]string{"none", "*.a:*.b"}); !errors.Is(err, option.ErrInvalidOption) {
		t.Fatalf("none 与规则混用应拒绝，实际=%v", err)
	}
}

func assertPermittedCNAMETrailingDot(t *testing.T) {
	t.Helper()
	// OpenSSH ssh -G 接受尾点 FQDN 模式：规范化剥离单尾点并去重、匹配无尾点/带尾点主机名。
	dotRule, err := option.ParseCNAMEPermittedRule("*.A.Example.Com.,!Bad.A.Example.Com.,*.a.example.com:*.B.Example.Com.")
	if err != nil || dotRule.String() != "*.a.example.com,!bad.a.example.com:*.b.example.com" {
		t.Fatalf("尾点 FQDN CNAME 规则解析/归一化异常: rule=%q err=%v", dotRule.String(), err)
	}
	if !dotRule.Matches("sub.a.example.com", "sub.b.example.com") || !dotRule.Matches("sub.a.example.com.", "sub.b.example.com.") ||
		dotRule.Matches("bad.a.example.com", "sub.b.example.com") {
		t.Fatal("尾点 FQDN CNAME 规则匹配语义异常")
	}
}

func assertOriginManagedClampsCanonicalize(t *testing.T) {
	t.Helper()
	ep, _ := netaddr.ParseEndpoint("app01.internal:22")
	canonLayer, err := option.ParseOptionLayer(
		"CanonicalizeHostname always",
		"CanonicalDomains corp.local prod.internal",
		"CanonicalizeMaxDots 4",
		"CanonicalizeFallbackLocal no",
		"CanonicalizePermittedCNAMEs *.a:*.b",
	)
	if err != nil {
		t.Fatalf("ParseOptionLayer(canon) 失败: %v", err)
	}
	if !canonLayer.FilterForNonOpenSSHOrigin().Equal(option.UnsetOptionLayer()) {
		t.Fatal("5 项 Canonicalize* 属 OptionClassTarget，FilterForNonOpenSSHOrigin 必须完整剔除")
	}
	// OriginManaged 在仅配置 Tier-3 全局 options 或 Tier-4 ~/.ssh/config 时，必须钳位禁用规范化，防多域凭据漂移。
	polManaged, err := option.ResolveEffectivePolicy(
		option.OriginManaged, ep, option.UnsetOptionLayer(), option.UnsetOptionLayer(), canonLayer, canonLayer,
	)
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy(OriginManaged) 失败: %v", err)
	}
	if polManaged.CanonicalizeHostname() != option.CanonicalizeNo ||
		!polManaged.CanonicalDomains().IsUnset() ||
		polManaged.CanonicalizeMaxDots() != option.DefaultCanonicalizeMaxDots ||
		!polManaged.CanonicalizeFallbackLocal() ||
		!polManaged.CanonicalizePermittedCNAMEs().IsUnset() {
		t.Fatalf("OriginManaged 未在节点级显式开启时必须钳位禁用全局与 Tier-4 规范化策略: mode=%v dom=%v dots=%d fb=%v cname=%v",
			polManaged.CanonicalizeHostname(), polManaged.CanonicalDomains(), polManaged.CanonicalizeMaxDots(),
			polManaged.CanonicalizeFallbackLocal(), polManaged.CanonicalizePermittedCNAMEs())
	}
	assertOriginManagedOptionsCanonicalDefaults(t, polManaged)
	assertOriginManagedNodeOptInCanonicalize(t, ep, canonLayer)
	raw, err := jsonv2.Marshal(polManaged, jsonv2.Deterministic(true))
	if err != nil {
		t.Fatalf("Marshal OriginManaged EffectivePolicy 失败: %v", err)
	}
	var rt option.EffectivePolicy
	if err := jsonv2.Unmarshal(raw, &rt); err != nil || !rt.Equal(polManaged) {
		t.Fatalf("OriginManaged EffectivePolicy JSON 往返失败: err=%v", err)
	}
	polVirt, err := option.ResolveEffectivePolicy(
		option.OriginOpenSSHVirtual, ep, option.UnsetOptionLayer(), option.UnsetOptionLayer(), option.UnsetOptionLayer(), canonLayer,
	)
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy(OriginOpenSSHVirtual) 失败: %v", err)
	}
	if polVirt.CanonicalizeHostname() != option.CanonicalizeAlways || polVirt.CanonicalizeMaxDots() != 4 || polVirt.CanonicalizeFallbackLocal() {
		t.Fatalf("OriginOpenSSHVirtual 应完整保留 Canonicalize* 策略")
	}
	inter := polVirt.ForIntermediateHop()
	if inter.CanonicalizeHostname() != option.CanonicalizeNo || !inter.CanonicalDomains().IsUnset() || !inter.CanonicalizePermittedCNAMEs().IsUnset() {
		t.Fatal("ForIntermediateHop 必须清除 Canonicalize* 策略")
	}
}

func assertOriginManagedOptionsCanonicalDefaults(t *testing.T, polManaged option.EffectivePolicy) {
	t.Helper()
	opts := polManaged.Options()
	if optMode, ok := opts.CanonicalizeHostname().Get(); !ok || optMode != option.CanonicalizeNo {
		t.Fatalf("OriginManaged pol.Options().CanonicalizeHostname() 应为 Some(CanonicalizeNo)，实际 ok=%v mode=%v", ok, optMode)
	}
	if optDots, ok := opts.CanonicalizeMaxDots().Get(); !ok || optDots != option.DefaultCanonicalizeMaxDots {
		t.Fatalf("OriginManaged pol.Options().CanonicalizeMaxDots() 应为 Some(%d)，实际 ok=%v dots=%d", option.DefaultCanonicalizeMaxDots, ok, optDots)
	}
	if optFB, ok := opts.CanonicalizeFallbackLocal().Get(); !ok || !optFB {
		t.Fatalf("OriginManaged pol.Options().CanonicalizeFallbackLocal() 应为 Some(true)，实际 ok=%v fb=%v", ok, optFB)
	}
}

func assertOriginManagedNodeOptInCanonicalize(t *testing.T, ep netaddr.Endpoint, canonLayer option.OptionLayer) {
	t.Helper()
	polManagedNodeOptIn, err := option.ResolveEffectivePolicy(
		option.OriginManaged, ep, option.UnsetOptionLayer(), canonLayer, option.UnsetOptionLayer(), canonLayer,
	)
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy(OriginManaged Tier-2 opt-in) 失败: %v", err)
	}
	if polManagedNodeOptIn.CanonicalizeHostname() != option.CanonicalizeAlways || polManagedNodeOptIn.CanonicalizeMaxDots() != 4 {
		t.Fatalf("OriginManaged 节点级 Tier-2 显式配置应生效: mode=%v dots=%d", polManagedNodeOptIn.CanonicalizeHostname(), polManagedNodeOptIn.CanonicalizeMaxDots())
	}
	assertOriginManagedTightenedCanonicalizeGate(t, ep, canonLayer)
}

func assertOriginManagedTightenedCanonicalizeGate(t *testing.T, ep netaddr.Endpoint, canonLayer option.OptionLayer) {
	t.Helper()
	noCanon := option.UnsetOptionLayer().WithCanonicalizeHostname(option.CanonicalizeNo)
	// 1. Tier-2 显式 CanonicalizeHostname=no 时不得被 CLI Tier-1 或 Tier-3/Tier-4 开启或泄露 CanonicalDomains。
	polT2No, err := option.ResolveEffectivePolicy(
		option.OriginManaged, ep, canonLayer, noCanon, canonLayer, canonLayer,
	)
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy(OriginManaged Tier-2 no) 失败: %v", err)
	}
	assertCanonicalizeClampedToDefault(t, "OriginManaged Tier-2=no + Tier-1/3/4=always", polT2No)

	// 2. 仅 CLI Tier-1 开启 CanonicalizeHostname（Tier-2 未开启）时仍必须钳位禁用。
	polT1Only, err := option.ResolveEffectivePolicy(
		option.OriginManaged, ep, canonLayer, option.UnsetOptionLayer(), option.UnsetOptionLayer(), option.UnsetOptionLayer(),
	)
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy(OriginManaged Tier-1 only) 失败: %v", err)
	}
	assertCanonicalizeClampedToDefault(t, "OriginManaged Tier-1 only", polT1Only)

	// 3. Tier-2 开启但 CLI Tier-1 显式关闭时，全部 Canonicalize* 字段钳位归零且 JSON 往返严格相等。
	polT1Disable, err := option.ResolveEffectivePolicy(
		option.OriginManaged, ep, noCanon, canonLayer, option.UnsetOptionLayer(), option.UnsetOptionLayer(),
	)
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy(OriginManaged Tier-2 yes + Tier-1 no) 失败: %v", err)
	}
	assertCanonicalizeClampedToDefault(t, "OriginManaged Tier-2=always + Tier-1=no", polT1Disable)
	rawDisable, err := jsonv2.Marshal(polT1Disable, jsonv2.Deterministic(true))
	if err != nil {
		t.Fatalf("Marshal polT1Disable 失败: %v", err)
	}
	var rtDisable option.EffectivePolicy
	if err := jsonv2.Unmarshal(rawDisable, &rtDisable); err != nil || !rtDisable.Equal(polT1Disable) {
		t.Fatalf("polT1Disable JSON 往返不一致: err=%v", err)
	}

	// 4. 反序列化携带 canonicalize_hostname=no 与非空 canonical_domains 的 OriginManaged JSON 必须钳位清除。
	polOptIn, err := option.ResolveEffectivePolicy(
		option.OriginManaged, ep, option.UnsetOptionLayer(), canonLayer, option.UnsetOptionLayer(), option.UnsetOptionLayer(),
	)
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy(OriginManaged opt-in) 失败: %v", err)
	}
	rawOptIn, err := jsonv2.Marshal(polOptIn, jsonv2.Deterministic(true))
	if err != nil {
		t.Fatalf("Marshal polOptIn 失败: %v", err)
	}
	tampered := strings.Replace(string(rawOptIn), `"canonicalize_hostname":"always"`, `"canonicalize_hostname":"no"`, 1)
	if tampered == string(rawOptIn) {
		t.Fatal("测试夹具未命中 canonicalize_hostname 字段")
	}
	var decoded option.EffectivePolicy
	if err := jsonv2.Unmarshal([]byte(tampered), &decoded); err != nil {
		t.Fatalf("Unmarshal tampered OriginManaged 失败: %v", err)
	}
	assertCanonicalizeClampedToDefault(t, "JSON Unmarshal OriginManaged canonicalize_hostname=no", decoded)
}

func assertCanonicalizeClampedToDefault(t *testing.T, label string, pol option.EffectivePolicy) {
	t.Helper()
	if pol.CanonicalizeHostname() != option.CanonicalizeNo ||
		!pol.CanonicalDomains().IsUnset() ||
		pol.CanonicalizeMaxDots() != option.DefaultCanonicalizeMaxDots ||
		!pol.CanonicalizeFallbackLocal() ||
		!pol.CanonicalizePermittedCNAMEs().IsUnset() {
		t.Fatalf("%s 必须钳位回默认禁用态: mode=%v dom=%v dots=%d fb=%v cname=%v",
			label, pol.CanonicalizeHostname(), pol.CanonicalDomains(), pol.CanonicalizeMaxDots(),
			pol.CanonicalizeFallbackLocal(), pol.CanonicalizePermittedCNAMEs())
	}
}

// TestForwardAgentSpecFourStateAndCompat 验证 A2 4 态 ForwardAgentSpec、渐进兼容 API 与 JSON 布尔/字符串双兼容编解码。
func TestForwardAgentSpecFourStateAndCompat(t *testing.T) {
	var zero option.ForwardAgentSpec
	if zero.IsValid() || zero.IsEnabled() || zero.Kind() != option.ForwardAgentUnset {
		t.Fatalf("零值 ForwardAgentSpec 必须无效且关闭: valid=%v en=%v kind=%v", zero.IsValid(), zero.IsEnabled(), zero.Kind())
	}
	assertForwardAgentParseAndMethods(t)
	assertForwardAgentLayerCompatAndJSON(t)
}

func assertForwardAgentParseAndMethods(t *testing.T) {
	t.Helper()
	dis, err := option.ParseForwardAgent("no")
	if err != nil || !dis.IsDisabled() || dis.IsEnabled() || dis.String() != "no" {
		t.Fatalf("ParseForwardAgent(no) 异常: %v %v", dis, err)
	}
	def, err := option.ParseForwardAgent("YES")
	if err != nil || !def.IsDefault() || !def.IsEnabled() || def.String() != "yes" {
		t.Fatalf("ParseForwardAgent(YES) 异常: %v %v", def, err)
	}
	envSpec, err := option.ParseForwardAgent("$CUSTOM_AGENT_SOCK")
	if err != nil || !envSpec.IsCustomPath() || !envSpec.IsEnabled() || !envSpec.IsEnvVar() || envSpec.EnvVarName() != "CUSTOM_AGENT_SOCK" {
		t.Fatalf("ParseForwardAgent($ENV) 异常: %v %v", envSpec, err)
	}
	pathSpec, err := option.ParseForwardAgent("~/.ssh/corp-agent.sock")
	if err != nil || !pathSpec.IsCustomPath() || !pathSpec.IsEnabled() || pathSpec.IsEnvVar() || pathSpec.Path() != "~/.ssh/corp-agent.sock" {
		t.Fatalf("ParseForwardAgent(path) 异常: %v %v", pathSpec, err)
	}
	tplSpec, err := option.ParseForwardAgent("${XDG_RUNTIME_DIR}/ssh-agent.sock")
	if err != nil || !tplSpec.IsCustomPath() || !tplSpec.IsEnabled() || tplSpec.IsEnvVar() {
		t.Fatalf("ParseForwardAgent(${ENV}/path) 异常: %v %v", tplSpec, err)
	}
	for _, bad := range []string{"", "none", "$1BAD", "${1BAD}", "${UNCLOSED", "/bad/%Z.sock", "/bad\npath"} {
		if _, err := option.ParseForwardAgent(bad); !errors.Is(err, option.ErrInvalidOption) {
			t.Fatalf("非法 ForwardAgent %q 应拒绝，实际=%v", bad, err)
		}
	}
}

func assertForwardAgentLayerCompatAndJSON(t *testing.T) {
	t.Helper()
	pathSpec, _ := option.ParseForwardAgent("/run/user/1000/corp.sock")
	lBoolTrue := option.UnsetOptionLayer().WithForwardAgent(true)
	lBoolFalse := option.UnsetOptionLayer().WithForwardAgent(false)
	lCustom := option.UnsetOptionLayer().WithForwardAgentSpec(pathSpec)

	if v, ok := lBoolTrue.ForwardAgent().Get(); !ok || !v {
		t.Fatal("WithForwardAgent(true) 兼容访问器应返回 Some(true)")
	}
	if v, ok := lBoolFalse.ForwardAgent().Get(); !ok || v {
		t.Fatal("WithForwardAgent(false) 兼容访问器应返回 Some(false)")
	}
	if v, ok := lCustom.ForwardAgent().Get(); !ok || !v {
		t.Fatal("CustomPath 在 bool 兼容视图中应映射为 Some(true)")
	}
	if sp, ok := lCustom.ForwardAgentSpec().Get(); !ok || !sp.Equal(pathSpec) {
		t.Fatal("ForwardAgentSpec 访问器未保留 CustomPath")
	}
	// JSON 兼容解码旧 bool（true/false）与字符串形式，并拒绝非法 JSON 类型。
	for _, tc := range []struct {
		raw  string
		kind option.ForwardAgentKind
		en   bool
	}{
		{`{"forward_agent":true}`, option.ForwardAgentDefault, true},
		{`{"forward_agent":false}`, option.ForwardAgentDisabled, false},
		{`{"forward_agent":"yes"}`, option.ForwardAgentDefault, true},
		{`{"forward_agent":"no"}`, option.ForwardAgentDisabled, false},
		{`{"forward_agent":"$MY_SOCK"}`, option.ForwardAgentCustomPath, true},
		{`{"forward_agent":"/tmp/agent.sock"}`, option.ForwardAgentCustomPath, true},
	} {
		var dec option.OptionLayer
		if err := jsonv2.Unmarshal([]byte(tc.raw), &dec); err != nil {
			t.Fatalf("解码 %s 失败: %v", tc.raw, err)
		}
		sp, ok := dec.ForwardAgentSpec().Get()
		if !ok || sp.Kind() != tc.kind || sp.IsEnabled() != tc.en {
			t.Fatalf("解码 %s 语义异常: ok=%v kind=%v en=%v", tc.raw, ok, sp.Kind(), sp.IsEnabled())
		}
	}
	var badLayer option.OptionLayer
	if err := jsonv2.Unmarshal([]byte(`{"forward_agent":123}`), &badLayer); !errors.Is(err, option.ErrInvalidOption) {
		t.Fatalf("非 bool/string 的 forward_agent JSON 应拒绝，实际=%v", err)
	}
}

// TestOriginAdHocDualStateTier4Matrix 验证 E2 四格裁剪矩阵（OriginOpenSSHVirtual / CLI OriginAdHoc / MCP OriginAdHoc / OriginManaged）。
func TestOriginAdHocDualStateTier4Matrix(t *testing.T) {
	ep, _ := netaddr.ParseEndpoint("10.0.0.5:22")
	t4, err := option.ParseOptionLayer(
		"User alice",
		"Port 2222",
		"ProxyCommand ssh -W %h:%p bastion.internal",
		"ForwardAgent /tmp/corp-agent.sock",
		"PermitLocalCommand yes",
		"LocalCommand echo %T",
		"ControlMaster auto",
		"ControlPath ~/.xops/cm-%C",
		"CanonicalizeHostname yes",
		"CanonicalDomains corp.local",
		"BatchMode yes",
	)
	if err != nil {
		t.Fatalf("ParseOptionLayer(t4) 失败: %v", err)
	}
	assertFullTier4Pol(t, "OriginOpenSSHVirtual", mustResolveOpts(t, option.OriginOpenSSHVirtual, ep, t4, option.PolicyResolveOptions{}))
	assertFullTier4Pol(t, "OriginAdHoc(AllowFull=true)", mustResolveOpts(t, option.OriginAdHoc, ep, t4, option.PolicyResolveOptions{AllowFullAdHocTier4: true}))
	assertFilteredTier4Pol(t, "OriginAdHoc(default false)", mustResolveOpts(t, option.OriginAdHoc, ep, t4, option.PolicyResolveOptions{}))
	assertFilteredTier4Pol(t, "OriginManaged(AllowFull=true 仍须受限)", mustResolveOpts(t, option.OriginManaged, ep, t4, option.PolicyResolveOptions{AllowFullAdHocTier4: true}))

	// 默认 ResolveEffectivePolicy 与 AllowFullAdHocTier4=false 完全一致（零值安全失败关闭）。
	polDefault, err := option.ResolveEffectivePolicy(option.OriginAdHoc, ep, option.UnsetOptionLayer(), option.UnsetOptionLayer(), option.UnsetOptionLayer(), t4)
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy(OriginAdHoc) 失败: %v", err)
	}
	assertFilteredTier4Pol(t, "ResolveEffectivePolicy(OriginAdHoc)", polDefault)
}

func mustResolveOpts(t *testing.T, origin option.OriginKind, ep netaddr.Endpoint, t4 option.OptionLayer, opts option.PolicyResolveOptions) option.EffectivePolicy {
	t.Helper()
	pol, err := option.ResolveEffectivePolicyWithOptions(origin, ep, option.UnsetOptionLayer(), option.UnsetOptionLayer(), option.UnsetOptionLayer(), t4, opts)
	if err != nil {
		t.Fatalf("ResolveEffectivePolicyWithOptions(%s) 失败: %v", origin, err)
	}
	return pol
}

func assertFullTier4Pol(t *testing.T, label string, pol option.EffectivePolicy) {
	t.Helper()
	if pol.Endpoint().Port() != 2222 || !pol.ForwardAgent() || !pol.ForwardAgentSpec().IsCustomPath() ||
		!pol.PermitLocalCommand() || !pol.LocalCommand().IsSome() || !pol.BatchMode() ||
		pol.CanonicalizeHostname() != option.CanonicalizeYes || !pol.Control().IsEnabled() {
		t.Fatalf("%s 应完整继承 Tier-4 全部选项", label)
	}
	if _, ok := pol.Proxy().(*option.ProxyCommandSpec); !ok {
		t.Fatalf("%s 应继承 Tier-4 ProxyCommand", label)
	}
}

func assertFilteredTier4Pol(t *testing.T, label string, pol option.EffectivePolicy) {
	t.Helper()
	if pol.Endpoint().Port() != 22 || pol.ForwardAgent() || pol.PermitLocalCommand() ||
		pol.LocalCommand().IsSome() || pol.BatchMode() || pol.CanonicalizeHostname() != option.CanonicalizeNo {
		t.Fatalf("%s 必须裁剪 Tier-4 的 Target/Auth/Forward/Session/LocalExec/Canonicalize", label)
	}
	if !option.EqualProxyRoute(pol.Proxy(), option.NewProxyUnset()) {
		t.Fatalf("%s 必须裁剪 Tier-4 ProxyCommand", label)
	}
	if !pol.Control().IsEnabled() {
		t.Fatalf("%s 应保留 Tier-4 OptionClassMux (ControlMaster/ControlPath)", label)
	}
}

// TestTwoStageZeroShellCommandParser 验证 E3+C2 两阶段零 Shell 解析器（元字符拦截、引号上下文、exec 剥离、单遍防注入与 %T 边界）。
func TestTwoStageZeroShellCommandParser(t *testing.T) {
	assertStage1ShellMetaBlocked(t)
	assertStage1ExecStripAndQuotes(t)
	assertWholeLineCommandParityWithStage1(t)
	assertBackslashWindowsUNCAndRootHome(t)
	assertStage2NoResplitAndNoDoubleExpand(t)
	assertTunnelTokenLocalOnlyAndExecutable(t)
}

func testTokenCtx() option.TokenContext {
	return option.TokenContext{
		LocalHost: "workstation.corp.local", TargetHost: "db01.internal", Port: 2222,
		RemoteUser: "deploy", OriginalHost: "db01", LocalUser: "alice", LocalUID: "1000",
		HomeDir: "/home/alice smith", JumpHost: "bastion.corp", TunnelDevice: "tun0",
	}
}

func mustProxyCmd(t *testing.T, raw string) option.SanitizedCmd {
	t.Helper()
	cmd, err := option.NewProxySanitizedCmd(raw)
	if err != nil {
		t.Fatalf("NewProxySanitizedCmd(%q) 失败: %v", raw, err)
	}
	return cmd
}

func mustLocalCmd(t *testing.T, raw string) option.SanitizedCmd {
	t.Helper()
	cmd, err := option.NewLocalSanitizedCmd(raw)
	if err != nil {
		t.Fatalf("NewLocalSanitizedCmd(%q) 失败: %v", raw, err)
	}
	return cmd
}

func assertStage1ShellMetaBlocked(t *testing.T) {
	t.Helper()
	cases := []struct {
		raw  string
		meta string
	}{
		{"nc %h %p | logger", "|"},
		{"nc %h %p && echo ok", "&&"},
		{"nc %h %p || true", "||"},
		{"echo hi; id", ";"},
		{"echo hi > /tmp/out", ">"},
		{"cat < /etc/passwd", "<"},
		{"echo `whoami`", "`"},
		{"echo $(whoami)", "$("},
		{"sleep 1 &", "&"},
	}
	for _, tc := range cases {
		_, err := option.ParseProxyCommandTemplate(mustProxyCmd(t, tc.raw))
		if !errors.Is(err, option.ErrInvalidProxyRoute) {
			t.Fatalf("ProxyCommand(%q) 期望包装 ErrInvalidProxyRoute，实际=%v", tc.raw, err)
		}
		assertShellMetaDiagnostic(t, err, tc.meta)

		_, err = option.ParseLocalCommandTemplate(mustLocalCmd(t, tc.raw))
		if !errors.Is(err, option.ErrInvalidOption) {
			t.Fatalf("LocalCommand(%q) 期望包装 ErrInvalidOption，实际=%v", tc.raw, err)
		}
		assertShellMetaDiagnostic(t, err, tc.meta)
	}
	// 显式包装为 sh -c '...' 时单引号内元字符允许通过阶段 1 与阶段 2。
	argv, err := option.ExpandProxyCommand(mustProxyCmd(t, "sh -c 'nc %h %p | cat'"), testTokenCtx(), nil)
	if err != nil || !slices.Equal(argv, []string{"sh", "-c", "nc db01.internal 2222 | cat"}) {
		t.Fatalf("显式 sh -c '...' 应通过两阶段解析: argv=%q err=%v", argv, err)
	}
}

func assertShellMetaDiagnostic(t *testing.T, err error, meta string) {
	t.Helper()
	node, ok := i18n.InspectNode(err)
	if !ok || node.Message.ID() != i18n.KeyOptionShellMetaForbidden {
		t.Fatalf("期望结构化消息 ID=%s，实际 ok=%v err=%v", i18n.KeyOptionShellMetaForbidden, ok, err)
	}
	if !strings.Contains(err.Error(), "sh -c") || !strings.Contains(err.Error(), meta) {
		t.Fatalf("错误诊断应包含元字符 %q 及 sh -c 建议，实际=%q", meta, err.Error())
	}
}

func assertStage1ExecStripAndQuotes(t *testing.T) {
	t.Helper()
	ctx := testTokenCtx()
	env := func(k string) (string, bool) {
		m := map[string]string{"PROXY": "gw.corp", "ARG": "two words $OTHER %h"}
		v, ok := m[k]
		return v, ok
	}
	// 行首未加引号 exec 剥离（仅当后续仍有词元）。
	got, err := option.ExpandProxyCommand(mustProxyCmd(t, "exec ssh -W %h:%p $PROXY"), ctx, env)
	if err != nil || !slices.Equal(got, []string{"ssh", "-W", "db01.internal:2222", "gw.corp"}) {
		t.Fatalf("行首裸 exec 剥离异常: got=%q err=%v", got, err)
	}
	// 加引号的 'exec' / "exec"、大写 EXEC 与单独 exec 均不得被剥离。
	for _, tc := range []struct {
		raw  string
		want []string
	}{
		{`'exec' ssh -W %h:%p gw`, []string{"exec", "ssh", "-W", "db01.internal:2222", "gw"}},
		{`"exec" ssh -W %h:%p gw`, []string{"exec", "ssh", "-W", "db01.internal:2222", "gw"}},
		{`EXEC ssh -W %h:%p gw`, []string{"EXEC", "ssh", "-W", "db01.internal:2222", "gw"}},
		{`exec`, []string{"exec"}},
	} {
		argv, err := option.ExpandProxyCommand(mustProxyCmd(t, tc.raw), ctx, env)
		if err != nil || !slices.Equal(argv, tc.want) {
			t.Fatalf("ExpandProxyCommand(%q) 异常: got=%q want=%q err=%v", tc.raw, argv, tc.want, err)
		}
	}
	// 双引号内保留 Windows 路径反斜杠且允许 \" / \\ / \$，单引号内禁止 $VAR 与 ~ 展开但保留 % 展开。
	argv, err := option.ExpandLocalCommand(mustLocalCmd(t, `"C:\Program Files\bin\tool.exe" "\$KEEP" '$PROXY' '~/lit' ~/bin/%u`), ctx, env)
	want := []string{`C:\Program Files\bin\tool.exe`, `$KEEP`, `$PROXY`, `~/lit`, `/home/alice smith/bin/alice`}
	if err != nil || !slices.Equal(argv, want) {
		t.Fatalf("引号/转义/波浪号展开异常: got=%q want=%q err=%v", argv, want, err)
	}
}

func assertStage2NoResplitAndNoDoubleExpand(t *testing.T) {
	t.Helper()
	ctx := testTokenCtx()
	ctx.HomeDir = "/home/alice $EVIL %p"
	env := func(k string) (string, bool) {
		m := map[string]string{"EVIL": "PWNED", "VAL": "alpha beta $EVIL %h", "BAD": "bad\nline"}
		v, ok := m[k]
		return v, ok
	}
	// %d 展开结果包含空格、$EVIL 与 %p：绝不二次分词、绝不二次展开 $EVIL 或 %p！
	argv, err := option.ExpandLocalCommand(mustLocalCmd(t, `notify --home=%d --env=${VAL} ~`), ctx, env)
	want := []string{"notify", "--home=/home/alice $EVIL %p", "--env=alpha beta $EVIL %h", "/home/alice $EVIL %p"}
	if err != nil || !slices.Equal(argv, want) {
		t.Fatalf("单遍无重叠展开违例: got=%q want=%q err=%v", argv, want, err)
	}
	// 环境变量含控制字符或畸形 ${...} 必须失败关闭。
	for _, bad := range []string{"echo $BAD", "echo ${}", "echo ${1INVALID}", "echo ${UNCLOSED"} {
		if _, err := option.ExpandLocalCommand(mustLocalCmd(t, bad), ctx, env); !errors.Is(err, option.ErrInvalidOption) {
			t.Fatalf("非法环境展开 %q 应拒绝，实际=%v", bad, err)
		}
	}
}

func assertTunnelTokenLocalOnlyAndExecutable(t *testing.T) {
	t.Helper()
	ctx := testTokenCtx()
	// LocalCommand 放行 %T，ProxyCommand 严格拒绝 %T。
	argv, err := option.ExpandLocalCommand(mustLocalCmd(t, "ip link set %T up"), ctx, nil)
	if err != nil || !slices.Equal(argv, []string{"ip", "link", "set", "tun0", "up"}) {
		t.Fatalf("LocalCommand %%T 展开失败: argv=%q err=%v", argv, err)
	}
	if _, err := option.ParseProxyCommandTemplate(mustLocalCmd(t, "nc %h %p %T")); !errors.Is(err, option.ErrInvalidProxyRoute) {
		t.Fatalf("ProxyCommand 必须拒绝 %%T，实际=%v", err)
	}
	if _, err := option.ParseProxyCommand("nc %h %p %T"); !errors.Is(err, option.ErrInvalidProxyRoute) {
		t.Fatalf("ParseProxyCommand 必须拒绝 %%T，实际=%v", err)
	}
	// LocalCommand %T 在 TunnelDevice 为空或含控制字符时失败关闭。
	ctxEmptyTun := ctx
	ctxEmptyTun.TunnelDevice = ""
	if _, err := option.ExpandLocalCommand(mustLocalCmd(t, "ip link set %T up"), ctxEmptyTun, nil); !errors.Is(err, option.ErrInvalidPercentInput) {
		t.Fatalf("空 TunnelDevice 展开 %%T 应返回 ErrInvalidPercentInput，实际=%v", err)
	}
	ctxBadTun := ctx
	ctxBadTun.TunnelDevice = "tun0\nrm"
	if _, err := option.ExpandLocalCommand(mustLocalCmd(t, "ip link set %T up"), ctxBadTun, nil); !errors.Is(err, option.ErrInvalidPercentInput) {
		t.Fatalf("含控制字符 TunnelDevice 应返回 ErrInvalidPercentInput，实际=%v", err)
	}
	// ExpandExecutable 仅展开 arg0（租约前冻结可执行文件）且 parse/expand 全路径禁止 arg0 含 %T。
	tpl, err := option.ParseLocalCommandTemplate(mustLocalCmd(t, "~/bin/setup-tun %T %h"))
	if err != nil {
		t.Fatalf("ParseLocalCommandTemplate 失败: %v", err)
	}
	arg0, err := tpl.ExpandExecutable(ctxEmptyTun, nil)
	if err != nil || arg0 != "/home/alice smith/bin/setup-tun" {
		t.Fatalf("ExpandExecutable 应在 TunnelDevice 尚未就绪时成功解析 arg0: arg0=%q err=%v", arg0, err)
	}
	assertLocalCommandArg0RejectsTunnelToken(t, ctx)
}

func assertLocalCommandArg0RejectsTunnelToken(t *testing.T, ctx option.TokenContext) {
	t.Helper()
	for _, badArg0 := range []string{
		"/bin/%T arg",
		"/usr/local/bin/hook-%T %h",
		"exec /usr/local/bin/hook-%T %h",
		`"/bin/%T" arg`,
		`'/bin/%T' arg`,
	} {
		if _, err := option.NewLocalSanitizedCmd(badArg0); !errors.Is(err, option.ErrInvalidOption) || !errors.Is(err, option.ErrInvalidPercentInput) {
			t.Fatalf("NewLocalSanitizedCmd(%q) 必须拒绝 arg0 含 %%T，实际=%v", badArg0, err)
		}
		if _, err := option.ParseOption("LocalCommand " + badArg0); !errors.Is(err, option.ErrInvalidOption) || !errors.Is(err, option.ErrInvalidPercentInput) {
			t.Fatalf("ParseOption(LocalCommand %q) 必须拒绝 arg0 含 %%T，实际=%v", badArg0, err)
		}
	}
	// 字面 %%T 在 arg0 中合法（展开为字面 %T），且加引号的 "exec" 作为 arg0 后参数放行 %T。
	litArgv, err := option.ExpandLocalCommand(mustLocalCmd(t, `/bin/hook-%%T %T`), ctx, nil)
	if err != nil || !slices.Equal(litArgv, []string{"/bin/hook-%T", "tun0"}) {
		t.Fatalf("arg0 字面 %%%%T 展开异常: argv=%q err=%v", litArgv, err)
	}
	quotedExecArgv, err := option.ExpandLocalCommand(mustLocalCmd(t, `"exec" %T`), ctx, nil)
	if err != nil || !slices.Equal(quotedExecArgv, []string{"exec", "tun0"}) {
		t.Fatalf(`加引号 "exec" %%T 展开异常: argv=%q err=%v`, quotedExecArgv, err)
	}
}

func assertWholeLineCommandParityWithStage1(t *testing.T) {
	t.Helper()
	ctx := testTokenCtx()
	env := func(k string) (string, bool) {
		m := map[string]string{"FOO": "EXPANDED", "HOME": "/home/ops"}
		v, ok := m[k]
		return v, ok
	}
	proxyCases := []struct {
		directive string
		wantRaw   string
		wantArgv  []string
	}{
		{`ProxyCommand "/opt/my proxy/bin"`, `"/opt/my proxy/bin"`, []string{"/opt/my proxy/bin"}},
		{`ProxyCommand "a\"b"`, `"a\"b"`, []string{`a"b`}},
		{`ProxyCommand echo \"hi\"`, `echo \"hi\"`, []string{"echo", `"hi"`}},
		{`ProxyCommand "a b"c %h`, `"a b"c %h`, []string{"a bc", "db01.internal"}},
		{`ProxyCommand "none"`, `"none"`, []string{"none"}},
	}
	for _, tc := range proxyCases {
		opt, err := option.ParseOption(tc.directive)
		if err != nil || opt.RawValue() != tc.wantRaw {
			t.Fatalf("ParseOption(%q) 失败或剥离引号: raw=%q err=%v", tc.directive, opt.RawValue(), err)
		}
		pc, ok := opt.Layer().Proxy().(*option.ProxyCommandSpec)
		if !ok {
			t.Fatalf("ParseOption(%q) 期望 ProxyCommandSpec，实际=%T", tc.directive, opt.Layer().Proxy())
		}
		argv, err := option.ExpandProxyCommand(pc.Command(), ctx, env)
		if err != nil || !slices.Equal(argv, tc.wantArgv) {
			t.Fatalf("ExpandProxyCommand(%q) 异常: got=%q want=%q err=%v", tc.directive, argv, tc.wantArgv, err)
		}
	}
	assertWholeLineLocalAndRemoteParity(t, ctx, env)
}

func assertWholeLineLocalAndRemoteParity(t *testing.T, ctx option.TokenContext, env func(string) (string, bool)) {
	t.Helper()
	localCases := []struct {
		directive string
		wantRaw   string
		wantArgv  []string
	}{
		{`LocalCommand "/Users/alice/My Scripts/notify.sh"`, `"/Users/alice/My Scripts/notify.sh"`, []string{"/Users/alice/My Scripts/notify.sh"}},
		{`LocalCommand '$FOO'`, `'$FOO'`, []string{"$FOO"}},
		{`LocalCommand '/opt/a;b/hook.sh'`, `'/opt/a;b/hook.sh'`, []string{"/opt/a;b/hook.sh"}},
		{`LocalCommand "/opt/a&b/hook.sh"`, `"/opt/a&b/hook.sh"`, []string{"/opt/a&b/hook.sh"}},
		{`LocalCommand "$HOME"/bin/setup.sh %T`, `"$HOME"/bin/setup.sh %T`, []string{"/home/ops/bin/setup.sh", "tun0"}},
		{`LocalCommand echo it\'s`, `echo it\'s`, []string{"echo", "it's"}},
	}
	for _, tc := range localCases {
		opt, err := option.ParseOption(tc.directive)
		if err != nil || opt.RawValue() != tc.wantRaw {
			t.Fatalf("ParseOption(%q) 失败或剥离引号: raw=%q err=%v", tc.directive, opt.RawValue(), err)
		}
		lc, hasLC := opt.Layer().LocalCommand().Get()
		if !hasLC {
			t.Fatalf("ParseOption(%q) 缺失 LocalCommand", tc.directive)
		}
		argv, err := option.ExpandLocalCommand(lc, ctx, env)
		if err != nil || !slices.Equal(argv, tc.wantArgv) {
			t.Fatalf("ExpandLocalCommand(%q) 异常: got=%q want=%q err=%v", tc.directive, argv, tc.wantArgv, err)
		}
	}
	// RemoteCommand 同样保留整行原样（含远端 Shell 元字符与单令牌引号）。
	for _, tc := range [][2]string{
		{`RemoteCommand echo hi; id`, `echo hi; id`},
		{`RemoteCommand '/opt/my script.sh'`, `'/opt/my script.sh'`},
		{`RemoteCommand echo it\'s`, `echo it\'s`},
	} {
		opt, err := option.ParseOption(tc[0])
		if err != nil || opt.RawValue() != tc[1] {
			t.Fatalf("ParseOption(%q) 异常: raw=%q want=%q err=%v", tc[0], opt.RawValue(), tc[1], err)
		}
	}
}

func assertBackslashWindowsUNCAndRootHome(t *testing.T) {
	t.Helper()
	ctx := testTokenCtx()
	env := func(k string) (string, bool) {
		if k == "PROXY" {
			return "gw.corp", true
		}
		return "", false
	}
	// 1. '%' 非反斜杠可转义字符：Windows 路径 C:\Users\%r\... 保留 '\' 且展开 %r；echo \%%T 与原始校验一致，绝不展开 %T。
	proxyCases := []struct {
		raw  string
		want []string
	}{
		{`C:\Users\%r\bin\connect.exe %h %p`, []string{`C:\Users\deploy\bin\connect.exe`, "db01.internal", "2222"}},
		{`echo \%%T \%%h`, []string{"echo", `\%T`, `\%h`}},
		{`\\server\share\proxy.exe %h %p`, []string{`\\server\share\proxy.exe`, "db01.internal", "2222"}},
	}
	for _, tc := range proxyCases {
		argv, err := option.ExpandProxyCommand(mustProxyCmd(t, tc.raw), ctx, env)
		if err != nil || !slices.Equal(argv, tc.want) {
			t.Fatalf("ExpandProxyCommand(%q) 异常: got=%q want=%q err=%v", tc.raw, argv, tc.want, err)
		}
	}
	if _, err := option.NewProxySanitizedCmd(`echo \%`); !errors.Is(err, option.ErrInvalidPercentInput) {
		t.Fatalf(`NewProxySanitizedCmd(echo \%%) 应拒绝孤立 %%，实际=%v`, err)
	}
	if _, err := option.NewLocalSanitizedCmd(`printf \%s %h`); !errors.Is(err, option.ErrInvalidPercentInput) {
		t.Fatalf(`NewLocalSanitizedCmd(printf %%s) 应拒绝非法 %%s，实际=%v`, err)
	}
	assertWindowsTildeUNCAndRootHomeLocal(t, ctx, env)
}

func assertWindowsTildeUNCAndRootHomeLocal(t *testing.T, ctx option.TokenContext, env func(string) (string, bool)) {
	t.Helper()
	// 2. '~' 仅在词元首部允许反斜杠转义；Windows 路径中段 \~\ 与 UNC 前缀均保持完整；POSIX \\ 转义语义保持完整。
	localCases := []struct {
		raw  string
		want []string
	}{
		{`C:\Temp\~work\tool.exe %T`, []string{`C:\Temp\~work\tool.exe`, "tun0"}},
		{`echo \~/foo \~ a\~b`, []string{"echo", "~/foo", "~", `a\~b`}},
		{`\\.\pipe\hook.exe %T`, []string{`\\.\pipe\hook.exe`, "tun0"}},
		{`\\?\C:\Tools\hook.exe %h`, []string{`\\?\C:\Tools\hook.exe`, "db01.internal"}},
		{`echo \\ \\"hi" \\'lo' \\$PROXY \\foo\ bar`, []string{"echo", `\`, `\hi`, `\lo`, `\gw.corp`, `\foo bar`}},
	}
	for _, tc := range localCases {
		argv, err := option.ExpandLocalCommand(mustLocalCmd(t, tc.raw), ctx, env)
		if err != nil || !slices.Equal(argv, tc.want) {
			t.Fatalf("ExpandLocalCommand(%q) 异常: got=%q want=%q err=%v", tc.raw, argv, tc.want, err)
		}
	}
	if _, err := option.ParseProxyCommandTemplate(mustProxyCmd(t, `echo \\; id`)); !errors.Is(err, option.ErrInvalidProxyRoute) {
		t.Fatalf(`echo \\; id 应仍被阶段 1 拦截未加引号分号，实际=%v`, err)
	}
	// 3. HomeDir=="/" 与 Windows 盘根 HomeDir==`C:\` 展开 ~/foo 或 ~\foo 不得产生双分隔符。
	rootCtx := ctx
	rootCtx.HomeDir = "/"
	argvRoot, err := option.ExpandLocalCommand(mustLocalCmd(t, `~/foo ~/ ~`), rootCtx, nil)
	if err != nil || !slices.Equal(argvRoot, []string{"/foo", "/", "/"}) {
		t.Fatalf("HomeDir==\"/\" 展开异常: got=%q err=%v", argvRoot, err)
	}
	winRootCtx := ctx
	winRootCtx.HomeDir = `C:\`
	argvWinRoot, err := option.ExpandLocalCommand(mustLocalCmd(t, `~\bin\tool.exe`), winRootCtx, nil)
	if err != nil || !slices.Equal(argvWinRoot, []string{`C:\bin\tool.exe`}) {
		t.Fatalf("HomeDir==`C:\\` 展开异常: got=%q err=%v", argvWinRoot, err)
	}
}
