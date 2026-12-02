package invval

import (
	jsonv2 "encoding/json/v2"
	"errors"
	"strings"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
)

func mustSecretRefInvval(t *testing.T, store, item string) secret.Ref {
	t.Helper()
	ref, err := secret.NewRef(store, item)
	if err != nil {
		t.Fatalf("secret.NewRef(%q, %q): %v", store, item, err)
	}
	return ref
}

func mustPrefixInvval(t *testing.T, raw string) netaddr.IPPrefix {
	t.Helper()
	p, err := netaddr.ParseIPPrefix(raw)
	if err != nil {
		t.Fatalf("ParseIPPrefix(%q): %v", raw, err)
	}
	return p
}

func mustHostInvval(t *testing.T, raw string) netaddr.CanonicalHost {
	t.Helper()
	h, err := netaddr.ParseCanonicalHost(raw)
	if err != nil {
		t.Fatalf("ParseCanonicalHost(%q): %v", raw, err)
	}
	return h
}

func TestProfileIDAndProfileValidation(t *testing.T) {
	pid, err := ParseProfileID("prod-bastion")
	if err != nil || !pid.IsValid() || pid.String() != "prod-bastion" {
		t.Fatalf("ParseProfileID 合法输入失败: pid=%q err=%v", pid, err)
	}
	if got, ok := TryParseProfileID("base_corp"); !ok || !got.IsValid() || got.Compare(pid) >= 0 {
		t.Fatalf("TryParseProfileID 异常: got=%q ok=%v", got, ok)
	}
	rawTxt, err := pid.MarshalText()
	var rtPID ProfileID
	if err != nil || rtPID.UnmarshalText(rawTxt) != nil || !rtPID.Equal(pid) {
		t.Fatalf("ProfileID 文本往返失败: raw=%q err=%v", rawTxt, err)
	}
	for _, bad := range []string{"", "none", "10.0.0.1", "openssh:gw", ".bad", "a/b"} {
		if _, err := ParseProfileID(bad); !errors.Is(err, ErrInvalidID) {
			t.Fatalf("ParseProfileID(%q) 期望 ErrInvalidID，实际=%v", bad, err)
		}
		if p, ok := TryParseProfileID(bad); ok || p.IsValid() {
			t.Fatalf("TryParseProfileID(%q) 应失败关闭", bad)
		}
	}
	assertProfileConstraintsAndJSON(t, pid)
}

func assertProfileConstraintsAndJSON(t *testing.T, pid ProfileID) {
	t.Helper()
	var zeroProf Profile
	if zeroProf.IsValid() || !zeroProf.IsZero() || zeroProf.ID().IsValid() || zeroProf.IdentityRef().IsSome() {
		t.Fatal("零值 Profile 必须失败关闭")
	}
	if _, err := jsonv2.Marshal(zeroProf); !errors.Is(err, ErrInvalidProfile) {
		t.Fatalf("零值 Profile JSON 编码期望 ErrInvalidProfile，实际=%v", err)
	}
	polNone, _ := NewPrivilegePolicy(PrivilegePolicySpec{Method: PrivilegePolicyNone})
	polSudo, _ := NewPrivilegePolicy(PrivilegePolicySpec{Method: PrivilegePolicySudo, NonInteractive: true})
	pwRef := mustSecretRefInvval(t, "offline", "sudo-pw")
	// R-M1：孤立 PrivilegePasswordRef 与 PrivilegePolicyNone+Ref 均严禁构造。
	if _, err := NewProfile(ProfileSpec{ID: pid, PrivilegePasswordRef: algebraic.Some(pwRef)}); !errors.Is(err, ErrInvalidProfile) {
		t.Fatalf("孤立 PrivilegePasswordRef 期望 ErrInvalidProfile，实际=%v", err)
	}
	if _, err := NewProfile(ProfileSpec{ID: pid, Privilege: algebraic.Some(polNone), PrivilegePasswordRef: algebraic.Some(pwRef)}); !errors.Is(err, ErrInvalidProfile) {
		t.Fatalf("PrivilegePolicyNone+Ref 期望 ErrInvalidProfile，实际=%v", err)
	}
	assertProfileForbiddenOptions(t, pid)

	iid, _ := ParseIdentityID("id-agent")
	pj, _ := option.ParseProxyJump("bastion")
	lp, _ := execution.POSIXLaunchProfile(execution.InterpreterBash, execution.LoginModeDisabled)
	tagProd, _ := ParseTag("prod")
	prof, err := NewProfile(ProfileSpec{
		ID: pid, IdentityRef: algebraic.Some(iid), Proxy: pj,
		Options: option.UnsetOptionLayer().WithForwardAgent(true), Execution: algebraic.Some(lp),
		Privilege: algebraic.Some(polSudo), PrivilegePasswordRef: algebraic.Some(pwRef),
		Tags: []Tag{tagProd, tagProd}, Description: "prod profile",
	})
	if err != nil || !prof.IsValid() || len(prof.Tags()) != 1 || prof.Description() != "prod profile" {
		t.Fatalf("合法 Profile 构造失败: err=%v prof=%+v", err, prof)
	}
	raw, err := jsonv2.Marshal(prof, jsonv2.Deterministic(true))
	if err != nil {
		t.Fatalf("Marshal Profile 失败: %v", err)
	}
	var dec Profile
	if err := jsonv2.Unmarshal(raw, &dec); err != nil || !dec.Equal(prof) {
		t.Fatalf("Profile JSON 往返失败: err=%v raw=%s", err, raw)
	}
	if err := jsonv2.Unmarshal([]byte(`{"id":"prod-bastion","unknown_field":1}`), &dec); err == nil || dec.IsValid() {
		t.Fatal("Profile 未知字段必须严格拒绝")
	}
}

func assertProfileForbiddenOptions(t *testing.T, pid ProfileID) {
	t.Helper()
	hn, _ := option.ParseHostNameSpec("10.0.0.1")
	u, _ := option.ParseUsername("root")
	pj, _ := option.ParseProxyJump("bastion")
	for _, layer := range []option.OptionLayer{
		option.UnsetOptionLayer().WithHostName(hn),
		option.UnsetOptionLayer().WithPort(2222),
		option.UnsetOptionLayer().WithUser(u),
		option.UnsetOptionLayer().WithProxyRoute(pj),
		option.UnsetOptionLayer().WithProxyRoute(option.NewProxyDisabled()),
	} {
		if _, err := NewProfile(ProfileSpec{ID: pid, Options: layer}); !errors.Is(err, ErrInvalidProfile) {
			t.Fatalf("Profile 携带禁用选项层期望 ErrInvalidProfile，实际=%v", err)
		}
	}
}

func TestSyncSourceAndSyncScope(t *testing.T) {
	var zeroScope SyncScope
	var zeroSrc SyncSource
	if zeroScope.IsValid() || zeroSrc.IsValid() || zeroScope.Matches(zeroSrc) || zeroSrc.SameOrigin(zeroSrc) {
		t.Fatal("零值 SyncScope/SyncSource 必须失败关闭")
	}
	scope, err := NewSyncScope("OpenSSH", "/home/ops/.ssh/config")
	if err != nil || !scope.IsValid() || scope.Format() != "openssh" || scope.SourceKey() != "/home/ops/.ssh/config" {
		t.Fatalf("NewSyncScope 失败: scope=%+v err=%v", scope, err)
	}
	s1, err := NewSyncSource(SyncSourceSpec{
		Format: "openssh", SourceKey: "/home/ops/.ssh/config", ExternalID: "web-01", OriginFile: "/home/ops/.ssh/conf.d/a.conf",
	})
	if err != nil || !s1.IsValid() || !s1.InScope(scope) || !s1.MatchesScope(" OPENSSH ", " /home/ops/.ssh/config ") {
		t.Fatalf("NewSyncSource 失败: s1=%+v err=%v", s1, err)
	}
	s2, err := NewSyncSource(SyncSourceSpec{
		Format: "openssh", SourceKey: "/home/ops/.ssh/config", ExternalID: "web-01", OriginFile: "/home/ops/.ssh/conf.d/b.conf",
	})
	if err != nil || !s1.SameOrigin(s2) || s1.Equal(s2) || !s1.Scope().Equal(scope) {
		t.Fatalf("SameOrigin 应忽略 OriginFile 而 Equal 区分 OriginFile: s1=%+v s2=%+v", s1, s2)
	}
	raw, err := jsonv2.Marshal(s1, jsonv2.Deterministic(true))
	if err != nil {
		t.Fatalf("Marshal SyncSource: %v", err)
	}
	var dec SyncSource
	if err := jsonv2.Unmarshal(raw, &dec); err != nil || !dec.Equal(s1) {
		t.Fatalf("SyncSource JSON 往返失败: err=%v raw=%s", err, raw)
	}
	assertSyncTextControlCharRejects(t, s1)
}

func assertSyncTextControlCharRejects(t *testing.T, s1 SyncSource) {
	t.Helper()
	for _, bad := range []string{"\n/etc/ssh/config\r\n", "/cfg\tbad", "   "} {
		if _, err := NewSyncScope("openssh", bad); !errors.Is(err, ErrInvalidSyncSource) {
			t.Fatalf("非法 SourceKey %q 期望 ErrInvalidSyncSource，实际=%v", bad, err)
		}
	}
	for _, tc := range []SyncSourceSpec{
		{Format: "openssh", SourceKey: "/cfg", ExternalID: "bad\nid"},
		{Format: "openssh", SourceKey: "/cfg", ExternalID: "web\n"},
		{Format: "openssh", SourceKey: "/cfg", ExternalID: "web", OriginFile: "\r\n\t"},
	} {
		if _, err := NewSyncSource(tc); !errors.Is(err, ErrInvalidSyncSource) {
			t.Fatalf("含控制字符 SyncSource %+v 期望 ErrInvalidSyncSource，实际=%v", tc, err)
		}
	}
	if s1.MatchesScope("openssh", "\n/home/ops/.ssh/config") || s1.MatchesScope("openssh\t", "/home/ops/.ssh/config") {
		t.Fatal("MatchesScope 必须在裁剪前拒绝控制字符")
	}
}

func TestAdHocRuleSetMatchingAndStrictJSON(t *testing.T) {
	p1, _ := ParseProfileID("prof-broad")
	p2, _ := ParseProfileID("prof-narrow")
	p3, _ := ParseProfileID("prof-tie")
	pV6, _ := ParseProfileID("prof-v6")

	assertAdHocRuleRejections(t, p1)

	rBroad, err := NewAdHocRule(AdHocRuleSpec{
		Name: "broad", CIDRs: []netaddr.IPPrefix{mustPrefixInvval(t, "0.0.0.0/0"), mustPrefixInvval(t, "10.20.0.0/16")},
		Domains: []string{"internal.", "corp.internal"}, Profile: p1,
	})
	if err != nil {
		t.Fatalf("NewAdHocRule(broad): %v", err)
	}
	rNarrow, _ := NewAdHocRule(AdHocRuleSpec{
		Name: "narrow", CIDRs: []netaddr.IPPrefix{mustPrefixInvval(t, "10.20.1.0/24")},
		Domains: []string{"prod.corp.internal"}, Profile: p2,
	})
	rTie, _ := NewAdHocRule(AdHocRuleSpec{
		Name: "tie", CIDRs: []netaddr.IPPrefix{mustPrefixInvval(t, "10.20.1.0/24")},
		Domains: []string{"prod.corp.internal"}, Profile: p3,
	})
	rV6, _ := NewAdHocRule(AdHocRuleSpec{
		Name: "v6-net", CIDRs: []netaddr.IPPrefix{mustPrefixInvval(t, "fd00:20::/48")}, Profile: pV6,
	})
	rs, err := NewAdHocRuleSet([]AdHocRule{rBroad, rNarrow, rTie, rV6})
	if err != nil || !rs.IsValid() || rs.Len() != 4 {
		t.Fatalf("NewAdHocRuleSet 失败: err=%v len=%d", err, rs.Len())
	}
	assertAdHocMatchMatrix(t, rs, p1, p2, pV6)
	assertAdHocRuleSetRefsAndJSON(t, rs, p2)
}

func assertAdHocRuleRejections(t *testing.T, p1 ProfileID) {
	t.Helper()
	var zeroRS AdHocRuleSet
	if zeroRS.IsValid() || !zeroRS.IsZero() {
		t.Fatal("零值 AdHocRuleSet 必须失败关闭")
	}
	if _, ok := zeroRS.Match(mustHostInvval(t, "10.20.1.5")); ok {
		t.Fatal("零值 AdHocRuleSet.Match 必须返回 false")
	}
	if _, ok := EmptyAdHocRuleSet().Match(mustHostInvval(t, "10.20.1.5")); ok {
		t.Fatal("EmptyAdHocRuleSet.Match 必须返回 false")
	}
	if _, err := NewAdHocRule(AdHocRuleSpec{Name: "empty", Profile: p1}); !errors.Is(err, ErrInvalidAdHocRule) {
		t.Fatalf("缺少 cidrs/domains 期望 ErrInvalidAdHocRule，实际=%v", err)
	}
	for _, badName := range []string{"\ncorp-net\r\n", " corp-net ", "corp\tnet"} {
		if _, err := NewAdHocRule(AdHocRuleSpec{Name: badName, Domains: []string{"corp.internal"}, Profile: p1}); !errors.Is(err, ErrInvalidAdHocRule) {
			t.Fatalf("含空白或控制字符规则名 %q 期望 ErrInvalidAdHocRule，实际=%v", badName, err)
		}
	}
	if _, err := NewAdHocRule(AdHocRuleSpec{Name: "bad-dom", Domains: []string{"10.0.0.1"}, Profile: p1}); !errors.Is(err, ErrInvalidAdHocRule) {
		t.Fatalf("域名字段传入 IP 期望 ErrInvalidAdHocRule，实际=%v", err)
	}
	// R-B3：严禁 allow_mcp 未知字段。
	var dec AdHocRule
	if err := jsonv2.Unmarshal([]byte(`{"name":"r1","domains":["corp.internal"],"profile":"prof-broad","allow_mcp":true}`), &dec); err == nil || dec.IsValid() {
		t.Fatal("包含 allow_mcp 字段的 AdHocRule JSON 必须严格拒绝")
	}
	rA, _ := NewAdHocRule(AdHocRuleSpec{Name: "dup", Domains: []string{"a.internal"}, Profile: p1})
	if _, err := NewAdHocRuleSet([]AdHocRule{rA, rA}); !errors.Is(err, ErrInvalidAdHocRule) {
		t.Fatalf("重复规则名期望 ErrInvalidAdHocRule，实际=%v", err)
	}
}

func assertAdHocMatchMatrix(t *testing.T, rs AdHocRuleSet, pBroad, pNarrow, pV6 ProfileID) {
	t.Helper()
	cases := []struct {
		host      string
		wantMatch bool
		wantProf  ProfileID
	}{
		{"10.20.1.9", true, pNarrow},              // /24 胜过 /16 与 /0；平局时 narrow 先于 tie 胜出
		{"10.20.2.9", true, pBroad},               // 命中 /16
		{"198.51.100.7", true, pBroad},            // 命中 /0 兜底前缀
		{"fd00:20::1", true, pV6},                 // IPv6 CIDR 命中
		{"::ffff:10.20.1.9", false, ProfileID{}},  // R-M2：IPv4-mapped IPv6 严格 AF 隔离，绝不命中 IPv4 /24 或 /0
		{"fe80::1%eth0", false, ProfileID{}},      // R-M2：带 zone IPv6 失败关闭不匹配
		{"web.prod.corp.internal", true, pNarrow}, // 最长标签边界后缀胜出，平局声明序首条胜出
		{"prod.corp.internal", true, pNarrow},     // 精确等于后缀本身应命中
		{"db.corp.internal", true, pBroad},        // 命中 corp.internal
		{"notprod.corp.internal", true, pBroad},   // 标签边界校验：不得误命中 prod.corp.internal，落入 corp.internal
		{"notinternal", false, ProfileID{}},       // 标签边界校验：不得误命中 internal
		{"example.com", false, ProfileID{}},       // 未命中
	}
	for _, tc := range cases {
		h := mustHostInvval(t, tc.host)
		got, ok := rs.Match(h)
		if ok != tc.wantMatch || (ok && !got.Profile().Equal(tc.wantProf)) {
			t.Fatalf("Match(%q) = (%q, %v), want prof=%q match=%v", tc.host, got.Profile(), ok, tc.wantProf, tc.wantMatch)
		}
	}
}

func assertAdHocRuleSetRefsAndJSON(t *testing.T, rs AdHocRuleSet, pNarrow ProfileID) {
	t.Helper()
	refs := rs.ReferencesProfile(pNarrow)
	if len(refs) != 1 || refs[0] != "narrow" {
		t.Fatalf("ReferencesProfile(prof-narrow) = %v, want [narrow]", refs)
	}
	raw, err := jsonv2.Marshal(rs, jsonv2.Deterministic(true))
	if err != nil {
		t.Fatalf("Marshal AdHocRuleSet: %v", err)
	}
	var dec AdHocRuleSet
	if err := jsonv2.Unmarshal(raw, &dec); err != nil || !dec.Equal(rs) {
		t.Fatalf("AdHocRuleSet JSON 往返失败: err=%v raw=%s", err, raw)
	}
	emptyRaw, err := jsonv2.Marshal(EmptyAdHocRuleSet(), jsonv2.Deterministic(true))
	if err != nil || strings.TrimSpace(string(emptyRaw)) != "[]" {
		t.Fatalf("EmptyAdHocRuleSet 应编码为 []，实际=%s err=%v", emptyRaw, err)
	}
}

func TestSyncModesAndLocationsInvariants(t *testing.T) {
	// R-M3：ImportSyncMode 零值必须为 ImportSyncInvalid。
	var zeroMode ImportSyncMode
	if zeroMode != ImportSyncInvalid || zeroMode.IsValid() || !zeroMode.IsZero() || zeroMode.String() != "invalid" {
		t.Fatal("ImportSyncMode 零值必须失败关闭")
	}
	assertSyncModeAndActionCodecs(t)
	assertSecretLocAndRetiredEnums(t)
}

func assertSyncModeAndActionCodecs(t *testing.T) {
	t.Helper()
	for _, raw := range []string{"add_only", "upsert", "prune"} {
		m, err := ParseImportSyncMode(raw)
		if err != nil || !m.IsValid() || m.String() != raw {
			t.Fatalf("ParseImportSyncMode(%q) 失败: m=%v err=%v", raw, m, err)
		}
		txt, err := m.MarshalText()
		var rt ImportSyncMode
		if err != nil || rt.UnmarshalText(txt) != nil || rt != m {
			t.Fatalf("ImportSyncMode(%q) 文本往返失败", raw)
		}
	}
	for _, raw := range []string{"add", "unchanged", "conflict", "update", "prune"} {
		if a, err := ParseImportActionKind(raw); err != nil || !a.IsValid() || a.String() != raw {
			t.Fatalf("ParseImportActionKind(%q) 失败: a=%v err=%v", raw, a, err)
		}
	}
	if (ImportReport{}).HasChanges() || !(ImportReport{UpdateCount: 1}).HasChanges() || !(ImportReport{PruneCount: 1}).HasChanges() {
		t.Fatal("ImportReport.HasChanges 语义错误")
	}
}

func assertSecretLocAndRetiredEnums(t *testing.T) {
	t.Helper()
	// R-M3：SecretLocProfilePrivilege 必须位于 SecretLocNodePrivilege 之后，严守 AuthPassword..ChallengeSecret 连续区间。
	ordered := []SecretRefLocation{
		SecretLocAuthPassword, SecretLocPrivateKeyPassphrase, SecretLocChallengeTOTP,
		SecretLocChallengeSecret, SecretLocNodePrivilege, SecretLocProfilePrivilege,
	}
	for i := 1; i < len(ordered); i++ {
		if ordered[i-1] >= ordered[i] {
			t.Fatalf("SecretRefLocation 枚举区间不变量被破坏: %v >= %v", ordered[i-1], ordered[i])
		}
	}
	if _, err := ParseAssetRefLocation("openssh_proxy_jump"); !errors.Is(err, ErrInvalidGraph) {
		t.Fatalf("已废弃 openssh_proxy_jump 必须拒绝: err=%v", err)
	}
	if _, err := ParseNamespaceKind("openssh"); !errors.Is(err, ErrInvalidID) {
		t.Fatalf("已废弃 NamespaceKind(openssh) 必须拒绝: err=%v", err)
	}
}
