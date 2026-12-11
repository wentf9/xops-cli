package xformutil_test

import (
	"errors"
	"slices"
	"testing"

	"github.com/wentf9/xops-cli/internal/migrate/legacyschema"
	"github.com/wentf9/xops-cli/internal/migrate/transform/internal/xformutil"
)

func TestPathClassification(t *testing.T) {
	for _, abs := range []string{"/etc/ssh/key", `\server\share`, `C:\keys\id`, "C:/keys/id", "D:rel"} {
		if !xformutil.IsAbsoluteLocalPath(abs) {
			t.Errorf("IsAbsoluteLocalPath(%q) 期望 true", abs)
		}
	}
	if xformutil.IsAbsoluteLocalPath("") || xformutil.IsAbsoluteLocalPath("keys/id_ed25519") || xformutil.IsAbsoluteLocalPath("~/id") {
		t.Fatal("IsAbsoluteLocalPath 误判空串/相对/波浪号路径")
	}
	if !xformutil.IsRelativeLocalPath("tokens/mcp.tok") || xformutil.IsRelativeLocalPath("~/mcp.tok") || xformutil.IsRelativeLocalPath("/abs/tok") {
		t.Fatal("IsRelativeLocalPath 边界判定异常")
	}
	if !xformutil.IsRelativeKeyPath("keys/id_ed25519") ||
		xformutil.IsRelativeKeyPath("none") || xformutil.IsRelativeKeyPath("NONE") ||
		xformutil.IsRelativeKeyPath("keys/%r_%h") || xformutil.IsRelativeKeyPath("~/.ssh/id") ||
		xformutil.IsRelativeKeyPath("/etc/id") {
		t.Fatal("IsRelativeKeyPath 边界判定异常")
	}
}

func TestPathNormalizationAndLexicalSandbox(t *testing.T) {
	normCases := []struct {
		raw, base, want string
	}{
		{"mcp-transfers", "/v2/state", "/v2/state/mcp-transfers"},
		{"./mcp-transfers/", "/v2/state", "/v2/state/mcp-transfers"},
		{".", "/v2/state", "/v2/state"},
		{"../shared", "/v2/state", "/v2/shared"},
		{`sub\dir`, `C:\xops\v2`, "C:/xops/v2/sub/dir"},
		{"~/.xops/mcp", "/v2/state", "~/.xops/mcp"},
		{"/abs/dir", "/v2/state", "/abs/dir"},
		{"./sub", "", "sub"},
	}
	for _, tc := range normCases {
		if got := xformutil.NormalizeRelativeToBase(tc.raw, tc.base); got != tc.want {
			t.Errorf("NormalizeRelativeToBase(%q, %q) = %q, want %q", tc.raw, tc.base, got, tc.want)
		}
	}

	withinCases := []struct {
		target, root string
		want         bool
	}{
		{"/v2/vault.key", "/v2", true},
		{"/v2/sub/tok", "/v2", true},
		{"/v2-other/vault.key", "/v2", false},
		{"/v2/vault.key", "/v2/mcp", false},
		{"vault.key", ".", true},
		{"../vault.key", ".", false},
		{"~/.xops/mcp/tok", "~/.xops/mcp", true},
		{"~/.xops/mcp.tok", "~/.xops/mcp", false},
		{"C:/xops/vault.key", "c:\\xops", true},
		{"/abs/a", "rel/a", false},
	}
	for _, tc := range withinCases {
		if got := xformutil.IsPathLexicallyWithinRoot(tc.target, tc.root); got != tc.want {
			t.Errorf("IsPathLexicallyWithinRoot(%q, %q) = %v, want %v", tc.target, tc.root, got, tc.want)
		}
	}

	viols := xformutil.FindMCPSandboxViolations("/v2", "", "/v2", []string{"vault.key"}, "/v2/sub/mcp.tok")
	if len(viols) != 2 || viols[0].Kind != "vault_key_file" || viols[0].Sandbox != "transfer_root" || viols[1].Kind != "mcp_token_file" || viols[1].Sandbox != "transfer_root" {
		t.Fatalf("FindMCPSandboxViolations 异常: %+v", viols)
	}
	defViols := xformutil.FindMCPSandboxViolations("", "", "/v2/state", []string{"transfers/vault.key"}, "/v2/state/artifacts/mcp.tok")
	if len(defViols) != 2 || defViols[0].Sandbox != "transfer_root" || defViols[1].Sandbox != "artifact_root" {
		t.Fatalf("默认 transfers/artifacts 沙箱违例检测异常: %+v", defViols)
	}
	artViols := xformutil.FindMCPSandboxViolations("/v2/custom-xfer", "/v2/custom-art", "/v2/state", []string{"/v2/custom-art/vault.key"}, "/v2/state/artifacts/mcp.tok")
	if len(artViols) != 1 || artViols[0].Kind != "vault_key_file" || artViols[0].Sandbox != "artifact_root" || artViols[0].Root != "/v2/custom-art" {
		t.Fatalf("显式 artifact_root 沙箱违例检测异常: %+v", artViols)
	}
	if xformutil.StricterRiskThreshold("dangerous", "safe") != "safe" || xformutil.StricterRiskThreshold("moderate", "dangerous") != "moderate" {
		t.Fatal("StricterRiskThreshold 格折叠异常")
	}
}

func TestScopedAliasAndTwoPhaseSecretPreallocation(t *testing.T) {
	sentinel := errors.New("transform failed")
	used := map[string]bool{"app": true, "web": true, "a_bad": true, "z_good": true}
	ownerMap := map[string]string{"app": "app", "web": "web", "a_bad": "a_bad", "z_good": "z_good"}
	aliases := map[string][]string{
		"app":    {"app", "shared"},
		"web":    {"app", "shared"},
		"a_bad":  {"foo:bar"},
		"z_good": {"foo-bar"},
	}
	owners, mapped, events, err := xformutil.AllocateScopedAliasTable(
		sentinel, "host_alias", "hosts",
		[]string{"a_bad", "app", "web", "z_good"},
		ownerMap, nil, used,
		func(id string) []string { return aliases[id] },
	)
	if err != nil {
		t.Fatalf("AllocateScopedAliasTable 失败: %v", err)
	}
	if !slices.Equal(owners["shared"], []string{"app", "web"}) {
		t.Fatalf("shared 归属集合异常: %v", owners["shared"])
	}
	if mapped[xformutil.ScopedAliasKey{OwnerID: "app", RawAlias: "app"}] != "" ||
		mapped[xformutil.ScopedAliasKey{OwnerID: "web", RawAlias: "app"}] != "app-2" ||
		mapped[xformutil.ScopedAliasKey{OwnerID: "z_good", RawAlias: "foo-bar"}] != "foo-bar" ||
		mapped[xformutil.ScopedAliasKey{OwnerID: "a_bad", RawAlias: "foo:bar"}] != "foo-bar-2" {
		t.Fatalf("作用域别名两阶段预留异常: %+v", mapped)
	}
	if len(events) != 3 {
		t.Fatalf("期望 3 条别名重映射事件（app-2/shared-2/foo-bar-2），实得 %+v", events)
	}

	cands := []xformutil.SecretItemCandidate{
		{LegacyStore: "sys", LegacyItem: "foo:bar", TargetStore: "sys", NativeSame: true, OwnerPath: "id.a", CacheKey: xformutil.SecretItemCacheKey("sys", "foo:bar", "sys")},
		{LegacyStore: "sys", LegacyItem: "foo-bar", TargetStore: "sys", NativeSame: true, OwnerPath: "id.z", CacheKey: xformutil.SecretItemCacheKey("sys", "foo-bar", "sys")},
		{LegacyStore: "pass", LegacyItem: "db_pw", TargetStore: "off", NativeSame: false, OwnerPath: "id.p", CacheKey: xformutil.SecretItemCacheKey("pass", "db_pw", "off")},
		{LegacyStore: "off", LegacyItem: "db_pw", TargetStore: "off", NativeSame: true, OwnerPath: "id.o", CacheKey: xformutil.SecretItemCacheKey("off", "db_pw", "off")},
	}
	itemUsed := make(map[string]map[string]bool)
	pre, err := xformutil.PreallocateSecretItems(sentinel, "secret_item", cands, nil, itemUsed)
	if err != nil {
		t.Fatalf("PreallocateSecretItems 失败: %v", err)
	}
	if pre[cands[1].CacheKey].TargetItem != "foo-bar" || pre[cands[0].CacheKey].TargetItem != "foo-bar-2" ||
		pre[cands[3].CacheKey].TargetItem != "db_pw" || pre[cands[2].CacheKey].TargetItem != "db_pw-2" {
		t.Fatalf("两阶段凭据条目预留结果异常: %+v", pre)
	}

	cfg, err := legacyschema.DecodeLegacyConfigYAML([]byte(`
schema_version: 2
credential:
  stores: { s1: { type: system } }
hosts: { h1: { address: 10.0.0.1 } }
identities:
  i_ki:
    user: u
    auth_type: keyboard-interactive
    login_password_ref: { store_id: s1, item_id: ki_lp }
    otp: { totp_secret_ref: { store_id: s1, item_id: ki_otp } }
    keyboard_interactive:
      rules:
        - { prompt_pattern: "pin:", source: secret, secret_ref: { store_id: s1, item_id: ki_sec } }
        - { prompt_pattern: "otp:", source: otp }
nodes:
  n1:
    host_ref: h1
    identity_ref: i_ki
    privilege_password_ref: { store_id: s1, item_id: priv_pw }
`))
	if err != nil {
		t.Fatalf("DecodeLegacyConfigYAML 失败: %v", err)
	}
	active := xformutil.CollectActiveLegacySecretRefs(cfg)
	if len(active) != 4 {
		t.Fatalf("期望扫描出 4 条活跃凭据引用，实得 %d: %+v", len(active), active)
	}
}
