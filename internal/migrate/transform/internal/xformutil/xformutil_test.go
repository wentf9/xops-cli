package xformutil_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/internal/host/store/yamlcodec"
	"github.com/wentf9/xops-cli/internal/migrate/legacyschema"
	"github.com/wentf9/xops-cli/internal/migrate/transform/internal/xformutil"
	"golang.org/x/crypto/ssh"
)

func TestIdentSanitizationAndValidation(t *testing.T) {
	if !xformutil.IsStrictASCII("web-01_a.b") || xformutil.IsStrictASCII("") || xformutil.IsStrictASCII("web 01") || xformutil.IsStrictASCII("主机") {
		t.Fatal("IsStrictASCII 边界校验异常")
	}
	h1 := xformutil.ShortHash8("abc")
	h2 := xformutil.ShortHash8("abc")
	if len(h1) != 8 || h1 != h2 {
		t.Fatal("ShortHash8 应确定性返回 8 位十六进制摘要")
	}
	if got := xformutil.SanitizeASCIIIdent("CON.txt", "item", true); !strings.HasPrefix(got, "item_") {
		t.Fatalf("forSecretRef 应规避 Windows 保留主干 CON: got=%q", got)
	}
	if got := xformutil.SanitizeASCIIIdent("openssh:bastion", "host", false); strings.HasPrefix(strings.ToLower(got), "openssh:") || xformutil.ValidateHostID(got) != nil {
		t.Fatalf("应规避 openssh: 保留前缀并产出合法 HostID: got=%q", got)
	}
	if got := xformutil.SanitizeASCIIIdent("none", "host", false); !strings.HasPrefix(got, "host_") {
		t.Fatalf("应规避 none 保留词: got=%q", got)
	}
	if got := xformutil.SanitizeASCIIIdent("生产主机", "host", false); !strings.HasPrefix(got, "host_") {
		t.Fatalf("纯非 ASCII 应生成确定性哈希标识: got=%q", got)
	}
}

func TestIdentAllocationSlugAndProxyJumpRewrite(t *testing.T) {
	used := map[string]bool{"web-1": true}
	alloc, err := xformutil.AllocateUniqueIdent("web@1", "host", false, xformutil.ValidateHostID, used)
	if err != nil || alloc != "web-1-2" {
		t.Fatalf("冲突消歧应分配 web-1-2: got=%q err=%v", alloc, err)
	}
	if got := xformutil.DerivePlaybookSlug("", "/opt/ops/Deploy_App.yaml", "pb"); got != "deploy_app" {
		t.Fatalf("DerivePlaybookSlug 异常: got=%q", got)
	}
	if got := xformutil.BaseFileNameStem(`C:\ops\run.yml`); got != "run" {
		t.Fatalf("BaseFileNameStem Windows 路径异常: got=%q", got)
	}
	if !xformutil.IsValidPlaybookVarKey("_app_1.0-rc") || xformutil.IsValidPlaybookVarKey("1bad") || xformutil.IsValidPlaybookVarKey("bad space") {
		t.Fatal("IsValidPlaybookVarKey 边界校验异常")
	}

	remapFn := func(h string) string {
		if h == "jump_old" {
			return "jump_new"
		}
		if h == "edge_alias" {
			return "edge_v2"
		}
		return h
	}
	if rewritten := xformutil.RewriteProxyJumpHops("ops@jump_old:2222,edge_alias", remapFn); rewritten != "ops@jump_new:2222,edge_v2" {
		t.Fatalf("RewriteProxyJumpHops 异常: got=%q", rewritten)
	}
	if xformutil.RewriteProxyJumpHops("none", remapFn) != "none" {
		t.Fatal("ProxyJump none 关键字必须保留")
	}
	if got := xformutil.RewriteProxyJumpHops("root@10.0.0.2:22", func(h string) string {
		if h == "root@10.0.0.2:22" {
			return "root-10.0.0.2-22"
		}
		return h
	}); got != "root-10.0.0.2-22" {
		t.Fatalf("RewriteProxyJumpHops 应优先全词元重映射 user@host:port 旧节点 ID: got=%q", got)
	}
}

func TestRewriteProxyJumpChainLegacyNodeIDsAndEndpoints(t *testing.T) {
	lookup := xformutil.ProxyJumpLookup{
		NodeMap: map[string]string{
			"root@10.0.0.2:22":      "root-10.0.0.2-22",
			"root@[2001:db8::1]:22": "root-2001-db8-1-22",
			"跳板机":                   "jump_v2",
			"跳板/入口":                 "slash_v2",
			"bastion":               "bastion",
			"dup_ep_a":              "dup_ep_a",
			"dup_ep_b":              "dup_ep_b",
		},
		NodeAliasMap: map[xformutil.ScopedAliasKey]string{
			{OwnerID: "root@10.0.0.2:22", RawAlias: "pve"}: "pve",
			{OwnerID: "dup_ep_a", RawAlias: "dup"}:         "dup",
			{OwnerID: "dup_ep_b", RawAlias: "dup"}:         "dup-2",
		},
		NodeAliasOwners: map[string][]string{
			"pve": {"root@10.0.0.2:22"},
			"dup": {"dup_ep_a", "dup_ep_b"},
		},
		Endpoints: []xformutil.LegacyNodeEndpoint{
			{OldNodeID: "bastion", NewNodeID: "bastion", OldHostID: "gw_host", HostAliases: []string{"gw"}, HostAddr: "10.0.0.8", Port: 22, User: "root"},
			{OldNodeID: "dup_ep_a", NewNodeID: "dup_ep_a", OldHostID: "h9", HostAddr: "10.0.0.9", Port: 22, User: "root"},
			{OldNodeID: "dup_ep_b", NewNodeID: "dup_ep_b", OldHostID: "h9", HostAddr: "10.0.0.9", Port: 22, User: "ops"},
			{OldNodeID: "v6_a", NewNodeID: "v6_a", OldHostID: "hv6", HostAddr: "2001:db8::1", Port: 22, User: "root"},
			{OldNodeID: "v6_b", NewNodeID: "v6_b", OldHostID: "hv6", HostAddr: "2001:db8::1", Port: 22, User: "ops"},
		},
	}

	got, issues := xformutil.RewriteProxyJumpChain("root@10.0.0.2:22,root@[2001:db8::1]:22,ops@跳板机:2222,ops@跳板/入口:2222,pve", lookup)
	want := "root-10.0.0.2-22,root-2001-db8-1-22,ops@jump_v2:2222,ops@slash_v2:2222,pve"
	if got != want || len(issues) != 0 {
		t.Fatalf("多跳全词元/别名/非ASCII 重写异常: got=%q want=%q issues=%+v", got, want, issues)
	}
	assertProxyJumpEndpointFallbackAndAmbiguity(t, lookup)
}

func assertProxyJumpEndpointFallbackAndAmbiguity(t *testing.T, lookup xformutil.ProxyJumpLookup) {
	t.Helper()
	for _, raw := range []string{"root@10.0.0.8:22", "10.0.0.8", "gw", "root@gw:22"} {
		if m, iss := xformutil.RewriteProxyJumpChain(raw, lookup); m != "bastion" || len(iss) != 0 {
			t.Fatalf("端点回退(%q) 期望 bastion: got=%q issues=%+v", raw, m, iss)
		}
	}
	for _, raw := range []string{"other@10.0.0.8:22", "root@10.0.0.8:2222"} {
		if m, iss := xformutil.RewriteProxyJumpChain(raw, lookup); m != raw || len(iss) != 0 {
			t.Fatalf("用户名或端口失配(%q) 不得误绑既有节点: got=%q issues=%+v", raw, m, iss)
		}
	}
	assertProxyJumpAmbiguityIssues(t, lookup)
}

func assertProxyJumpAmbiguityIssues(t *testing.T, lookup xformutil.ProxyJumpLookup) {
	t.Helper()
	if _, iss := xformutil.RewriteProxyJumpChain("dup", lookup); len(iss) != 1 || iss[0].Kind != "node_alias" {
		t.Fatalf("歧义别名应返回 node_alias 告警: %+v", iss)
	}
	if _, iss := xformutil.RewriteProxyJumpChain("10.0.0.9", lookup); len(iss) != 1 || iss[0].Kind != "proxy_jump" {
		t.Fatalf("歧义端点应返回 proxy_jump 告警: %+v", iss)
	}
	if m, iss := xformutil.RewriteProxyJumpChain("ops@10.0.0.9:22", lookup); m != "dup_ep_b" || len(iss) != 0 {
		t.Fatalf("带用户名端点应精确消歧至 dup_ep_b: got=%q issues=%+v", m, iss)
	}
	if _, iss := xformutil.RewriteProxyJumpChain("[2001:0db8::1]:22", lookup); len(iss) != 1 || iss[0].CanonicalHop != "[2001:db8::1]:22" || iss[0].CanonicalHost != "2001:db8::1" {
		t.Fatalf("非规范 IPv6 歧义端点应携带规范去重字段: %+v", iss)
	}
	uniLookup := xformutil.ProxyJumpLookup{
		Endpoints: []xformutil.LegacyNodeEndpoint{
			{OldNodeID: "n_longs", NewNodeID: "n_longs", OldHostID: "h_longs", HostAddr: "xop\u017f.example.com", Port: 22, User: "root"},
			{OldNodeID: "n_doti", NewNodeID: "n_doti", OldHostID: "h_doti", HostAddr: "ap\u0130.example.com", Port: 22, User: "root"},
		},
	}
	for _, hop := range []string{"root@xops.example.com:22", "root@api.example.com:22"} {
		if m, iss := xformutil.RewriteProxyJumpChain(hop, uniLookup); m != hop || len(iss) != 0 {
			t.Fatalf("Unicode lookalike endpoint falsely matched %q: got=%q issues=%+v", hop, m, iss)
		}
	}
}

func TestConfigHelpers(t *testing.T) {
	stores := map[string]legacyschema.LegacyStoreConfig{
		"z_store": {}, "a_store": {}, "def_store": {},
	}
	if got := xformutil.OrderLegacyStores(stores, "def_store"); !slices.Equal(got, []string{"def_store", "a_store", "z_store"}) {
		t.Fatalf("OrderLegacyStores 排序异常: %v", got)
	}
	if p := xformutil.PositiveDurationPtr(algebraic.Some(algebraic.FromStdDuration(2 * time.Second))); p == nil || p.Std() != 2*time.Second {
		t.Fatalf("PositiveDurationPtr 正时长异常: %v", p)
	}
	if p := xformutil.PositiveDurationPtr(algebraic.None[algebraic.Duration]()); p != nil {
		t.Fatalf("PositiveDurationPtr None 应返回 nil: %v", p)
	}
	if xformutil.ChooseOfflinePath("s1", "/old/p", "/v2/vault", 0) != "/v2/vault" ||
		xformutil.ChooseOfflinePath("s2", "/old/p", "/v2/vault", 1) != "/v2/vault-s2" ||
		xformutil.ChooseOfflinePath("s1", "/old/p", "", 0) != "/old/p" {
		t.Fatal("ChooseOfflinePath 分支异常")
	}
	if k := xformutil.DeriveDistinctKeyPath("/v2/vault.key", "s2", "/v2/vault-s2.key", 1); k != "/v2/vault-s2-v2.key" {
		t.Fatalf("DeriveDistinctKeyPath 防复用逻辑异常: got=%q", k)
	}
}

func TestEntityAndFingerprintHelpers(t *testing.T) {
	aliasMap := map[xformutil.ScopedAliasKey]string{
		{OwnerID: "h1", RawAlias: "a1"}: "a1",
		{OwnerID: "h1", RawAlias: "h1"}: "",
		{OwnerID: "h2", RawAlias: "a1"}: "a1-2",
	}
	if got := xformutil.CollectMappedAliases("h2", []string{"a1", "a1"}, "h2", aliasMap); !slices.Equal(got, []string{"a1-2"}) {
		t.Fatalf("CollectMappedAliases 作用域隔离异常: %v", got)
	}

	nodeMap := map[string]string{"old_n": "new_n", "n2": "n2"}
	nodeAliasMap := map[xformutil.ScopedAliasKey]string{
		{OwnerID: "old_n", RawAlias: "uniq"}: "uniq_v2",
		{OwnerID: "old_n", RawAlias: "dup"}:  "dup",
		{OwnerID: "n2", RawAlias: "dup"}:     "dup-2",
	}
	nodeAliasOwners := map[string][]string{
		"uniq": {"old_n"},
		"dup":  {"n2", "old_n"},
	}
	if got := xformutil.RemapProxyJumpHost("uniq", nodeMap, nodeAliasMap, nodeAliasOwners); got != "uniq_v2" {
		t.Fatalf("唯一别名 ProxyJump 重映射异常: got=%q", got)
	}
	if got := xformutil.RemapProxyJumpHost("dup", nodeMap, nodeAliasMap, nodeAliasOwners); got != "dup" {
		t.Fatalf("歧义别名不应静默绑定首项: got=%q", got)
	}
	lookup := xformutil.BuildNodeRemapLookup(nodeMap, nodeAliasOwners)
	if lookup["old_n"] != "new_n" || lookup["uniq"] != "new_n" || lookup["dup"] != "" {
		t.Fatalf("BuildNodeRemapLookup 异常: %+v", lookup)
	}

	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	sshPub, _ := ssh.NewPublicKey(pub)
	fp, err := xformutil.ParseAuthorizedKeyFingerprint(ssh.MarshalAuthorizedKey(sshPub))
	if err != nil || !fp.IsValid() {
		t.Fatalf("ParseAuthorizedKeyFingerprint 失败: err=%v", err)
	}
	if got, ok := xformutil.LookupManualFingerprint(map[string]inventory.KeyFingerprint{"new": fp}, "old", "new").Get(); !ok || !got.Equal(fp) {
		t.Fatal("LookupManualFingerprint 回退新 ID 失败")
	}
}

func TestExecutionAndOptionsHelpers(t *testing.T) {
	tr := true
	lp, warns := xformutil.BuildLaunchProfile(&legacyschema.LegacyExecutionConfig{
		Interpreter: "sh", Login: &tr,
	})
	if !lp.IsSome() || len(warns) != 1 || warns[0].IsBlock {
		t.Fatalf("sh + login=true 应降级并发出非阻断告警: lp=%v warns=%+v", lp, warns)
	}
	if _, bWarns := xformutil.BuildLaunchProfile(&legacyschema.LegacyExecutionConfig{Interpreter: "bogus"}); len(bWarns) != 1 || !bWarns[0].IsBlock {
		t.Fatalf("非法 interpreter 应阻断: %+v", bWarns)
	}
	if inf, ok := xformutil.InferScriptExecution(&legacyschema.LegacyExecutionConfig{LaunchDialect: "posix"}); !ok || inf.Interpreter != "sh" {
		t.Fatalf("InferScriptExecution(posix) 应补全 sh: ok=%v inf=%+v", ok, inf)
	}
	if _, ok := xformutil.InferScriptExecution(&legacyschema.LegacyExecutionConfig{}); ok {
		t.Fatal("空 execution 块不应生成 Profile")
	}

	layer := option.UnsetOptionLayer()
	layer, err := xformutil.ApplyLegacySSHOption(layer, legacyschema.LegacySSHOptionValue{
		CanonicalKey: legacyschema.OptionCiphers,
		Values:       []string{"aes256-gcm@openssh.com"},
		WasList:      true,
	}, nil)
	if err != nil || layer.IsUnset() {
		t.Fatalf("ApplyLegacySSHOption 失败: err=%v", err)
	}
	proxyDTO, err := xformutil.BuildNodeProxyDTO("none", nil)
	if err != nil || proxyDTO == nil || proxyDTO.Kind != "disabled" {
		t.Fatalf("BuildNodeProxyDTO(none) 异常: dto=%+v err=%v", proxyDTO, err)
	}
}

func TestTemplatePlaybookWireAndPrivilegeHelpers(t *testing.T) {
	res := xformutil.ScanAndExpandTemplate("echo {{ .env }}", map[string]string{"env": "prod"}, true)
	if !res.HasTemplate || !res.AllStatic || res.Expanded != "echo prod" {
		t.Fatalf("纯静态变量展开异常: %+v", res)
	}
	resDyn := xformutil.ScanAndExpandTemplate("echo {{ .env | upper }}", map[string]string{"env": "prod"}, true)
	if !resDyn.HasTemplate || resDyn.AllStatic || len(resDyn.Unresolved) != 1 {
		t.Fatalf("管道模板表达式不得静默展开: %+v", resDyn)
	}

	tr := true
	if priv := xformutil.BuildStepPrivilegeOpt(&tr, false); !priv.IsSome() {
		t.Fatal("step sudo=true 应产出 PrivilegePolicySudo")
	}
	tRes := xformutil.BuildTransferStepAction(false, "files/a.txt", "/etc/a.txt", "0644")
	if tRes.InvalidMode || tRes.InvalidPath || tRes.Action == nil {
		t.Fatalf("BuildTransferStepAction 合法输入失败: %+v", tRes)
	}
	if badMode := xformutil.BuildTransferStepAction(true, "a.tmpl", "/etc/a", "badmode"); !badMode.InvalidMode {
		t.Fatalf("非法权限位应标记 InvalidMode: %+v", badMode)
	}

	assertPlaybookWireRoundTrip(t)
	if !xformutil.IsEmptyMCPDTO(&yamlcodec.MCPConfigDTO{}) {
		t.Fatal("空 MCPConfigDTO 应返回 true")
	}
	suRes := xformutil.BuildNodePrivilegeDTO(legacyschema.LegacyNode{SudoMode: legacyschema.SudoModeSu}, "(?i)pass:")
	if suRes.DTO == nil || !suRes.UsedGlobal || suRes.DTO.PromptPattern != "(?i)pass:" {
		t.Fatalf("su 应继承顶层 prompt_pattern: %+v", suRes)
	}
	if err := xformutil.ValidateAndReserveOverride(errors.New("sent"), "host", "hosts.h1", "bad id!", xformutil.ValidateHostID, map[string]bool{}); err == nil {
		t.Fatal("非法覆盖应报错")
	}
}

func assertPlaybookWireRoundTrip(t *testing.T) {
	t.Helper()
	pbID, pbName, err := xformutil.DerivePlaybookIdentity("Demo PB", "")
	if err != nil || pbName != "Demo PB" {
		t.Fatalf("DerivePlaybookIdentity 失败: err=%v", err)
	}
	stepID, okID := xformutil.AllocateStepID(0, "Run Check", make(map[string]bool)).Get()
	if !okID {
		t.Fatal("AllocateStepID 失败")
	}
	prof, _ := execution.POSIXLaunchProfile(execution.InterpreterBash, execution.LoginModeLogin)
	shAct, _ := playbook.NewStepShell(playbook.StepShellSpec{Command: "uname -a", Profile: algebraic.Some(prof)})
	step, _ := playbook.NewStep(playbook.StepSpec{ID: stepID, Name: "Run Check", Action: shAct})
	neSteps, _ := algebraic.NonEmptyFromSlice([]playbook.Step{step})
	nid, _ := inventory.ParseNodeID("web1")
	sel, _ := playbook.NewTargetSelector(playbook.TargetSelectorSpec{Nodes: []inventory.NodeID{nid}})
	pb, err := playbook.NewPlaybook(playbook.PlaybookSpec{
		Version: playbook.VersionV2, ID: pbID, Name: pbName,
		OnError: playbook.OnErrorFailFast, Target: sel, Steps: neSteps,
	})
	if err != nil {
		t.Fatalf("NewPlaybook 失败: %v", err)
	}
	rawYAML, err := xformutil.EncodePlaybookV2YAML(xformutil.BuildPlaybookV2YAMLFromAST(pb))
	if err != nil || !strings.Contains(string(rawYAML), "version: 2") {
		t.Fatalf("EncodePlaybookV2YAML 失败: err=%v yaml=%s", err, rawYAML)
	}
}
