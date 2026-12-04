package inventory

import (
	"bytes"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory/internal/invgraph"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
)

func TestAuthPasswordOptionalRefCanonicalAndJSON(t *testing.T) {
	var zeroPW AuthPassword
	if zeroPW.IsValid() || zeroPW.Kind() != AuthMethodKindInvalid || zeroPW.PasswordRef().IsSome() {
		t.Fatal("零值 AuthPassword 必须失败关闭")
	}
	var zeroRef secret.Ref
	if _, err := NewAuthPassword(zeroRef); !errors.Is(err, ErrInvalidAuthMethod) {
		t.Fatalf("零值 secret.Ref 传入 NewAuthPassword 期望 ErrInvalidAuthMethod，实际=%v", err)
	}

	prompt := NewAuthPasswordPrompt()
	if !prompt.IsValid() || prompt.Kind() != AuthMethodKindPassword || prompt.PasswordRef().IsSome() {
		t.Fatal("NewAuthPasswordPrompt 应构造有效的无引用密码认证变体")
	}
	ref := mustSecretRef(t, "vault-a", "login-pw")
	stored, err := NewAuthPassword(ref)
	if err != nil || !stored.IsValid() {
		t.Fatalf("NewAuthPassword 失败: %v", err)
	}
	gotRef, hasRef := stored.PasswordRef().Get()
	if !hasRef || !gotRef.Equal(ref) {
		t.Fatalf("PasswordRef 访问器失配: has=%v ref=%v", hasRef, gotRef)
	}

	if !EqualAuthMethod(prompt, NewAuthPasswordPrompt()) || EqualAuthMethod(prompt, stored) || EqualAuthMethod(stored, prompt) {
		t.Fatal("EqualAuthMethod 对 Prompt 与 Ref 变体比对错误")
	}
	assertAuthPasswordCanonicalAntiCollision(t, prompt, stored)
	assertAuthPasswordJSONAndGraphRefs(t, prompt, stored)
}

func assertAuthPasswordCanonicalAntiCollision(t *testing.T, prompt, stored *AuthPassword) {
	t.Helper()
	// 验证规范摘要存在标志位（0/1）消除 None/Some 与不同变体碰撞
	var canPrompt, canStored, canAgent bytes.Buffer
	if err := WriteAuthMethodCanonical(&canPrompt, prompt); err != nil {
		t.Fatalf("WriteAuthMethodCanonical(prompt) 失败: %v", err)
	}
	if err := WriteAuthMethodCanonical(&canStored, stored); err != nil {
		t.Fatalf("WriteAuthMethodCanonical(stored) 失败: %v", err)
	}
	ag, _ := NewAuthAgent(algebraic.None[AgentSpec]())
	if err := WriteAuthMethodCanonical(&canAgent, ag); err != nil {
		t.Fatalf("WriteAuthMethodCanonical(agent) 失败: %v", err)
	}
	if bytes.Equal(canPrompt.Bytes(), canStored.Bytes()) || bytes.Equal(canPrompt.Bytes(), canAgent.Bytes()) {
		t.Fatal("AuthPassword(None) 规范摘要不得与 AuthPassword(Some) 或 AuthAgent(None) 碰撞")
	}
}

func assertAuthPasswordJSONAndGraphRefs(t *testing.T, prompt, stored *AuthPassword) {
	t.Helper()
	var buf bytes.Buffer
	if err := MarshalAuthMethodTo(jsontext.NewEncoder(&buf), prompt); err != nil {
		t.Fatalf("MarshalAuthMethodTo(prompt) 失败: %v", err)
	}
	if strings.Contains(buf.String(), "password_ref") {
		t.Fatalf("Prompt 变体 JSON 不应包含 password_ref: %s", buf.String())
	}
	dec, err := UnmarshalAuthMethodFrom(jsontext.NewDecoder(bytes.NewReader(buf.Bytes())))
	if err != nil || !EqualAuthMethod(dec, prompt) {
		t.Fatalf("Prompt 变体 JSON 往返失败: err=%v raw=%s", err, buf.String())
	}
	if _, err := UnmarshalAuthMethodFrom(jsontext.NewDecoder(strings.NewReader(`{"kind":"password","agent_spec":"default"}`))); !errors.Is(err, ErrInvalidAuthMethod) {
		t.Fatalf("AuthPassword 混用跨变体字段期望 ErrInvalidAuthMethod，实际=%v", err)
	}
	// AuthPasswordPrompt 不产生凭据引用，带 KnownStores 的 Graph 校验应顺利通过
	iid, _ := ParseIdentityID("prompt-id")
	user, _ := option.ParseUsername("ops")
	ident, err := NewIdentity(IdentitySpec{ID: iid, User: user, Auth: prompt})
	if err != nil {
		t.Fatalf("NewIdentity(prompt) 失败: %v", err)
	}
	g, err := NewGraph(GraphSpec{Identities: []Identity{ident}, KnownStores: []string{"vault-main"}})
	if err != nil || len(g.AllSecretReferences()) != 0 {
		t.Fatalf("无引用密码身份在 Graph 中不应产生凭据引用: err=%v refs=%+v", err, g.AllSecretReferences())
	}
	// 组合认证混合 Prompt + Ref 往返
	comp, err := NewAuthComposite(algebraic.NewNonEmpty[AuthMethod](prompt, stored))
	if err != nil {
		t.Fatalf("NewAuthComposite 失败: %v", err)
	}
	assertAuthRoundTripAndCanonical(t, comp)
}

func TestHostMultiAliasesIndexAndImportCollisions(t *testing.T) {
	ep1, _ := netaddr.ParseEndpoint("192.0.2.10:22")
	ep2, _ := netaddr.ParseEndpoint("192.0.2.11:22")
	hID1, _ := ParseHostID("db-01")
	hID2, _ := ParseHostID("db-02")
	hID3, _ := ParseHostID("db-03")
	alA, _ := ParseAlias("alpha")
	alM, _ := ParseAlias("mid")
	alZ, _ := ParseAlias("zeta")

	h1, err := NewHost(HostSpec{ID: hID1, Endpoint: ep1, Aliases: []Alias{alZ, alA, alZ, alM}})
	if err != nil {
		t.Fatalf("NewHost 多别名构造失败: %v", err)
	}
	gotAliases := h1.Aliases()
	if len(gotAliases) != 3 || !gotAliases[0].Equal(alA) || !gotAliases[1].Equal(alM) || !gotAliases[2].Equal(alZ) {
		t.Fatalf("Host.Aliases 未规范排序去重: %v", gotAliases)
	}
	var zeroAlias Alias
	if !h1.HasAlias(alM) || h1.HasAlias(zeroAlias) {
		t.Fatal("Host.HasAlias 结果异常")
	}
	assertHostAliasRejectsAndJSON(t, h1, hID1, ep1)
	assertHostIndexAndGraphLookup(t, h1, hID2, hID3, ep2, alA, alZ)
	assertHostMultiAliasPlanImport(t, h1, hID2, hID3, ep2, alA, alM)
}

func assertHostAliasRejectsAndJSON(t *testing.T, h1 Host, hID1 HostID, ep1 netaddr.Endpoint) {
	t.Helper()
	alSelf, _ := ParseAlias("db-01")
	if _, err := NewHost(HostSpec{ID: hID1, Endpoint: ep1, Aliases: []Alias{alSelf}}); !errors.Is(err, ErrInvalidHost) {
		t.Fatalf("Host 别名与自身 ID 重名期望 ErrInvalidHost，实际=%v", err)
	}
	var zeroAlias Alias
	if _, err := NewHost(HostSpec{ID: hID1, Endpoint: ep1, Aliases: []Alias{zeroAlias}}); !errors.Is(err, ErrInvalidHost) {
		t.Fatalf("Host 含零值别名期望 ErrInvalidHost，实际=%v", err)
	}
	tooMany := make([]Alias, invgraph.MaxTagsOrAliases+1)
	for i := range tooMany {
		tooMany[i], _ = ParseAlias(fmt.Sprintf("al-%03d", i))
	}
	if _, err := NewHost(HostSpec{ID: hID1, Endpoint: ep1, Aliases: tooMany}); !errors.Is(err, ErrInvalidHost) {
		t.Fatalf("超出别名上限期望 ErrInvalidHost，实际=%v", err)
	}
	raw, err := jsonv2.Marshal(h1, jsonv2.Deterministic(true))
	if err != nil || !strings.Contains(string(raw), `"aliases":["alpha","mid","zeta"]`) {
		t.Fatalf("Host JSON 编码异常: err=%v raw=%s", err, raw)
	}
	var dec Host
	if err := jsonv2.Unmarshal(raw, &dec); err != nil || !dec.Equal(h1) {
		t.Fatalf("Host JSON 往返失败: err=%v", err)
	}
}

func assertHostIndexAndGraphLookup(t *testing.T, h1 Host, hID2, hID3 HostID, ep2 netaddr.Endpoint, alA, alZ Alias) {
	t.Helper()
	assertZeroHostIndexAndGraphFailClosed(t)
	alBeta, _ := ParseAlias("beta")
	h2, _ := NewHost(HostSpec{ID: hID2, Endpoint: ep2, Aliases: []Alias{alBeta}})
	assertHostIndexLookups(t, h1, h2, alA)
	assertCrossHostAliasCollisions(t, h1, hID3, ep2, alBeta, alZ)
	assertGraphHostLookupAndNamespaceIsolation(t, h1, h2)
}

func assertZeroHostIndexAndGraphFailClosed(t *testing.T) {
	t.Helper()
	var zeroIdx HostIndex
	if zeroIdx.IsValid() || !zeroIdx.IsZero() {
		t.Fatal("零值 HostIndex 必须失败关闭")
	}
	if _, ok := zeroIdx.Lookup("db-01"); ok {
		t.Fatal("零值 HostIndex.Lookup 必须返回 false")
	}
	var zeroGraph Graph
	if _, ok := zeroGraph.LookupHost("db-01"); ok || zeroGraph.HostIndex().IsValid() {
		t.Fatal("零值 Graph.LookupHost/HostIndex 必须失败关闭")
	}
	if _, ok := EmptyGraph().LookupHost("db-01"); ok || !EmptyGraph().HostIndex().IsValid() {
		t.Fatal("EmptyGraph 主机查找行为异常")
	}
}

func assertHostIndexLookups(t *testing.T, h1, h2 Host, alA Alias) {
	t.Helper()
	idx, err := NewHostIndex([]Host{h2, h1})
	if err != nil || !idx.IsValid() || len(idx.Hosts()) != 2 {
		t.Fatalf("NewHostIndex 失败: err=%v", err)
	}
	for _, key := range []string{"db-01", "alpha", "mid", "zeta"} {
		if got, ok := idx.Lookup(key); !ok || !got.Equal(h1) {
			t.Fatalf("HostIndex.Lookup(%q) 失配: ok=%v got=%v", key, ok, got)
		}
	}
	if got, ok := idx.LookupByID(h1.ID()); !ok || !got.Equal(h1) {
		t.Fatal("LookupByID 应命中主键")
	}
	if _, ok := idx.LookupByAlias(alA); !ok {
		t.Fatal("LookupByAlias 应命中别名")
	}
	alAsID, _ := ParseAlias("db-01")
	if _, ok := idx.LookupByAlias(alAsID); ok {
		t.Fatal("LookupByAlias 不得误命中主键 ID")
	}
}

func assertCrossHostAliasCollisions(t *testing.T, h1 Host, hID3 HostID, ep2 netaddr.Endpoint, alBeta, alZ Alias) {
	t.Helper()
	alCollideID, _ := ParseAlias("db-01")
	hCollideID, _ := NewHost(HostSpec{ID: hID3, Endpoint: ep2, Aliases: []Alias{alBeta, alCollideID}})
	if _, err := NewHostIndex([]Host{h1, hCollideID}); !errors.Is(err, ErrDuplicateAssetID) {
		t.Fatalf("别名撞其他 HostID 期望 ErrDuplicateAssetID，实际=%v", err)
	}
	idAsAlias, _ := ParseHostID("zeta")
	hIDCollideAlias, _ := NewHost(HostSpec{ID: idAsAlias, Endpoint: ep2})
	if _, err := NewGraph(GraphSpec{Hosts: []Host{h1, hIDCollideAlias}}); !errors.Is(err, ErrDuplicateAssetID) {
		t.Fatalf("HostID 撞其他主机别名期望 ErrDuplicateAssetID，实际=%v", err)
	}
	hDupSecondAlias, _ := NewHost(HostSpec{ID: hID3, Endpoint: ep2, Aliases: []Alias{alBeta, alZ}})
	if _, err := NewGraph(GraphSpec{Hosts: []Host{h1, hDupSecondAlias}}); !errors.Is(err, ErrDuplicateAssetID) {
		t.Fatalf("多别名次条目冲突期望 ErrDuplicateAssetID，实际=%v", err)
	}
}

func assertGraphHostLookupAndNamespaceIsolation(t *testing.T, h1, h2 Host) {
	t.Helper()
	iid, _ := ParseIdentityID("id1")
	user, _ := option.ParseUsername("ops")
	ag, _ := NewAuthAgent(algebraic.None[AgentSpec]())
	ident, _ := NewIdentity(IdentitySpec{ID: iid, User: user, Auth: ag})
	nodeSameName := makeTestNode(t, "alpha", "db-01", "id1", []string{"db-01"}, "", algebraic.None[secret.Ref]())
	g, err := NewGraph(GraphSpec{Hosts: []Host{h1, h2}, Identities: []Identity{ident}, Nodes: []Node{nodeSameName}})
	if err != nil {
		t.Fatalf("Node 命名空间与 Host 别名独立，NewGraph 不应报错: %v", err)
	}
	if got, ok := g.LookupHost("zeta"); !ok || !got.Equal(h1) {
		t.Fatalf("Graph.LookupHost(alias) 失败: ok=%v", ok)
	}
	if got, ok := g.HostIndex().Lookup("beta"); !ok || !got.Equal(h2) {
		t.Fatalf("Graph.HostIndex().Lookup 失败: ok=%v", ok)
	}
}

func assertHostMultiAliasPlanImport(t *testing.T, h1 Host, hID2, hID3 HostID, ep2 netaddr.Endpoint, alA, alM Alias) {
	t.Helper()
	hID0, _ := ParseHostID("db-00")
	alKeep, _ := ParseAlias("keep")
	h0, _ := NewHost(HostSpec{ID: hID0, Endpoint: ep2, Aliases: []Alias{alKeep}})
	existing, err := NewGraph(GraphSpec{Hosts: []Host{h0, h1}})
	if err != nil {
		t.Fatalf("NewGraph 失败: %v", err)
	}
	alFresh, _ := ParseAlias("fresh")
	alCollideHostID, _ := ParseAlias("db-01")
	idCollideAlias, _ := ParseHostID(alM.String())
	hAdd, _ := NewHost(HostSpec{ID: hID2, Endpoint: ep2, Aliases: []Alias{alFresh}})
	hAliasHitAlias, _ := NewHost(HostSpec{ID: hID3, Endpoint: ep2, Aliases: []Alias{alA}})
	hID4, _ := ParseHostID("db-04")
	hAliasHitID, _ := NewHost(HostSpec{ID: hID4, Endpoint: ep2, Aliases: []Alias{alCollideHostID}})
	hIDHitAlias, _ := NewHost(HostSpec{ID: idCollideAlias, Endpoint: ep2})

	bundle, err := NewImportBundle(ImportBundleSpec{
		SourceFormat: "csv",
		Hosts:        []Host{h0, hAdd, hAliasHitAlias, hAliasHitID, hIDHitAlias},
	})
	if err != nil {
		t.Fatalf("NewImportBundle 失败: %v", err)
	}
	rep, err := PlanImport(existing, bundle)
	if err != nil {
		t.Fatalf("PlanImport 失败: %v", err)
	}
	if rep.UnchangedCount != 1 || rep.AddCount != 1 || rep.ConflictCount != 3 {
		t.Fatalf("PlanImport 多别名冲突分类不符预期: %+v", rep)
	}
}

func TestPrivilegePolicyValidationCanonicalAndNodeIntegration(t *testing.T) {
	var zeroKind PrivilegePolicyKind
	if zeroKind.IsValid() || !zeroKind.IsZero() || zeroKind.String() != "invalid" || zeroKind.AllowsPromptPattern() {
		t.Fatal("零值 PrivilegePolicyKind 必须失败关闭")
	}
	var zeroPol PrivilegePolicy
	if zeroPol.IsValid() || !zeroPol.IsZero() || zeroPol.Method() != PrivilegePolicyInvalid || zeroPol.NonInteractive() || zeroPol.PromptPattern().IsSome() {
		t.Fatal("零值 PrivilegePolicy 必须失败关闭")
	}
	if err := zeroPol.WriteCanonical(&bytes.Buffer{}); !errors.Is(err, ErrInvalidNode) {
		t.Fatalf("零值 WriteCanonical 期望 ErrInvalidNode，实际=%v", err)
	}
	if _, err := jsonv2.Marshal(zeroPol); !errors.Is(err, ErrInvalidNode) {
		t.Fatalf("零值 Marshal 期望 ErrInvalidNode，实际=%v", err)
	}

	assertPrivilegePolicyValidAndInvalidCases(t)
	assertPrivilegePolicyNodeRoundTrip(t)
}

func assertPrivilegePolicyValidAndInvalidCases(t *testing.T) {
	t.Helper()
	assertPrivilegePolicyKindParsing(t)
	assertPrivilegePolicySpecMatrix(t)
}

func assertPrivilegePolicyKindParsing(t *testing.T) {
	t.Helper()
	for _, name := range []string{"none", "sudo", "su", "doas", "auto"} {
		k, err := ParsePrivilegePolicyKind(name)
		if err != nil || !k.IsValid() || k.String() != name {
			t.Fatalf("ParsePrivilegePolicyKind(%q) 失败: k=%v err=%v", name, k, err)
		}
		raw, err := k.MarshalText()
		var rt PrivilegePolicyKind
		if err != nil || rt.UnmarshalText(raw) != nil || rt != k {
			t.Fatalf("PrivilegePolicyKind(%q) 文本往返失败", name)
		}
	}
	for _, bad := range []string{"", "invalid", "root", "sudoer", "sudo\u202e"} {
		if _, err := ParsePrivilegePolicyKind(bad); !errors.Is(err, ErrInvalidNode) {
			t.Fatalf("ParsePrivilegePolicyKind(%q) 应拒绝，实际=%v", bad, err)
		}
	}
}

func assertPrivilegePolicySpecMatrix(t *testing.T) {
	t.Helper()
	exact256 := strings.Repeat("a", MaxPrivilegePromptPatternBytes)
	validSpecs := []PrivilegePolicySpec{
		{Method: PrivilegePolicyNone},
		{Method: PrivilegePolicySudo},
		{Method: PrivilegePolicySudo, NonInteractive: true},
		{Method: PrivilegePolicyAuto, NonInteractive: true},
		{Method: PrivilegePolicySu},
		{Method: PrivilegePolicySu, NonInteractive: true, PromptPattern: algebraic.Some(`(?i)password:\s*$`)},
		{Method: PrivilegePolicyDoas, PromptPattern: algebraic.Some(exact256)},
	}
	for i, sp := range validSpecs {
		pol, err := NewPrivilegePolicy(sp)
		if err != nil || !pol.IsValid() || pol.Method() != sp.Method || pol.NonInteractive() != sp.NonInteractive {
			t.Fatalf("validSpecs[%d] 构造失败: err=%v pol=%+v", i, err, pol)
		}
		if err := pol.WriteCanonical(nil); !errors.Is(err, ErrNilWriter) {
			t.Fatalf("WriteCanonical(nil) 期望 ErrNilWriter，实际=%v", err)
		}
	}

	invalidSpecs := []PrivilegePolicySpec{
		{Method: PrivilegePolicyInvalid},
		{Method: PrivilegePolicyNone, NonInteractive: true},
		{Method: PrivilegePolicyNone, PromptPattern: algebraic.Some("pw:")},
		{Method: PrivilegePolicySudo, PromptPattern: algebraic.Some("pw:")},
		{Method: PrivilegePolicyAuto, PromptPattern: algebraic.Some("pw:")},
		{Method: PrivilegePolicySu, PromptPattern: algebraic.Some("")},
		{Method: PrivilegePolicyDoas, PromptPattern: algebraic.Some("[unclosed")},
		{Method: PrivilegePolicySu, PromptPattern: algebraic.Some(strings.Repeat("a", MaxPrivilegePromptPatternBytes+1))},
		{Method: PrivilegePolicyDoas, PromptPattern: algebraic.Some("pw\u202e:")},
	}
	for i, sp := range invalidSpecs {
		if _, err := NewPrivilegePolicy(sp); !errors.Is(err, ErrInvalidNode) {
			t.Fatalf("invalidSpecs[%d] 期望 ErrInvalidNode，实际=%v", i, err)
		}
	}
}

func assertPrivilegePolicyNodeRoundTrip(t *testing.T) {
	t.Helper()
	polSu, err := NewPrivilegePolicy(PrivilegePolicySpec{
		Method: PrivilegePolicySu, NonInteractive: true, PromptPattern: algebraic.Some(`^Password:`),
	})
	if err != nil {
		t.Fatalf("NewPrivilegePolicy(su) 失败: %v", err)
	}
	polSudo, _ := NewPrivilegePolicy(PrivilegePolicySpec{Method: PrivilegePolicySudo, NonInteractive: true})
	var c1, c2 bytes.Buffer
	_ = polSu.WriteCanonical(&c1)
	_ = polSudo.WriteCanonical(&c2)
	if bytes.Equal(c1.Bytes(), c2.Bytes()) {
		t.Fatal("不同 PrivilegePolicy 规范摘要必须不同")
	}

	for _, badJSON := range []string{
		`null`,
		`{}`,
		`{"method":"sudo","extra":1}`,
		`{"method":"none","non_interactive":true}`,
		`{"method":"sudo","prompt_pattern":"^pw:"}`,
		`{"method":"auto","prompt_pattern":"^pw:"}`,
		`{"method":"su","prompt_pattern":""}`,
	} {
		var dst PrivilegePolicy
		if err := jsonv2.Unmarshal([]byte(badJSON), &dst); err == nil || dst.IsValid() {
			t.Fatalf("非法 PrivilegePolicy JSON %s 期望拒绝", badJSON)
		}
	}

	hid, _ := ParseHostID("h-priv")
	iid, _ := ParseIdentityID("i-priv")
	nid, _ := ParseNodeID("n-priv")
	var zeroPriv PrivilegePolicy
	if _, err := NewNode(NodeSpec{
		ID: nid, HostRef: hid, IdentityRef: algebraic.Some(iid), Origin: NewOriginManaged(),
		Privilege: algebraic.Some(zeroPriv),
	}); !errors.Is(err, ErrInvalidNode) {
		t.Fatalf("Node 携带零值 PrivilegePolicy 期望 ErrInvalidNode，实际=%v", err)
	}
	n1, err := NewNode(NodeSpec{
		ID: nid, HostRef: hid, IdentityRef: algebraic.Some(iid), Origin: NewOriginManaged(),
		Privilege: algebraic.Some(polSu),
	})
	if err != nil {
		t.Fatalf("NewNode(Privilege) 失败: %v", err)
	}
	n2, _ := NewNode(NodeSpec{
		ID: nid, HostRef: hid, IdentityRef: algebraic.Some(iid), Origin: NewOriginManaged(),
		Privilege: algebraic.Some(polSudo),
	})
	if n1.Equal(n2) {
		t.Fatal("不同 Privilege 的 Node 不应相等")
	}
	raw, err := jsonv2.Marshal(n1, jsonv2.Deterministic(true))
	if err != nil {
		t.Fatalf("Marshal Node(Privilege) 失败: %v", err)
	}
	var dec Node
	if err := jsonv2.Unmarshal(raw, &dec); err != nil || !dec.Equal(n1) {
		t.Fatalf("Node(Privilege) JSON 往返失败: err=%v raw=%s", err, raw)
	}
	gotPol, ok := dec.Privilege().Get()
	if !ok || !gotPol.Equal(polSu) {
		t.Fatalf("解码后 Node.Privilege 失配: ok=%v got=%+v", ok, gotPol)
	}
}

func TestExtractLoginPasswordRefAndAllowsLoginPasswordFallback(t *testing.T) {
	if !PrivilegePolicySudo.AllowsLoginPasswordFallback() || !PrivilegePolicyDoas.AllowsLoginPasswordFallback() {
		t.Fatal("sudo 与 doas 必须允许登录密码回退")
	}
	for _, k := range []PrivilegePolicyKind{PrivilegePolicyInvalid, PrivilegePolicyNone, PrivilegePolicySu, PrivilegePolicyAuto} {
		if k.AllowsLoginPasswordFallback() {
			t.Fatalf("提权策略 %s 不得静态允许登录密码回退", k)
		}
	}
	assertExtractLoginPasswordRefMatrix(t)
}

func assertExtractLoginPasswordRefMatrix(t *testing.T) {
	t.Helper()
	if ExtractLoginPasswordRef(nil).IsSome() || ExtractLoginPasswordRef(NewAuthPasswordPrompt()).IsSome() {
		t.Fatal("nil 或无引用交互密码必须返回 None")
	}
	agentAuth, err := NewAuthAgent(algebraic.None[AgentSpec]())
	if err != nil {
		t.Fatalf("NewAuthAgent: %v", err)
	}
	if ExtractLoginPasswordRef(agentAuth).IsSome() {
		t.Fatal("AuthAgent 必须返回 None")
	}
	ref1, _ := secret.ParseRef("vault/login-1")
	ref2, _ := secret.ParseRef("vault/login-2")
	pw1, err := NewAuthPassword(ref1)
	if err != nil {
		t.Fatalf("NewAuthPassword(ref1): %v", err)
	}
	pw2, err := NewAuthPassword(ref2)
	if err != nil {
		t.Fatalf("NewAuthPassword(ref2): %v", err)
	}
	if got, ok := ExtractLoginPasswordRef(pw1).Get(); !ok || !got.Equal(ref1) {
		t.Fatalf("直接 AuthPassword 提取失配: ok=%v got=%v", ok, got)
	}
	comp, err := NewAuthComposite(algebraic.NewNonEmpty[AuthMethod](agentAuth, NewAuthPasswordPrompt(), pw1, pw2))
	if err != nil {
		t.Fatalf("NewAuthComposite: %v", err)
	}
	if got, ok := ExtractLoginPasswordRef(comp).Get(); !ok || !got.Equal(ref1) {
		t.Fatalf("AuthComposite 应按声明顺序提取首个有效登录密码引用: ok=%v got=%v", ok, got)
	}
}
