package yamlcodec_test

import (
	"errors"
	"slices"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/internal/host/store/yamlcodec"
)

// TestADR021SchemaV2RoundTripProfilesAdHocRulesAndSyncSource 验证 ADR-021 Schema v2 全部新增结构：
//   - 顶层 adhoc_rules（含 IPv4/IPv6 CIDR 掩码规范化、域名后缀、声明序保真与 Encode/DecodeAdHocRulesDTO 往返）；
//   - inventory.default_identity 与 inventory.profiles（全字段无损往返）；
//   - nodes.<id> 省略 identity（经有序 profiles 与 default_identity 静态解析）、有序多 profiles 不被重排、
//     以及 Host / Identity / Node 三实体的 sync_source（含可选 origin_file）。
func TestADR021SchemaV2RoundTripProfilesAdHocRulesAndSyncSource(t *testing.T) {
	defer goleak.VerifyNone(t)
	rawYAML := []byte(`version: 2
revision: 3
adhoc_rules:
  - name: corp-vpc-narrow
    cidrs:
      - "10.20.1.99/24"
      - "fd00:20::1/48"
    domains:
      - "app.prod.internal"
    profile: prod-bastion
  - name: corp-vpc-broad
    cidrs:
      - "10.20.0.0/16"
    domains:
      - "prod.internal"
    profile: base-corp
inventory:
  default_identity: id-agent
  known_stores:
    - offline
  profiles:
    base-corp:
      identity: id-key
      execution:
        launch_dialect: posix
        interpreter: bash
        login: disabled
      options:
        server_alive_interval: 20s
      tags: [corp]
      description: "base corporate profile"
    prod-bastion:
      proxy:
        kind: jump
        hops: [bastion]
      privilege:
        method: sudo
        non_interactive: true
      privilege_password_ref:
        store: offline
        item: prod-sudo
      tags: [prod]
  hosts:
    h-bastion:
      address: 10.20.0.1
      port: 22
    h-web1:
      address: 10.20.1.10
      port: 2222
      sync_source:
        format: openssh
        source_key: "/home/ops/.ssh/config"
        external_id: web-01
        origin_file: "/home/ops/.ssh/config.d/prod.conf"
  identities:
    id-agent:
      user: ops
      auth:
        kind: agent
    id-key:
      user: deploy
      auth:
        kind: private_key
        key_paths: ["~/.ssh/id_ed25519"]
      sync_source:
        format: openssh
        source_key: "/home/ops/.ssh/config"
        external_id: web-01
  nodes:
    bastion:
      host: h-bastion
    web-01:
      host: h-web1
      profiles: [prod-bastion, base-corp]
      tags: [web]
      sync_source:
        format: openssh
        source_key: "/home/ops/.ssh/config"
        external_id: web-01
        origin_file: "/home/ops/.ssh/config.d/prod.conf"
`)
	doc, g := assertIdempotentYAMLDocument(t, rawYAML)
	assertAdHocRulesDecodedAndRoundTripped(t, doc)
	assertSchemaV2GraphFields(t, doc, g)
}

func assertAdHocRulesDecodedAndRoundTripped(t *testing.T, doc yamlcodec.ConfigDocument) {
	t.Helper()
	rs, err := yamlcodec.DecodeAdHocRulesDTO(doc.AdHocRules)
	if err != nil || rs.Len() != 2 {
		t.Fatalf("DecodeAdHocRulesDTO 异常: len=%d err=%v", rs.Len(), err)
	}
	if rs.Rules()[0].Name() != "corp-vpc-narrow" || rs.Rules()[1].Name() != "corp-vpc-broad" {
		t.Fatalf("AdHocRuleSet 声明顺序未保真: %+v", rs.Rules())
	}
	narrowIP, _ := netaddr.ParseCanonicalHost("10.20.1.42")
	matched, ok := rs.Match(narrowIP)
	if !ok || matched.Name() != "corp-vpc-narrow" || matched.Profile().String() != "prod-bastion" {
		t.Fatalf("CIDR 最长前缀匹配失配: (%+v, %v)", matched, ok)
	}
	enc, err := yamlcodec.EncodeAdHocRulesDTO(rs)
	if err != nil || len(enc) != 2 || enc[0].CIDRs[0] != "10.20.1.0/24" {
		t.Fatalf("EncodeAdHocRulesDTO 失配: enc=%+v err=%v", enc, err)
	}
	rs2, err := yamlcodec.DecodeAdHocRulesDTO(enc)
	if err != nil || !rs.Equal(rs2) {
		t.Fatalf("AdHocRuleSet 编解码往返不等: err=%v", err)
	}
	// 空规则集与无效零值编码边界。
	if emptyEnc, eErr := yamlcodec.EncodeAdHocRulesDTO(inventory.EmptyAdHocRuleSet()); eErr != nil || emptyEnc != nil {
		t.Fatalf("EmptyAdHocRuleSet 编码应返回 (nil, nil): (%+v, %v)", emptyEnc, eErr)
	}
	var zeroRS inventory.AdHocRuleSet
	if _, eErr := yamlcodec.EncodeAdHocRulesDTO(zeroRS); !errors.Is(eErr, inventory.ErrInvalidAdHocRule) {
		t.Fatalf("零值 AdHocRuleSet 编码期望 ErrInvalidAdHocRule, 实际=%v", eErr)
	}
}

func assertSchemaV2GraphFields(t *testing.T, doc yamlcodec.ConfigDocument, g inventory.Graph) {
	t.Helper()
	defID, hasDef := g.DefaultIdentity().Get()
	if !hasDef || defID.String() != "id-agent" {
		t.Fatalf("DefaultIdentity 失配: (%v, %v)", defID, hasDef)
	}
	if len(g.Profiles()) != 2 {
		t.Fatalf("Profiles 数量失配: got=%d want=2", len(g.Profiles()))
	}
	webNode := mustFindGraphNode(t, g, "web-01")
	bastionNode := mustFindGraphNode(t, g, "bastion")
	gotProfOrder := []string{webNode.Profiles()[0].String(), webNode.Profiles()[1].String()}
	if !slices.Equal(gotProfOrder, []string{"prod-bastion", "base-corp"}) {
		t.Fatalf("Node.Profiles 顺序未保真: got=%v want=[prod-bastion base-corp]", gotProfOrder)
	}
	if webNode.IdentityRef().IsSome() || doc.Inventory.Nodes["web-01"].Identity != "" {
		t.Fatalf("web-01 省略的 IdentityRef 应保持 None 且 DTO 为空")
	}
	if effID, ok := g.EffectiveNodeIdentity(webNode); !ok || effID.String() != "id-key" {
		t.Fatalf("web-01 应从 base-corp 继承 id-key: (%v, %v)", effID, ok)
	}
	if effID, ok := g.EffectiveNodeIdentity(bastionNode); !ok || effID.String() != "id-agent" {
		t.Fatalf("bastion 应从 default_identity 继承 id-agent: (%v, %v)", effID, ok)
	}
	assertSchemaV2SyncSources(t, webNode, g.Identities())
}

func mustFindGraphNode(t *testing.T, g inventory.Graph, id string) inventory.Node {
	t.Helper()
	for _, n := range g.Nodes() {
		if n.ID().String() == id {
			return n
		}
	}
	var zero inventory.Node
	t.Fatalf("未找到节点 %q", id)
	return zero
}

func assertSchemaV2SyncSources(t *testing.T, webNode inventory.Node, idents []inventory.Identity) {
	t.Helper()
	ss, hasSS := webNode.SyncSource().Get()
	if !hasSS || ss.Format() != "openssh" || ss.SourceKey() != "/home/ops/.ssh/config" ||
		ss.ExternalID() != "web-01" || ss.OriginFile() != "/home/ops/.ssh/config.d/prod.conf" {
		t.Fatalf("web-01 SyncSource 失配: (%+v, %v)", ss, hasSS)
	}
	for _, id := range idents {
		if id.ID().String() != "id-key" {
			continue
		}
		iss, ok := id.SyncSource().Get()
		if !ok || iss.ExternalID() != "web-01" || iss.OriginFile() != "" {
			t.Fatalf("id-key SyncSource 失配: (%+v, %v)", iss, ok)
		}
		return
	}
	t.Fatal("未找到 id-key")
}

// TestADR021SchemaV2FailClosedValidationMatrix 全面验证 ADR-021 新增字段的失败关闭边界与双语渲染一致性：
// adhoc_rules、default_identity、profiles、可选 node.identity/profiles、sync_source 与 2 态 origin。
func TestADR021SchemaV2FailClosedValidationMatrix(t *testing.T) {
	defer goleak.VerifyNone(t)
	cases := []struct {
		name string
		raw  string
	}{
		{"adhoc_missing_cidrs_and_domains", "version: 2\nadhoc_rules:\n  - name: r1\n    profile: p1\ninventory: {}\n"},
		{"adhoc_bad_cidr_no_mask", "version: 2\nadhoc_rules:\n  - name: r1\n    cidrs: [10.0.0.1]\n    profile: p1\ninventory: {}\n"},
		{"adhoc_bad_cidr_ipv6_zone", "version: 2\nadhoc_rules:\n  - name: r1\n    cidrs: ['fe80::1%eth0/64']\n    profile: p1\ninventory: {}\n"},
		{"adhoc_bad_domain_wildcard", "version: 2\nadhoc_rules:\n  - name: r1\n    domains: ['*.corp.internal']\n    profile: p1\ninventory: {}\n"},
		{"adhoc_bad_domain_ip", "version: 2\nadhoc_rules:\n  - name: r1\n    domains: ['10.0.0.1']\n    profile: p1\ninventory: {}\n"},
		{"adhoc_duplicate_name", "version: 2\nadhoc_rules:\n  - name: dup\n    cidrs: [10.0.0.0/8]\n    profile: p1\n  - name: dup\n    domains: [corp.internal]\n    profile: p2\ninventory: {}\n"},
		{"adhoc_bad_profile_id", "version: 2\nadhoc_rules:\n  - name: r1\n    cidrs: [10.0.0.0/8]\n    profile: 'bad id'\ninventory: {}\n"},
		{"default_identity_invalid_id", "version: 2\ninventory:\n  default_identity: 'bad id'\n"},
		{"default_identity_missing_ref", "version: 2\ninventory:\n  default_identity: missing-id\n"},
		{"profile_forbidden_opt_hostname", "version: 2\ninventory:\n  profiles:\n    p1:\n      options:\n        hostname: evil.example\n"},
		{"profile_forbidden_opt_port", "version: 2\ninventory:\n  profiles:\n    p1:\n      options:\n        port: 2222\n"},
		{"profile_forbidden_opt_user", "version: 2\ninventory:\n  profiles:\n    p1:\n      options:\n        user: root\n"},
		{"profile_forbidden_opt_proxy", "version: 2\ninventory:\n  profiles:\n    p1:\n      options:\n        proxy: { kind: disabled }\n"},
		{"profile_priv_ref_without_policy", "version: 2\ninventory:\n  profiles:\n    p1:\n      privilege_password_ref: { store: offline, item: s1 }\n"},
		{"profile_priv_none_with_ref", "version: 2\ninventory:\n  profiles:\n    p1:\n      privilege: { method: none }\n      privilege_password_ref: { store: offline, item: s1 }\n"},
		{"profile_dangling_identity", "version: 2\ninventory:\n  profiles:\n    p1:\n      identity: missing-id\n"},
		{"profile_dangling_proxy_hop", "version: 2\ninventory:\n  profiles:\n    p1:\n      proxy: { kind: jump, hops: [missing-bastion] }\n"},
		{"node_omitted_identity_unresolved", "version: 2\ninventory:\n  hosts:\n    h1: { address: 192.0.2.1 }\n  nodes:\n    n1: { host: h1 }\n"},
		{"node_duplicate_profile", "version: 2\ninventory:\n  hosts:\n    h1: { address: 192.0.2.1 }\n  identities:\n    i1: { user: ops, auth: { kind: agent } }\n  profiles:\n    p1: {}\n  nodes:\n    n1: { host: h1, identity: i1, profiles: [p1, p1] }\n"},
		{"node_missing_profile", "version: 2\ninventory:\n  hosts:\n    h1: { address: 192.0.2.1 }\n  identities:\n    i1: { user: ops, auth: { kind: agent } }\n  nodes:\n    n1: { host: h1, identity: i1, profiles: [no-such-profile] }\n"},
		{"sync_source_missing_external_id", "version: 2\ninventory:\n  hosts:\n    h1:\n      address: 192.0.2.1\n      sync_source: { format: openssh, source_key: /etc/ssh/config }\n"},
		{"sync_source_unknown_field", "version: 2\ninventory:\n  hosts:\n    h1:\n      address: 192.0.2.1\n      sync_source: { format: openssh, source_key: /etc/ssh/config, external_id: h1, bogus: 1 }\n"},
		{"origin_managed_with_parent_node", "version: 2\ninventory:\n  hosts:\n    h1: { address: 192.0.2.1 }\n  identities:\n    i1: { user: ops, auth: { kind: agent } }\n  nodes:\n    n1:\n      host: h1\n      identity: i1\n      origin: { kind: managed, parent_node: n1 }\n"},
	}
	assertDecodeFailClosedBilingual(t, cases)
}
