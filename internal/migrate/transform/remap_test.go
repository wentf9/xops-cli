package transform_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/internal/host/store/yamlcodec"
	"github.com/wentf9/xops-cli/internal/migrate/legacyschema"
	"github.com/wentf9/xops-cli/internal/migrate/transform"
)

func makeDirtyIDConfig(t *testing.T) legacyschema.LegacyConfig {
	t.Helper()
	const raw = `
schema_version: 2
credential:
  default_store: "本地 库"
  stores:
    "本地 库":
      type: encrypted-file
      path: /old/creds
      unlock: prompt
    "CON":
      type: system
hosts:
  "核心主机":
    alias: ["主别名!", "核心主机"]
    address: 10.1.0.1
  "web@1":
    alias: ["web-1"]
    address: 10.1.0.2
  "web-1":
    address: 10.1.0.3
identities:
  "运维/账号":
    user: ops
    auth_type: password
    login_password_ref: { store_id: "本地 库", item_id: "登录/密码" }
  "NUL":
    user: admin
    auth_type: password
    login_password_ref: { store_id: "CON", item_id: "CON.txt" }
nodes:
  "跳板机":
    alias: ["跳板/入口"]
    host_ref: "核心主机"
    identity_ref: "运维/账号"
    tags: ["生产/区", "prod"]
  "业务 节点":
    host_ref: "web@1"
    identity_ref: "NUL"
    proxy_jump: "ops@跳板机:2222,跳板/入口"
    tags: ["生产/区"]
    ssh_options:
      proxy_jump: "跳板机"
guardrail:
  nodes:
    "业务 节点":
      approval_threshold: dangerous
`
	cfg, err := legacyschema.DecodeLegacyConfigYAML([]byte(raw))
	if err != nil {
		t.Fatalf("DecodeLegacyConfigYAML 失败: %v", err)
	}
	return cfg
}

func TestTransformConfigIdentifierRemapCascadeAndIdempotence(t *testing.T) {
	cfg := makeDirtyIDConfig(t)

	// 1. 默认未同意（!AllowLossy && !AcceptIDRemap）：发射 Blocking IncompatIdentifierRemap。
	planBlock, err := transform.TransformConfig(context.Background(), cfg, transform.ConfigTransformOptions{})
	if err != nil {
		t.Fatalf("TransformConfig 失败: %v", err)
	}
	if !planBlock.Report.HasBlockingCategory(transform.IncompatIdentifierRemap) {
		t.Fatalf("非法旧标识符默认必须 Blocking: %+v", planBlock.Report.Findings)
	}

	// 2. 同意重映射后：全部降为 Warning，全图级联重写且 100% 通过 yamlcodec + inventory.NewGraph！
	opts := transform.ConfigTransformOptions{
		TargetOfflineVaultDir: "/v2/vault",
		AcceptIDRemap:         true,
	}
	plan1, err := transform.TransformConfig(context.Background(), cfg, opts)
	if err != nil || plan1.Report.HasBlocking() {
		t.Fatalf("AcceptIDRemap 后不应阻断: err=%v findings=%+v", err, plan1.Report.Findings)
	}
	doc1, graph1 := mustDecodeV2Config(t, plan1)
	assertRemapCascades(t, plan1, doc1, graph1)
	assertReportBilingual(t, plan1.Report)

	// 3. 严格幂等性：重复调用产出字节完全一致的 YAML 与 CanonicalJSON。
	plan2, err := transform.TransformConfig(context.Background(), cfg, opts)
	if err != nil {
		t.Fatalf("第二次 TransformConfig 失败: %v", err)
	}
	y1, _ := plan1.EncodeConfigYAML()
	y2, _ := plan2.EncodeConfigYAML()
	j1, _ := plan1.Report.CanonicalJSON()
	j2, _ := plan2.Report.CanonicalJSON()
	if !bytes.Equal(y1, y2) || !bytes.Equal(j1, j2) {
		t.Fatalf("TransformConfig 违背确定性幂等约束")
	}
}

func assertRemapCascades(t *testing.T, plan1 transform.ConfigMigrationPlan, doc1 yamlcodec.ConfigDocument, graph1 inventory.Graph) {
	t.Helper()
	// 已合法原名 "web-1" 必须原样保留（第一阶段预留，不被 "web@1" 抢占！）。
	if h, ok := doc1.Inventory.Hosts["web-1"]; !ok || h.Address != "10.1.0.3" {
		t.Fatalf("已合法旧主机 ID 'web-1' 必须原样保留: %+v", doc1.Inventory.Hosts)
	}
	newJumpNode := plan1.NodeIDRemaps["跳板机"]
	newAppNode := plan1.NodeIDRemaps["业务 节点"]
	if newJumpNode == "" || newAppNode == "" {
		t.Fatalf("NodeIDRemaps 缺失重映射节点: %+v", plan1.NodeIDRemaps)
	}
	appDTO := doc1.Inventory.Nodes[newAppNode]
	if appDTO.Proxy == nil || appDTO.Proxy.Kind != "jump" || len(appDTO.Proxy.Hops) != 2 || appDTO.Proxy.Hops[0] != "ops@"+newJumpNode+":2222" {
		t.Fatalf("多跳 ProxyJump 级联重写异常: %+v", appDTO.Proxy)
	}
	if appDTO.Options != nil && appDTO.Options.Proxy != nil {
		t.Fatalf("节点 options.proxy 必须已剥离以避免与 node.proxy 双写: %+v", appDTO.Options)
	}
	if _, ok := doc1.Policy.Guardrail.NodeOverrides[newAppNode]; !ok {
		t.Fatalf("guardrail.node_overrides 未联动重写至 %q: %+v", newAppNode, doc1.Policy.Guardrail.NodeOverrides)
	}
	if _, ok := doc1.Vault.Stores[doc1.Vault.DefaultStore]; !ok {
		t.Fatalf("default_store 未联动重写至新库名: %q", doc1.Vault.DefaultStore)
	}
	if len(graph1.Nodes()) != 2 || len(plan1.SecretMigrations) != 2 || len(plan1.Remaps) == 0 {
		t.Fatalf("图节点/凭据/重映射记录数量异常: nodes=%d tasks=%d remaps=%d",
			len(graph1.Nodes()), len(plan1.SecretMigrations), len(plan1.Remaps))
	}
	if nodes := plan1.HostToNodeIDs["核心主机"]; len(nodes) != 1 || nodes[0] != newJumpNode {
		t.Fatalf("HostToNodeIDs 旧主机名索引异常: %+v", plan1.HostToNodeIDs)
	}
}

func TestTransformConfigIDOverridesValidAndInvalid(t *testing.T) {
	const raw = `
schema_version: 2
credential:
  default_store: "旧库"
  stores:
    "旧库": { type: system }
hosts:
  "旧主机": { address: 10.2.0.1 }
identities:
  "旧身份":
    user: ops
    auth_type: password
    login_password_ref: { store_id: "旧库", item_id: "旧条目" }
nodes:
  "旧节点": { host_ref: "旧主机", identity_ref: "旧身份" }
`
	cfg, err := legacyschema.DecodeLegacyConfigYAML([]byte(raw))
	if err != nil {
		t.Fatalf("DecodeLegacyConfigYAML 失败: %v", err)
	}

	// 合法覆盖（无需 AcceptIDRemap，显式覆盖发射 SeverityInfo 且 0 Blocking）。
	plan, err := transform.TransformConfig(context.Background(), cfg, transform.ConfigTransformOptions{
		IDOverrides: map[string]string{
			"store:旧库":           "sys_main",
			"host:旧主机":           "core_host",
			"identity:旧身份":       "ops_ident",
			"node:旧节点":           "core_node",
			"secret_item:旧库/旧条目": "login_pw",
		},
	})
	if err != nil || plan.Report.HasBlocking() {
		t.Fatalf("全量显式 IDOverrides 应 0 阻断: err=%v findings=%+v", err, plan.Report.Findings)
	}
	doc, _ := mustDecodeV2Config(t, plan)
	if doc.Vault.DefaultStore != "sys_main" || doc.Inventory.Nodes["core_node"].Host != "core_host" {
		t.Fatalf("IDOverrides 未生效: vault=%+v nodes=%+v", doc.Vault, doc.Inventory.Nodes)
	}
	if ref := doc.Inventory.Identities["ops_ident"].Auth.PasswordRef; ref == nil || ref.Store != "sys_main" || ref.Item != "login_pw" {
		t.Fatalf("secret_item 显式覆盖未生效: %+v", ref)
	}
	if plan.Report.InfoCount() != 5 {
		t.Fatalf("期望 5 条 Info 覆盖记录，实得 %d", plan.Report.InfoCount())
	}

	// 非法覆盖值必须 fail-closed 返回 ErrTransformFailed。
	if _, err := transform.TransformConfig(context.Background(), cfg, transform.ConfigTransformOptions{
		IDOverrides: map[string]string{"host:旧主机": "非法 空格!"},
	}); !errors.Is(err, transform.ErrTransformFailed) {
		t.Fatalf("非法 IDOverride 必须 fail-closed 返回 ErrTransformFailed: %v", err)
	}

	// 碰撞覆盖值必须 fail-closed 返回 ErrTransformFailed。
	dupCfg, _ := legacyschema.DecodeLegacyConfigYAML([]byte(`
schema_version: 2
hosts:
  "h_a": { address: 10.2.0.1 }
  "h_b": { address: 10.2.0.2 }
`))
	if _, err := transform.TransformConfig(context.Background(), dupCfg, transform.ConfigTransformOptions{
		IDOverrides: map[string]string{"host:h_a": "same_id", "host:h_b": "same_id"},
	}); !errors.Is(err, transform.ErrTransformFailed) {
		t.Fatalf("重复 IDOverride 必须 fail-closed 返回 ErrTransformFailed: %v", err)
	}
}

// TestTransformConfig_BareIPv6RemapAndProxyJumpNoneWithProxyCommand 验证审查 P1：
//  1. 裸 IPv6 旧节点/主机 ID（"::1"、"2001:db8::1"）在 cleanToASCIIBody 之前即命中裸 IP 重映射为 <prefix>_<8hex>；
//  2. 旧节点同时设置 proxy_jump: "none" 与 ssh_options.proxy_command 时，依 RFC §3.6 代理复合代数完整透出 ProxyCommand 而非静默丢弃。
func TestTransformConfig_BareIPv6RemapAndProxyJumpNoneWithProxyCommand(t *testing.T) {
	const raw = `
schema_version: 2
hosts:
  "::1": { address: "::1" }
  "2001:db8::1": { address: "2001:db8::1" }
identities:
  ops: { user: ops, auth_type: agent }
nodes:
  "::1":
    host_ref: "::1"
    identity_ref: ops
  "2001:db8::1":
    host_ref: "2001:db8::1"
    identity_ref: ops
    proxy_jump: "none"
    ssh_options:
      proxy_command: "ssh -W %h:%p bastion"
`
	cfg, err := legacyschema.DecodeLegacyConfigYAML([]byte(raw))
	if err != nil {
		t.Fatalf("DecodeLegacyConfigYAML: %v", err)
	}
	plan, err := transform.TransformConfig(context.Background(), cfg, transform.ConfigTransformOptions{AcceptIDRemap: true})
	if err != nil || plan.Report.HasBlocking() {
		t.Fatalf("TransformConfig: err=%v findings=%+v", err, plan.Report.Findings)
	}
	doc, _ := mustDecodeV2Config(t, plan)
	idLoopback := plan.NodeIDRemaps["::1"]
	idV6 := plan.NodeIDRemaps["2001:db8::1"]
	if !strings.HasPrefix(idLoopback, "node_") || !strings.HasPrefix(idV6, "node_") {
		t.Fatalf("裸 IPv6 旧节点应重映射为 node_<8hex>，实际 loopback=%q v6=%q", idLoopback, idV6)
	}
	v6Node := doc.Inventory.Nodes[idV6]
	if v6Node.Proxy == nil || v6Node.Proxy.Kind != "command" || v6Node.Proxy.Command != "ssh -W %h:%p bastion" {
		t.Fatalf("proxy_jump=none ⊕ ssh_options.proxy_command 必须透出 ProxyCommand，实际=%+v", v6Node.Proxy)
	}
	if v6Node.Options != nil && v6Node.Options.Proxy != nil {
		t.Fatalf("节点 options.proxy 必须已剥离: %+v", v6Node.Options)
	}
}

// TestTransformConfig_DotCleanupAndDroppedNodeTargetSSHOptions 验证含 ".." 与尾随 "." 的旧节点 ID 正常收敛，
// 且节点级 ssh_options.{hostname,port,user} 剥离时向迁移报告发射 IncompatIgnoredField 告警。
func TestTransformConfig_DotCleanupAndDroppedNodeTargetSSHOptions(t *testing.T) {
	const rawDots = `
schema_version: 2
hosts:
  "h1": { address: "10.0.0.1" }
identities:
  ops: { user: ops, auth_type: agent }
nodes:
  "app..1":
    host_ref: "h1"
    identity_ref: ops
  "web.":
    host_ref: "h1"
    identity_ref: ops
    ssh_options:
      hostname: "10.0.0.99"
      port: 2222
      user: "override"
`
	cfgDots, err := legacyschema.DecodeLegacyConfigYAML([]byte(rawDots))
	if err != nil {
		t.Fatalf("DecodeLegacyConfigYAML(dots): %v", err)
	}
	planDots, err := transform.TransformConfig(context.Background(), cfgDots, transform.ConfigTransformOptions{AcceptIDRemap: true})
	if err != nil || planDots.Report.HasBlocking() {
		t.Fatalf("TransformConfig(dots): err=%v findings=%+v", err, planDots.Report.Findings)
	}
	if planDots.NodeIDRemaps["app..1"] != "app.1" || planDots.NodeIDRemaps["web."] != "web" {
		t.Fatalf("点号规范化异常: %+v", planDots.NodeIDRemaps)
	}
	ignoredCount := 0
	for _, f := range planDots.Report.Findings {
		if f.Category == transform.IncompatIgnoredField {
			ignoredCount++
		}
	}
	if ignoredCount < 3 {
		t.Fatalf("节点级 ssh_options.{hostname,port,user} 剥离应产出至少 3 条 IncompatIgnoredField 告警，实得=%d findings=%+v", ignoredCount, planDots.Report.Findings)
	}
}
