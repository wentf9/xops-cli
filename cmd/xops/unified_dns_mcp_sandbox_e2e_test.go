package main

import (
	"bufio"
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/internal/entry/cli"
	"github.com/wentf9/xops-cli/internal/host/store"
)

// TestADR021_MCPPhysicalSandboxIsolationE2E 端到端贯穿 cmd/xops 组合根与真实 MCP stdio 协议栈，
// 验证 ADR-021 R-B3 / R-B4 / R-B5 物理沙箱隔离：
//  1. MCP 装配期强制 OperatorReadFS == nil、Interaction == nil、Terminal == nil、AllowAdHocRules == false；
//  2. nodes(update_profile / upsert_profile / create_profile 悬空抢注 / delete_profile) 企图投毒或破坏
//     顶层只读 adhoc_rules 引用的 Profile 均遭拒载，且落盘 config.yaml 零变更；
//  3. nodes(plan_import / apply_import) 传 sync_mode=prune、follow_includes=true、file_path 全量物理拒载；
//  4. nodes(resolve) 对命中 adhoc_rules 的 CIDR 与域名 AdHoc 目标 0 命中 adhoc_rules、0 跳板注入、0 DNS 查询。
func TestADR021_MCPPhysicalSandboxIsolationE2E(t *testing.T) {
	t.Cleanup(func() { goleak.VerifyNone(t) })
	ctx := context.Background()
	_, xopsHome := setupIsolatedRootEnv(t)

	dnsStub := startLoopbackDNSStub(t, map[string]netip.Addr{
		"db.prod.canary.internal": netip.MustParseAddr("198.51.100.150"),
	})
	sshCfgPath := filepath.Join(t.TempDir(), "local_ssh_config")
	if err := os.WriteFile(sshCfgPath, []byte("Host from-disk\n  HostName 10.99.0.1\n  User ops\n"), 0o600); err != nil {
		t.Fatalf("WriteFile(local_ssh_config): %v", err)
	}

	writeConfigYAML(t, xopsHome, buildMCPSandboxADR021ConfigYAML(dnsStub.addr))

	// 1. 组合根硬隔离校验：MCP 模式物理零注入 OperatorReadFS/Interaction/Terminal 且 AllowAdHocRules == false。
	rtMCP, err := wireRuntime(ctx, cli.EngineInitOptions{}, runtimeModeMCP, strings.NewReader(""), io.Discard)
	if err != nil {
		t.Fatalf("wireRuntime(MCP): %v", err)
	}
	if rtMCP.engineCfg.OperatorReadFS != nil || rtMCP.engineCfg.Interaction != nil || rtMCP.engineCfg.Terminal != nil || rtMCP.engineCfg.AllowAdHocRules {
		_ = rtMCP.Close(ctx)
		t.Fatalf("MCP 物理沙箱装配违背: readFS=%v inter=%v term=%v allowAdHoc=%v",
			rtMCP.engineCfg.OperatorReadFS != nil, rtMCP.engineCfg.Interaction != nil,
			rtMCP.engineCfg.Terminal != nil, rtMCP.engineCfg.AllowAdHocRules)
	}
	if err := rtMCP.Close(ctx); err != nil {
		t.Fatalf("rtMCP.Close: %v", err)
	}

	// 2. 经真实 `xops mcp --transport stdio` 执行全套对抗 JSON-RPC 调用。
	reqs := buildMCPSandboxAdversarialRequests(sshCfgPath)
	resps := runMCPStdioBatch(t, ctx, reqs)

	assertMCPSandboxResponses(t, resps)

	// 3. 验证零 DNS 查询、config.yaml 零篡改且零残留锁。
	if dnsStub.Queries() != 0 {
		t.Fatalf("MCP 沙箱解析不得触发任何 DNS 查询，实际=%d", dnsStub.Queries())
	}
	invStore, err := store.NewYAMLInventoryStore(store.InventoryStoreSpec{
		ScopedFS: osfs.NewScopedRootFS(),
		RootDir:  xopsHome,
	})
	if err != nil {
		t.Fatalf("NewYAMLInventoryStore: %v", err)
	}
	doc, snap, err := invStore.LoadDocument(ctx)
	if err != nil {
		t.Fatalf("LoadDocument: %v", err)
	}
	if doc.Revision != 1 || len(doc.AdHocRules) != 2 || len(snap.Graph().Profiles()) != 1 {
		t.Fatalf("MCP 拒载后 config.yaml 不得产生副作用: rev=%d rules=%d profiles=%d",
			doc.Revision, len(doc.AdHocRules), len(snap.Graph().Profiles()))
	}
	assertZeroRemainingLocks(t, xopsHome)
}

func buildMCPSandboxADR021ConfigYAML(dnsAddr string) string {
	return `version: 2
revision: 1
policy:
  mcp_default: strict_agent
  guardrail:
    approval_threshold: dangerous
dns:
  servers:
    - "` + dnsAddr + `"
  fallback_to_system: false
  timeout: 2s
adhoc_rules:
  - name: protected-net
    cidrs: ["198.51.100.128/26"]
    domains: ["prod.canary.internal"]
    profile: prof-adhoc-guarded
  - name: dangling-rule
    cidrs: ["198.51.100.0/26"]
    profile: prof-adhoc-dangling
inventory:
  known_stores: [offline]
  hosts:
    h-bastion:
      address: 10.90.0.254
      port: 22
  identities:
    id-ops:
      user: ops
      auth:
        kind: agent
    id-guarded:
      user: corpops
      auth:
        kind: password
        password_ref:
          store: offline
          item: adhoc-pw
  profiles:
    prof-adhoc-guarded:
      identity: id-guarded
      proxy:
        kind: jump
        hops: [bastion]
      tags: [guarded]
  nodes:
    bastion:
      host: h-bastion
      identity: id-ops
`
}

type mcpRPCExpectation struct {
	id      int
	label   string
	wantErr bool
	args    map[string]any
}

func buildMCPSandboxAdversarialRequests(sshCfgPath string) []mcpRPCExpectation {
	return []mcpRPCExpectation{
		{id: 2, label: "update_profile_poison_adhoc", wantErr: true, args: map[string]any{
			"action": "update_profile", "profile": map[string]any{"id": "prof-adhoc-guarded", "identity": "id-ops"},
		}},
		{id: 3, label: "upsert_profile_poison_adhoc", wantErr: true, args: map[string]any{
			"action": "upsert_profile", "profile": map[string]any{"id": "prof-adhoc-guarded", "identity": "id-ops"},
		}},
		{id: 4, label: "create_profile_squat_dangling", wantErr: true, args: map[string]any{
			"action": "create_profile", "profile": map[string]any{"id": "prof-adhoc-dangling", "identity": "id-ops"},
		}},
		{id: 5, label: "delete_profile_adhoc", wantErr: true, args: map[string]any{
			"action": "delete_profile", "id": "prof-adhoc-guarded",
		}},
		{id: 6, label: "plan_import_prune", wantErr: true, args: map[string]any{
			"action": "plan_import", "format": "openssh", "content": "Host e1\n  HostName 10.1.1.1\n  User ops\n",
			"sync_mode": "prune", "sync_source": "mcp-scope",
		}},
		{id: 7, label: "apply_import_prune", wantErr: true, args: map[string]any{
			"action": "apply_import", "format": "openssh", "content": "Host e1\n  HostName 10.1.1.1\n  User ops\n",
			"sync_mode": "prune", "sync_source": "mcp-scope",
		}},
		{id: 8, label: "plan_import_follow_includes", wantErr: true, args: map[string]any{
			"action": "plan_import", "format": "openssh", "content": "Host e1\n  HostName 10.1.1.1\n  User ops\n",
			"follow_includes": true,
		}},
		{id: 9, label: "apply_import_follow_includes", wantErr: true, args: map[string]any{
			"action": "apply_import", "format": "openssh", "content": "Host e1\n  HostName 10.1.1.1\n  User ops\n",
			"follow_includes": true,
		}},
		{id: 10, label: "plan_import_file_path", wantErr: true, args: map[string]any{
			"action": "plan_import", "format": "openssh", "file_path": sshCfgPath,
		}},
		{id: 11, label: "apply_import_file_path", wantErr: true, args: map[string]any{
			"action": "apply_import", "format": "openssh", "file_path": sshCfgPath,
		}},
		{id: 12, label: "resolve_adhoc_cidr", wantErr: false, args: map[string]any{
			"action": "resolve", "target": "ops@198.51.100.150",
		}},
		{id: 13, label: "resolve_adhoc_domain", wantErr: false, args: map[string]any{
			"action": "resolve", "target": "ops@db.prod.canary.internal",
		}},
	}
}

func runMCPStdioBatch(t *testing.T, ctx context.Context, reqs []mcpRPCExpectation) map[int]map[string]any {
	t.Helper()
	var inBuf bytes.Buffer
	initLine := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"adr021-e2e","version":"1.0"}}}`
	inBuf.WriteString(initLine + "\n")
	for _, r := range reqs {
		raw, err := jsonv2.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      r.id,
			"method":  "tools/call",
			"params":  map[string]any{"name": "nodes", "arguments": r.args},
		})
		if err != nil {
			t.Fatalf("Marshal(%s): %v", r.label, err)
		}
		inBuf.Write(raw)
		inBuf.WriteByte('\n')
	}

	var outBuf, errBuf bytes.Buffer
	code := runProcessWithContext(ctx, []string{"mcp", "--transport", "stdio"}, &inBuf, &outBuf, &errBuf)
	if code != 0 {
		t.Fatalf("mcp --transport stdio 退出码异常: code=%d stderr=%q stdout=%q", code, errBuf.String(), outBuf.String())
	}

	byID := make(map[int]map[string]any, len(reqs)+1)
	sc := bufio.NewScanner(&outBuf)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var resp map[string]any
		if err := jsonv2.Unmarshal([]byte(line), &resp); err != nil {
			t.Fatalf("Unmarshal MCP stdio 响应失败: %v raw=%q", err, line)
		}
		if idF, ok := resp["id"].(float64); ok {
			byID[int(idF)] = resp
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("Scanner(MCP stdout): %v", err)
	}
	return byID
}

func assertMCPSandboxResponses(t *testing.T, resps map[int]map[string]any) {
	t.Helper()
	if resps[1] == nil || resps[1]["error"] != nil {
		t.Fatalf("MCP initialize 失败: %+v", resps[1])
	}
	for id := 2; id <= 11; id++ {
		resp := resps[id]
		if resp == nil {
			t.Fatalf("缺少 MCP 响应 id=%d", id)
		}
		if !isMCPResponseError(resp) {
			t.Fatalf("MCP 沙箱对抗用例 id=%d 必须拒载，实际返回成功: %+v", id, resp)
		}
	}
	for _, id := range []int{12, 13} {
		resp := resps[id]
		if resp == nil || isMCPResponseError(resp) {
			t.Fatalf("MCP resolve(id=%d) 不应报错: %+v", id, resp)
		}
		raw, _ := jsonv2.Marshal(resp["result"])
		body := string(raw)
		if !strings.Contains(body, `"hop_count":1`) || !strings.Contains(body, `"origin_kind":"ad_hoc"`) ||
			strings.Contains(body, "adhoc_rule") || strings.Contains(body, "prof-adhoc-guarded") || strings.Contains(body, "bastion") {
			t.Fatalf("MCP resolve(id=%d) 严禁命中 adhoc_rules 或注入跳板/模板: %s", id, body)
		}
	}
}

func isMCPResponseError(resp map[string]any) bool {
	if resp["error"] != nil {
		return true
	}
	resMap, ok := resp["result"].(map[string]any)
	if !ok {
		return false
	}
	isErr, _ := resMap["isError"].(bool)
	return isErr
}
