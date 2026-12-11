package protocol_test

import (
	jsonv2 "encoding/json/v2"
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/fsm"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestSchemasContract_AllSevenSelfDescribingAndAdapterSafe(t *testing.T) {
	defer goleak.VerifyNone(t)

	byName, canonListBytes := loadToolSchemaMap(t)
	totalWireBytes := 0
	for name, entry := range byName {
		totalWireBytes += len(entry.desc) + len(entry.raw) + len(name) + 64
		t.Logf("tool %-18s canon=%5d schema=%5d desc=%3d", name, entry.canonBytes, len(entry.raw), len(entry.desc))
		assertPureEnglishSchema(t, name, entry.desc, entry.raw)
		assertAdditionalPropsFalse(t, name, entry.obj)
		if entry.obj["type"] != "object" || len(digObj(t, entry.obj, "properties")) == 0 {
			t.Fatalf("工具 %q 根 Schema 必须为非空 object", name)
		}
		if _, hasApproval := digObj(t, entry.obj, "properties")["approval"]; hasApproval {
			t.Fatalf("工具 %q 根 Schema 严禁包含已物理删除的 approval 属性（ADR-023）", name)
		}
		walkSchemaStrict(t, name, "$", entry.obj)
	}
	const maxToolsListBytes = 24 * 1024
	if totalWireBytes >= maxToolsListBytes || canonListBytes >= maxToolsListBytes {
		t.Fatalf("tools/list 线协议总字节预算超限 (wire=%d canon=%d >= %d)，须严守 < 24 KiB 边界", totalWireBytes, canonListBytes, maxToolsListBytes)
	}
	t.Logf("tools/list bytes: wire_budget=%d canonical=%d limit=%d", totalWireBytes, canonListBytes, maxToolsListBytes)
	assertPhase1To3PatternsAndBounds(t, byName)
	assertWave2SchemaContracts(t, byName)
	assertStrictNestedAdditionalPropsFalse(t, byName)
	assertNodesSchemaStrictADR021(t, byName[protocol.ToolNameNodes])
	assertDomainEnumParity(t, byName)
	assertTransferSchemaOverwriteAndExpandDocs(t, byName[protocol.ToolNameTransfer].obj)
}

func assertTransferSchemaOverwriteAndExpandDocs(t *testing.T, transferObj map[string]any) {
	t.Helper()
	props, ok := transferObj["properties"].(map[string]any)
	if !ok {
		t.Fatal("transfer Schema 缺失 properties")
	}
	getDesc := func(field string) string {
		m, ok := props[field].(map[string]any)
		if !ok {
			t.Fatalf("transfer Schema 缺失字段 %q", field)
		}
		d, _ := m["description"].(string)
		return d
	}
	expandDesc := getDesc("expand_into_dir")
	if !strings.Contains(expandDesc, "nest the source basename under remote_path") || strings.Contains(expandDesc, "instead of nesting") {
		t.Fatalf("transfer.expand_into_dir 描述方向错误: %q", expandDesc)
	}
	ovDesc := getDesc("overwrite")
	if !strings.Contains(ovDesc, "start(direction=upload)/resume") || !strings.Contains(ovDesc, "start(direction=download), upload, and download require overwrite=true") {
		t.Fatalf("transfer.overwrite 描述未准确限定 expected_anchor 适用范围: %q", ovDesc)
	}
	ncDesc := getDesc("no_clobber")
	if !strings.Contains(ncDesc, "start(direction=upload)/resume") {
		t.Fatalf("transfer.no_clobber 描述未准确限定 expected_anchor 适用范围: %q", ncDesc)
	}
}

type parsedToolSchema struct {
	desc, raw  string
	canonBytes int
	obj        map[string]any
}

func loadToolSchemaMap(t *testing.T) (map[string]parsedToolSchema, int) {
	t.Helper()
	defs := must(protocol.ToolDescriptors())(t)
	if len(defs) != 7 {
		t.Fatalf("期望 7 个工具，实际=%d", len(defs))
	}
	listRaw := must(protocol.MarshalCanonical(protocol.ListToolsResult{Tools: defs}))(t)
	out := make(map[string]parsedToolSchema, len(defs))
	for _, d := range defs {
		var obj map[string]any
		if err := jsonv2.Unmarshal(d.InputSchema, &obj); err != nil {
			t.Fatalf("反序列化 %q Schema 失败: %v", d.Name, err)
		}
		toolCanon := must(protocol.MarshalCanonical(d))(t)
		out[d.Name] = parsedToolSchema{d.Description, string(d.InputSchema), len(toolCanon), obj}
	}
	return out, len(listRaw)
}

func assertPureEnglishSchema(t *testing.T, name, desc, raw string) {
	t.Helper()
	if strings.TrimSpace(desc) == "" {
		t.Fatalf("工具 %q 描述为空", name)
	}
	for _, r := range desc + raw {
		if unicode.Is(unicode.Han, r) || (r >= 0x3000 && r <= 0x303F) || (r >= 0xFF00 && r <= 0xFFEF) {
			t.Fatalf("工具 %q 含非英文字符 %q", name, r)
		}
	}
}

func walkSchemaStrict(t *testing.T, tool, path string, node map[string]any) {
	t.Helper()
	assertSchemaNodeTypedAndClean(t, tool, path, node)
	if props, ok := node["properties"].(map[string]any); ok {
		assertRequiredSubsetOfProps(t, tool, path, node, props)
		walkSchemaProps(t, tool, path, props)
	}
	if items, ok := node["items"].(map[string]any); ok {
		walkSchemaStrict(t, tool, path+"[]", items)
	}
	if ap, ok := node["additionalProperties"].(map[string]any); ok {
		walkSchemaStrict(t, tool, path+".*", ap)
	}
}

func assertSchemaNodeTypedAndClean(t *testing.T, tool, path string, node map[string]any) {
	t.Helper()
	for _, banned := range []string{"oneOf", "anyOf", "allOf", "$ref", "$defs"} {
		if _, exists := node[banned]; exists {
			t.Fatalf("工具 %q 路径 %s 禁止使用 %q", tool, path, banned)
		}
	}
	typ, hasType := node["type"]
	if !hasType {
		t.Fatalf("工具 %q 路径 %s 缺少必需 type 声明", tool, path)
	}
	if s, ok := typ.(string); !ok || !slices.Contains([]string{"object", "array", "string", "integer", "number", "boolean"}, s) {
		t.Fatalf("工具 %q 路径 %s type 必须为单标量字符串，实际=%#v", tool, path, typ)
	}
}

func assertRequiredSubsetOfProps(t *testing.T, tool, path string, node, props map[string]any) {
	t.Helper()
	rawReq, hasReq := node["required"]
	if !hasReq {
		return
	}
	reqList, ok := rawReq.([]any)
	if !ok {
		t.Fatalf("工具 %q 路径 %s required 非数组", tool, path)
	}
	for _, item := range reqList {
		if k, _ := item.(string); props[k] == nil {
			t.Fatalf("工具 %q 路径 %s required 项 %q 不在 properties 中", tool, path, k)
		}
	}
}

func walkSchemaProps(t *testing.T, tool, path string, props map[string]any) {
	t.Helper()
	for k, v := range props {
		child, ok := v.(map[string]any)
		if !ok {
			t.Fatalf("工具 %q 路径 %s.%s 非对象节点", tool, path, k)
		}
		if desc, _ := child["description"].(string); strings.TrimSpace(desc) == "" {
			t.Fatalf("工具 %q 路径 %s.%s 缺少非空 description", tool, path, k)
		}
		walkSchemaStrict(t, tool, path+"."+k, child)
	}
}

func assertNodesSchemaStrictADR021(t *testing.T, entry parsedToolSchema) {
	t.Helper()
	descLow, rawLow := strings.ToLower(entry.desc), strings.ToLower(entry.raw)
	for _, banned := range []string{"openssh", "tier-4", "tier4"} {
		if strings.Contains(descLow, banned) || strings.Contains(rawLow, banned) {
			t.Fatalf("nodes ADR-021 违例：包含禁用词 %q", banned)
		}
	}
	props := digObj(t, entry.obj, "properties")
	for _, banned := range []string{"follow_includes", "file_path"} {
		if _, ok := props[banned]; ok {
			t.Fatalf("nodes Schema 禁止暴露 %q", banned)
		}
	}
}

func assertPhase1To3PatternsAndBounds(t *testing.T, byName map[string]parsedToolSchema) {
	t.Helper()
	tp := func(tool string) map[string]any { return digObj(t, byName[tool].obj, "properties") }
	assertEnumExact(t, tp(protocol.ToolNameTerminalExec), "action", []string{"exec", "exec_privileged", "probe_shell", "batch_exec", "read_artifact"})
	for _, removed := range []string{"playbook", "extra_vars"} {
		if _, ok := tp(protocol.ToolNameTerminalExec)[removed]; ok {
			t.Fatalf("terminal_exec Schema 不应暴露已移除的 %q 字段", removed)
		}
	}
	assertEnumExact(t, tp(protocol.ToolNameTerminalSession), "action", []string{"open", "read", "write", "resize", "signal", "inspect", "close", "list"})
	if digObj(t, tp(protocol.ToolNameTerminalExec), "artifact_id")["pattern"] != "^[A-Za-z0-9_-]{1,64}$" {
		t.Fatalf("artifact_id pattern 失配")
	}
	assertPermOctalPatternStrict(t, "file.perm_octal", digObj(t, tp(protocol.ToolNameFile), "perm_octal"))
	assertPermOctalPatternStrict(t, "transfer.perm_octal", digObj(t, tp(protocol.ToolNameTransfer), "perm_octal"))
	assertEnumExact(t, tp(protocol.ToolNameGUI), "action", []string{"exec", "open_session", "inspect_session", "close_session", "list_sessions"})
	if !strings.Contains(digObj(t, tp(protocol.ToolNameTunnel), "tun_mode")["description"].(string), "unsupported") {
		t.Fatalf("tunnel.tun_mode 描述须注明 ethernet 运行期不支持")
	}
	for _, b := range []struct {
		tool, f, k string
		want       float64
	}{
		{protocol.ToolNameTerminalExec, "concurrency", "maximum", 64},
		{protocol.ToolNameTerminalSession, "max_buffer_bytes", "maximum", 16777216},
		{protocol.ToolNameTerminalSession, "wait_ms", "maximum", 30000},
		{protocol.ToolNameTerminalSession, "idle_ms", "minimum", 0}, {protocol.ToolNameTerminalSession, "idle_ms", "maximum", 5000},
		{protocol.ToolNameTransfer, "total_bytes", "maximum", 10737418240},
		{protocol.ToolNameTransfer, "max_chunk_bytes", "maximum", 67108864},
		{protocol.ToolNameTunnel, "tun_local_unit", "maximum", 4096},
		{protocol.ToolNameTunnel, "tun_remote_unit", "maximum", 4096},
		{protocol.ToolNameGUI, "ttl_seconds", "minimum", 1}, {protocol.ToolNameGUI, "ttl_seconds", "maximum", 86400},
		{protocol.ToolNameGUI, "request_id", "minLength", 1}, {protocol.ToolNameGUI, "request_id", "maxLength", 128},
	} {
		if got, ok := digObj(t, tp(b.tool), b.f)[b.k].(float64); !ok || got != b.want {
			t.Fatalf("%s.%s.%s 期望=%v 实际=%v", b.tool, b.f, b.k, b.want, got)
		}
	}
}

func assertWave2SchemaContracts(t *testing.T, byName map[string]parsedToolSchema) {
	t.Helper()
	tp := func(tool string) map[string]any { return digObj(t, byName[tool].obj, "properties") }
	for _, tc := range []struct {
		tool, field, wantType string
		subs                  []string
	}{
		{protocol.ToolNameNodes, "tag", "string", []string{"list_nodes"}},
		{protocol.ToolNameNodes, "query", "string", []string{"list_nodes", "endpoint"}},
		{protocol.ToolNameNodes, "include_resolved", "boolean", []string{"list_nodes", "default false"}},
		{protocol.ToolNameNodes, "check_private_keys", "boolean", []string{"sandbox", "key_signer_unavailable"}},
		{protocol.ToolNameTerminalExec, "action", "string", []string{"batch_exec", "does not inherit node privilege"}},
		{protocol.ToolNameTerminalSession, "action", "string", []string{"list"}},
		{protocol.ToolNameTerminalSession, "data", "string", []string{"ConPTY", `\r`, `"DQ=="`}},
		{protocol.ToolNameTerminalSession, "wait_ms", "integer", []string{"read", "write"}},
		{protocol.ToolNameTerminalSession, "idle_ms", "integer", []string{"0..5000", "wait_ms", "min(100, wait_ms)", "read", "write"}},
		{protocol.ToolNameTerminalSession, "strip_ansi", "boolean", []string{"read", "write"}},
		{protocol.ToolNameTerminalSession, "include_b64", "boolean", []string{"read", "write"}},
		{protocol.ToolNameTerminalSession, "max_bytes", "integer", []string{"read", "write"}},
		{protocol.ToolNameTransfer, "action", "string", []string{"--transfer-root", "file read"}},
		{protocol.ToolNameTransfer, "direction", "string", []string{"--transfer-root", "local_dest", "pull", "file read"}},
		{protocol.ToolNameTransfer, "active_only", "boolean", []string{"recover(all=true)", "default false", "omitted_terminal_count"}},
		{protocol.ToolNameGUI, "ttl_seconds", "integer", []string{"1..86400", "open_session"}},
		{protocol.ToolNameGUI, "request_id", "string", []string{"open_session", "idempotency"}},
	} {
		prop := digObj(t, tp(tc.tool), tc.field)
		if prop["type"] != tc.wantType {
			t.Fatalf("%s.%s.type 期望=%q 实际=%v", tc.tool, tc.field, tc.wantType, prop["type"])
		}
		assertDescContainsAll(t, tc.tool+"."+tc.field, prop["description"].(string), tc.subs...)
	}
	assertDescContainsAll(t, "terminal_session.desc", byName[protocol.ToolNameTerminalSession].desc, "list")
}

func assertDescContainsAll(t *testing.T, label, desc string, subs ...string) {
	t.Helper()
	for _, s := range subs {
		if !strings.Contains(desc, s) {
			t.Fatalf("%s 描述缺少 %q: %q", label, s, desc)
		}
	}
}

func assertPermOctalPatternStrict(t *testing.T, label string, prop map[string]any) {
	t.Helper()
	pat, _ := prop["pattern"].(string)
	re, err := regexp.Compile(pat)
	if err != nil {
		t.Fatalf("%s 正则编译失败 (%q): %v", label, pat, err)
	}
	for _, okVal := range []string{"001", "644", "755", "777", "0001", "0644", "0755", "0777"} {
		if !re.MatchString(okVal) {
			t.Fatalf("%s 正则 %q 必须匹配 %q", label, pat, okVal)
		}
	}
	for _, bad := range []string{"", "0", "64", "000", "0000", "1000", "0778", "00644", "rwx"} {
		if re.MatchString(bad) {
			t.Fatalf("%s 正则 %q 必须拒绝 %q", label, pat, bad)
		}
	}
}

func assertStrictNestedAdditionalPropsFalse(t *testing.T, byName map[string]parsedToolSchema) {
	t.Helper()
	at := func(tool string, ks ...string) map[string]any { return digObj(t, byName[tool].obj, ks...) }
	for label, obj := range map[string]map[string]any{
		"file.edits[]":           at(protocol.ToolNameFile, "properties", "edits", "items"),
		"terminal_exec.selector": at(protocol.ToolNameTerminalExec, "properties", "selector"),
	} {
		assertAdditionalPropsFalse(t, label, obj)
	}
	for label, obj := range map[string]map[string]any{
		"file.expected_anchor":     at(protocol.ToolNameFile, "properties", "expected_anchor"),
		"transfer.expected_anchor": at(protocol.ToolNameTransfer, "properties", "expected_anchor"),
		"terminal_session.handle":  at(protocol.ToolNameTerminalSession, "properties", "handle"),
		"transfer.handle":          at(protocol.ToolNameTransfer, "properties", "handle"),
		"tunnel.handle":            at(protocol.ToolNameTunnel, "properties", "handle"),
		"gui.handle":               at(protocol.ToolNameGUI, "properties", "handle"),
		"nodes.host":               at(protocol.ToolNameNodes, "properties", "host"),
		"nodes.identity":           at(protocol.ToolNameNodes, "properties", "identity"),
		"nodes.profile":            at(protocol.ToolNameNodes, "properties", "profile"),
		"nodes.node":               at(protocol.ToolNameNodes, "properties", "node"),
		"nodes.bundle":             at(protocol.ToolNameNodes, "properties", "bundle"),
	} {
		assertCompactedOpaqueObject(t, label, obj)
	}
}

func assertCompactedOpaqueObject(t *testing.T, label string, obj map[string]any) {
	t.Helper()
	if obj["type"] != "object" {
		t.Fatalf("%s 必须为 type=object，实际=%v", label, obj["type"])
	}
	if desc, _ := obj["description"].(string); strings.TrimSpace(desc) == "" {
		t.Fatalf("%s 缺少非空 description", label)
	}
	if _, expanded := obj["properties"]; expanded {
		t.Fatalf("%s 已压缩为不透明对象，不应展开 properties", label)
	}
}

func assertDomainEnumParity(t *testing.T, byName map[string]parsedToolSchema) {
	t.Helper()
	at := func(tool string, ks ...string) map[string]any { return digObj(t, byName[tool].obj, ks...) }
	cases := []struct {
		props map[string]any
		key   string
		want  []string
	}{
		{at(protocol.ToolNameTunnel, "properties"), "mux_action", []string{"check", "conninfo", "channels", "forward", "cancel", "exit", "stop"}},
		{at(protocol.ToolNameTunnel, "properties"), "direction", enumStrings(t, ports.ForwardLocal, ports.ForwardTUN, ports.ForwardDirection.String)},
		{at(protocol.ToolNameTunnel, "properties"), "bind_kind", enumStrings(t, ports.ForwardEndpointTCP, ports.ForwardEndpointUnix, ports.ForwardEndpointKind.String)},
		{at(protocol.ToolNameTunnel, "properties"), "target_kind", enumStrings(t, ports.ForwardEndpointTCP, ports.ForwardEndpointUnix, ports.ForwardEndpointKind.String)},
		{at(protocol.ToolNameTunnel, "properties"), "tun_mode", enumStrings(t, ports.TUNModePointToPoint, ports.TUNModeEthernet, ports.TUNMode.String)},
		{at(protocol.ToolNameTransfer, "properties"), "direction", enumStrings(t, fsm.TransferDirectionUpload, fsm.TransferDirectionDownload, fsm.TransferDirection.String)},
		{at(protocol.ToolNameTerminalExec, "properties"), "risk", enumStrings(t, security.RiskSafe, security.RiskDangerous, security.RiskLevel.String)},
		{at(protocol.ToolNameNodes, "properties"), "sync_mode", []string{inventory.ImportSyncAddOnly.String(), inventory.ImportSyncUpsert.String()}},
		{at(protocol.ToolNameNodes, "properties"), "merge_policy", enumStrings(t, inventory.ImportMergePreserveManual, inventory.ImportMergeSyncNativeMetadata, inventory.ImportMergePolicy.String)},
	}
	for _, tc := range cases {
		assertEnumExact(t, tc.props, tc.key, tc.want)
	}
}

func assertAdditionalPropsFalse(t *testing.T, label string, obj map[string]any) {
	t.Helper()
	if ap, ok := obj["additionalProperties"].(bool); !ok || ap {
		t.Fatalf("%s 必须显式设置 additionalProperties=false", label)
	}
}

func assertEnumExact(t *testing.T, props map[string]any, key string, want []string) {
	t.Helper()
	rawEnum, _ := digObj(t, props, key)["enum"].([]any)
	got := make([]string, 0, len(rawEnum))
	for _, v := range rawEnum {
		if s, ok := v.(string); ok {
			got = append(got, s)
		}
	}
	gotS, wantS := slices.Clone(got), slices.Clone(want)
	slices.Sort(gotS)
	slices.Sort(wantS)
	if len(got) != len(rawEnum) || len(slices.Compact(slices.Clone(gotS))) != len(got) || !slices.Equal(gotS, wantS) {
		t.Fatalf("%s.enum 集合失配: got=%v want=%v", key, got, want)
	}
}

func enumStrings[T ~uint8](t *testing.T, lo, hi T, name func(T) string) []string {
	t.Helper()
	if lo > hi {
		t.Fatalf("枚举范围倒置: lo=%d hi=%d", lo, hi)
	}
	out := make([]string, 0, int(hi-lo)+1)
	for v := lo; v <= hi; v++ {
		out = append(out, name(v))
	}
	return out
}

func digObj(t *testing.T, cur map[string]any, keys ...string) map[string]any {
	t.Helper()
	for _, k := range keys {
		next, ok := cur[k].(map[string]any)
		if !ok {
			t.Fatalf("路径 %v 缺少对象成员 %q (keys=%v)", keys, k, sortedKeys(cur))
		}
		cur = next
	}
	return cur
}

func sortedKeys(m map[string]any) []string { return slices.Sorted(maps.Keys(m)) }

func must[T any](v T, err error) func(*testing.T) T {
	return func(t *testing.T) T {
		t.Helper()
		if err != nil {
			t.Fatalf("构造测试样本失败: %v", err)
		}
		return v
	}
}
