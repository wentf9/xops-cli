package mcpruntime_test

import (
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"slices"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/internal/mcpruntime"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
)

func TestResolveEnabledTools_PresetsDeduplicationAndFailClosed(t *testing.T) {
	defer goleak.VerifyNone(t)

	coreTools := mcpruntime.DefaultCoreToolNames()
	wantCore := []string{
		protocol.ToolNameNodes,
		protocol.ToolNameTerminalExec,
		protocol.ToolNameTerminalSession,
		protocol.ToolNameFile,
		protocol.ToolNameTransfer,
		protocol.ToolNameTunnel,
	}
	if !slices.Equal(coreTools, wantCore) {
		t.Fatalf("DefaultCoreToolNames 失配: got=%v want=%v", coreTools, wantCore)
	}
	allTools := mcpruntime.AllToolNames()
	wantAll := append(slices.Clone(wantCore), protocol.ToolNameGUI)
	if !slices.Equal(allTools, wantAll) {
		t.Fatalf("AllToolNames 失配: got=%v want=%v", allTools, wantAll)
	}

	// Mutating returned slices must not affect subsequent calls.
	coreTools[0] = "mutated"
	allTools[0] = "mutated"
	if mcpruntime.DefaultCoreToolNames()[0] != protocol.ToolNameNodes || mcpruntime.AllToolNames()[0] != protocol.ToolNameNodes {
		t.Fatal("DefaultCoreToolNames/AllToolNames 必须返回独立切片拷贝")
	}

	assertResolveEnabledToolsValidCases(t, wantCore, wantAll)
	assertResolveEnabledToolsInvalidCases(t)
}

func assertResolveEnabledToolsValidCases(t *testing.T, wantCore, wantAll []string) {
	t.Helper()
	validCases := []struct {
		name string
		raw  []string
		want []string
	}{
		{"nil_defaults_to_all", nil, wantAll},
		{"core_preset", []string{"core"}, wantCore},
		{"all_preset", []string{"all"}, wantAll},
		{"core_plus_gui", []string{"core", "gui"}, wantAll},
		{"dedup_and_canonical_order", []string{"file", "nodes", "file", "terminal_exec"}, []string{"nodes", "terminal_exec", "file"}},
		{"case_and_trim", []string{" CORE ", " GUI "}, wantAll},
		{"single_gui", []string{"gui"}, []string{"gui"}},
	}
	for _, tc := range validCases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := mcpruntime.ResolveEnabledTools(tc.raw)
			if err != nil {
				t.Fatalf("ResolveEnabledTools(%v) 意外失败: %v", tc.raw, err)
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("ResolveEnabledTools(%v) = %v, want %v", tc.raw, got, tc.want)
			}
		})
	}
}

func assertResolveEnabledToolsInvalidCases(t *testing.T) {
	t.Helper()
	invalidCases := []struct {
		name string
		raw  []string
	}{
		{"empty_non_nil", []string{}},
		{"unknown_tool", []string{"unknown_tool"}},
		{"core_plus_unknown", []string{"core", "playbook"}},
		{"empty_string", []string{""}},
		{"blank_string", []string{"   "}},
		{"unsplit_csv", []string{"nodes,file"}},
		{"bidi_rlo", []string{"nodes\u202e"}},
		{"control_newline", []string{"nodes\n"}},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := mcpruntime.ResolveEnabledTools(tc.raw)
			if !errors.Is(err, mcpruntime.ErrInvalidConfig) {
				t.Fatalf("ResolveEnabledTools(%v) 期望 ErrInvalidConfig，实际 got=%v err=%v", tc.raw, got, err)
			}
		})
	}
}

func TestMCPRuntime_EnabledToolsFilteringAndFailClosedDispatch(t *testing.T) {
	defer goleak.VerifyNone(t)

	t.Run("core_preset_hides_and_blocks_gui", assertCorePresetHidesAndBlocksGUI)
	t.Run("all_preset_and_nil_expose_all_7_tools", assertAllPresetAndNilExposeAll7)
	t.Run("custom_subset_filters_and_rejects_unlisted_tools", assertCustomSubsetFiltersAndRejects)
	t.Run("new_server_rejects_empty_and_unknown_enabled_tools", assertNewServerRejectsInvalidEnabledTools)
}

func assertCorePresetHidesAndBlocksGUI(t *testing.T) {
	rig := newMCPUnitRig(t, mcpUnitOpts{enabledTools: []string{"core"}})
	defer rig.close(t)

	names := listToolNamesFromServer(t, rig.srv)
	if !slices.Equal(names, mcpruntime.DefaultCoreToolNames()) {
		t.Fatalf("core tools/list 失配: got=%v want=%v", names, mcpruntime.DefaultCoreToolNames())
	}
	if res, _ := callToolJSON(t, rig.srv, 10, protocol.ToolNameNodes, map[string]any{"action": "list_nodes"}); res.IsError {
		t.Fatalf("已启用的 nodes 工具调用不应失败: %+v", res)
	}
	assertDisabledToolRejected(t, rig.srv, 11, protocol.ToolNameGUI, map[string]any{"action": "list_sessions"})

	unknownResp := callRPC(t, rig.srv, 12, "tools/call", map[string]any{"name": "evil_tool", "arguments": map[string]any{}})
	if unknownResp.Error == nil || unknownResp.Error.Code != protocol.CodeInvalidParams {
		t.Fatalf("未知工具期望 CodeInvalidParams(-32602)，实际=%+v", unknownResp.Error)
	}
	var unkPayload protocol.ToolErrorPayload
	if err := jsonv2.Unmarshal(unknownResp.Error.Data, &unkPayload); err != nil || unkPayload.Code != "tool_not_found" {
		t.Fatalf("未知工具 Error.Data 失配: err=%v payload=%+v", err, unkPayload)
	}
}

func assertDisabledToolRejected(t *testing.T, srv *mcpruntime.Server, id int64, toolName string, args map[string]any) {
	t.Helper()
	resp := callRPC(t, srv, id, "tools/call", map[string]any{"name": toolName, "arguments": args})
	if resp.Error == nil || resp.Error.Code != protocol.CodeInvalidParams {
		t.Fatalf("禁用工具 %q 期望 CodeInvalidParams(-32602)，实际=%+v", toolName, resp.Error)
	}
	wantSubstr := `tool "` + toolName + `" is disabled`
	if !strings.Contains(resp.Error.Message, wantSubstr) ||
		!strings.Contains(resp.Error.Message, "--tools") ||
		!strings.Contains(resp.Error.Message, "mcp.enabled_tools") {
		t.Fatalf("禁用工具 %q 报错缺少清晰指引: %q", toolName, resp.Error.Message)
	}
	var payload protocol.ToolErrorPayload
	if err := jsonv2.Unmarshal(resp.Error.Data, &payload); err != nil || payload.Code != "tool_disabled" {
		t.Fatalf("禁用工具 %q Error.Data 失配: err=%v payload=%+v", toolName, err, payload)
	}
}

func assertAllPresetAndNilExposeAll7(t *testing.T) {
	for _, tc := range []struct {
		name  string
		tools []string
	}{
		{"nil_default", nil},
		{"all_preset", []string{"all"}},
		{"core_plus_gui", []string{"core", "gui"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rig := newMCPUnitRig(t, mcpUnitOpts{enabledTools: tc.tools})
			defer rig.close(t)

			names := listToolNamesFromServer(t, rig.srv)
			if !slices.Equal(names, mcpruntime.AllToolNames()) {
				t.Fatalf("%s tools/list 失配: got=%v want=%v", tc.name, names, mcpruntime.AllToolNames())
			}
		})
	}
}

func assertCustomSubsetFiltersAndRejects(t *testing.T) {
	rig := newMCPUnitRig(t, mcpUnitOpts{enabledTools: []string{"file", "nodes", "terminal_exec"}})
	defer rig.close(t)

	names := listToolNamesFromServer(t, rig.srv)
	want := []string{protocol.ToolNameNodes, protocol.ToolNameTerminalExec, protocol.ToolNameFile}
	if !slices.Equal(names, want) {
		t.Fatalf("自定义子集 tools/list 失配: got=%v want=%v", names, want)
	}
	for i, disabled := range []string{
		protocol.ToolNameTunnel,
		protocol.ToolNameTransfer,
		protocol.ToolNameTerminalSession,
		protocol.ToolNameGUI,
	} {
		assertDisabledToolRejected(t, rig.srv, int64(20+i), disabled, map[string]any{})
	}
}

func assertNewServerRejectsInvalidEnabledTools(t *testing.T) {
	baseRig := newMCPUnitRig(t, mcpUnitOpts{})
	defer baseRig.close(t)

	for _, bad := range [][]string{
		{},
		{"bogus"},
		{"core", "bogus"},
		{"nodes\u202e"},
	} {
		_, err := mcpruntime.NewServer(mcpruntime.ServerConfig{
			Gate:         baseRig.gate,
			Clock:        baseRig.clk,
			Entropy:      baseRig.rng.Fork(),
			SystemBus:    baseRig.bus,
			EnabledTools: bad,
		})
		if !errors.Is(err, mcpruntime.ErrInvalidConfig) {
			t.Fatalf("NewServer(EnabledTools=%v) 期望 ErrInvalidConfig，实际=%v", bad, err)
		}
	}
}

func listToolNamesFromServer(t *testing.T, srv *mcpruntime.Server) []string {
	t.Helper()
	_, err := srv.Prepare(context.Background())
	requireNoErr(t, err, "Prepare")
	listResp := callRPC(t, srv, 1, "tools/list", nil)
	if listResp.Error != nil {
		t.Fatalf("tools/list 失败: %+v", listResp.Error)
	}
	var listRes protocol.ListToolsResult
	requireNoErr(t, jsonv2.Unmarshal(listResp.Result, &listRes), "Unmarshal ListToolsResult")
	names := make([]string, 0, len(listRes.Tools))
	for _, desc := range listRes.Tools {
		names = append(names, desc.Name)
	}
	return names
}
