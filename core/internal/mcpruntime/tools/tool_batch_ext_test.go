package tools_test

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"strings"
	"testing"
	"unicode/utf8"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools/internal/toolutil"
	"github.com/wentf9/xops-cli/core/internal/sim"
)

func TestBuildLocalArtifactPayload_NoPartialOrOrphanSeparator(t *testing.T) {
	defer goleak.VerifyNone(t)

	stdoutNL := []byte("hello\n")
	for rem := 1; rem <= 15; rem++ {
		got := toolutil.BuildLocalArtifactPayload(stdoutNL, []byte("err"), len(stdoutNL)+rem)
		if !bytes.Equal(got, stdoutNL) {
			t.Fatalf("rem=%d(有换行) 不应追加半截/空分隔符，实际=%q", rem, got)
		}
	}
	if got := toolutil.BuildLocalArtifactPayload(stdoutNL, []byte("err"), len(stdoutNL)+16); string(got) != "hello\n--- stderr ---\ne" {
		t.Fatalf("rem=16 期望包含 1 字节 stderr，实际=%q", got)
	}

	stdoutPlain := []byte("hello")
	for rem := 1; rem <= 16; rem++ {
		got := toolutil.BuildLocalArtifactPayload(stdoutPlain, []byte("err"), len(stdoutPlain)+rem)
		if !bytes.Equal(got, stdoutPlain) {
			t.Fatalf("rem=%d(无换行) 不应追加半截/空分隔符，实际=%q", rem, got)
		}
	}

	cjkErr := []byte("错误信息")
	for extra := 1; extra <= 2; extra++ {
		got := toolutil.BuildLocalArtifactPayload(stdoutNL, cjkErr, len(stdoutNL)+15+extra)
		if !bytes.Equal(got, stdoutNL) {
			t.Fatalf("UTF-8 剩余 %d 字节不足 1 字符时不应写入孤立分隔符，实际=%q", extra, got)
		}
	}
	got3 := toolutil.BuildLocalArtifactPayload(stdoutNL, cjkErr, len(stdoutNL)+15+3)
	if string(got3) != "hello\n--- stderr ---\n错" || !utf8.Valid(got3) {
		t.Fatalf("UTF-8 剩余 3 字节期望完整写入首个汉字，实际=%q", got3)
	}
}

func TestBatchExec_CallToolGuardsAndRejectsRemovedPlaybook(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(20261204)
	clust := sim.NewSimAuditCluster()
	sink, err := clust.NewSinkFromEntropy(rng.Fork())
	if err != nil {
		t.Fatalf("NewSinkFromEntropy: %v", err)
	}
	defer func() { _ = sink.Close() }()
	pol, _ := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{ApprovalThreshold: security.RiskDangerous})
	g, err := gate.NewGate(gate.GateConfig{
		Profile: gate.PolicyProfileStrictAgent, Policy: pol, AuditSink: sink, Clock: clk, Entropy: rng.Fork(),
	})
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}
	reg, err := tools.NewRegistry(tools.RegistryConfig{Gate: g})
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}

	if _, _, err := reg.CallTool(ctx, protocol.ToolNameTerminalExec, jsontext.Value(`{"action":"batch_exec","targets":["n1"],"command":"id"}`), nil); !errors.Is(err, tools.ErrServiceUnavailable) {
		t.Fatalf("batch_exec 缺 AutomationService 期望 ErrServiceUnavailable，实际=%v", err)
	}

	triggerStrictAgentHalt(t, g, clust, sink)
	_, code, cErr := reg.CallTool(ctx, protocol.ToolNameTerminalExec, jsontext.Value(`{"action":"batch_exec","targets":["n1"],"command":"id"}`), nil)
	if code != protocol.CodeGateHalted || !errors.Is(cErr, gate.ErrGateHalted) {
		t.Fatalf("Halted 后 batch_exec 期望 CodeGateHalted(-32001)，实际 code=%d err=%v", code, cErr)
	}

	g2, _ := gate.NewGate(gate.GateConfig{
		Profile: gate.PolicyProfileStrictAgent, Policy: pol, AuditSink: sink, Clock: clk, Entropy: rng.Fork(),
	})
	reg2, _ := tools.NewRegistry(tools.RegistryConfig{Gate: g2})
	for _, tc := range []struct {
		name    string
		raw     string
		wantSub string
	}{
		{name: "unknown_param", raw: `{"action":"batch_exec","unknown_param":1}`, wantSub: "unknown"},
		{name: "removed_run_playbook_action", raw: `{"action":"run_playbook"}`, wantSub: "unknown action"},
		{name: "removed_playbook_field", raw: `{"action":"batch_exec","playbook":{}}`, wantSub: "unknown"},
		{name: "removed_extra_vars_field", raw: `{"action":"batch_exec","extra_vars":{"k":"v"}}`, wantSub: "unknown"},
	} {
		resBad, rpcCode, errBad := reg2.CallTool(ctx, protocol.ToolNameTerminalExec, jsontext.Value(tc.raw), nil)
		if !resBad.IsError || rpcCode != protocol.CodeInvalidParams || !errors.Is(errBad, protocol.ErrInvalidParams) {
			t.Fatalf("%s 期望 ErrInvalidParams(-32602)，实际 isErr=%v code=%d err=%v", tc.name, resBad.IsError, rpcCode, errBad)
		}
		var payload map[string]any
		if uErr := jsonv2.Unmarshal([]byte(resBad.StructuredContent), &payload); uErr != nil || payload["code"] != "invalid_params" || !strings.Contains(payload["message"].(string), tc.wantSub) {
			t.Fatalf("%s 错误载荷异常: uErr=%v payload=%+v", tc.name, uErr, payload)
		}
	}
}
