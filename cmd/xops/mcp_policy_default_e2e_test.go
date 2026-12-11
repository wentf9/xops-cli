package main

import (
	"bufio"
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/entry/cli"
)

func TestMCPApprovalChannelIsolation_LiveStdioAndWireRuntime(t *testing.T) {
	defer goleak.VerifyNone(t)

	t.Run("mcp_unset_guardrail_returns_elicitation_unsupported_without_challenge", func(t *testing.T) {
		_, xopsHome := setupIsolatedRootEnv(t)
		writeConfigYAML(t, xopsHome, buildMCPPolicyDefaultNodeYAML(""))
		ctx := context.Background()

		assertWiredApproverAndPolicy(t, ctx, runtimeModeMCP, engine.PolicyProfileStrictAgent, security.RiskModerate, false)

		payload := callMCPStdioTerminalExec(t, ctx, `{"action":"exec","target":"n1","command":"uname -a"}`)
		assertMCPElicitationUnsupportedPayload(t, payload)

		legacyPayload := callMCPStdioTerminalExec(t, ctx, `{"action":"exec","target":"n1","command":"uname -a","approval":{"verdict":"allow"}}`)
		if legacyPayload["code"] != "invalid_params" {
			t.Fatalf("废弃 approval 入参期望被严格 Schema 拒收为 code=invalid_params，实际 payload=%+v", legacyPayload)
		}
		assertZeroRemainingLocks(t, xopsHome)
	})

	t.Run("mcp_guardrail_moderate_returns_elicitation_unsupported", func(t *testing.T) {
		_, xopsHome := setupIsolatedRootEnv(t)
		policyBlock := "policy:\n  guardrail:\n    approval_threshold: moderate\n"
		writeConfigYAML(t, xopsHome, buildMCPPolicyDefaultNodeYAML(policyBlock))
		ctx := context.Background()

		assertWiredApproverAndPolicy(t, ctx, runtimeModeMCP, engine.PolicyProfileStrictAgent, security.RiskModerate, false)

		payload := callMCPStdioTerminalExec(t, ctx, `{"action":"exec","target":"n1","command":"uname -a"}`)
		assertMCPElicitationUnsupportedPayload(t, payload)
		assertZeroRemainingLocks(t, xopsHome)
	})

	t.Run("mcp_removed_no_elicit_fallback_fails_closed", func(t *testing.T) {
		_, xopsHome := setupIsolatedRootEnv(t)
		policyBlock := "policy:\n  guardrail:\n    no_elicit_fallback: deny\n"
		writeConfigYAML(t, xopsHome, buildMCPPolicyDefaultNodeYAML(policyBlock))
		ctx := context.Background()

		if _, err := wireRuntime(ctx, cli.EngineInitOptions{}, runtimeModeMCP, strings.NewReader(""), io.Discard); !errors.Is(err, ports.ErrCorruptData) {
			t.Fatalf("残留 policy.guardrail.no_elicit_fallback 期望加载期返回 ports.ErrCorruptData，实际=%v", err)
		}
		assertZeroRemainingLocks(t, xopsHome)
	})

	t.Run("cli_mode_wires_tty_approver_and_interaction", func(t *testing.T) {
		_, xopsHome := setupIsolatedRootEnv(t)
		writeConfigYAML(t, xopsHome, buildMCPPolicyDefaultNodeYAML(""))
		ctx := context.Background()

		assertWiredApproverAndPolicy(t, ctx, runtimeModeCLI, engine.PolicyProfileDirectOperator, security.RiskModerate, true)
		assertZeroRemainingLocks(t, xopsHome)
	})
}

func buildMCPPolicyDefaultNodeYAML(policySection string) string {
	return "version: 2\n" + policySection + `inventory:
  hosts:
    h1:
      address: 127.0.0.1
      port: 22
  identities:
    id1:
      user: ops
      auth:
        kind: agent
  nodes:
    n1:
      host: h1
      identity: id1
`
}

func assertWiredApproverAndPolicy(
	t *testing.T,
	ctx context.Context,
	mode runtimeMode,
	wantProfile engine.PolicyProfile,
	wantThreshold security.RiskLevel,
	wantApprover bool,
) {
	t.Helper()
	rt, err := wireRuntime(ctx, cli.EngineInitOptions{}, mode, strings.NewReader(""), io.Discard)
	if err != nil {
		t.Fatalf("wireRuntime(mode=%v): %v", mode, err)
	}
	defer func() {
		if cErr := rt.Close(ctx); cErr != nil {
			t.Errorf("rt.Close(mode=%v): %v", mode, cErr)
		}
	}()
	if rt.engineCfg.Security.Profile != wantProfile || rt.engineCfg.Security.Guardrail.ApprovalThreshold != wantThreshold {
		t.Fatalf("mode=%v 策略配置失配: profile=%v threshold=%v", mode, rt.engineCfg.Security.Profile, rt.engineCfg.Security.Guardrail.ApprovalThreshold)
	}
	if (rt.engineCfg.Security.Approver != nil) != wantApprover {
		t.Fatalf("mode=%v Approver!=nil 为 %v, 期望 %v", mode, rt.engineCfg.Security.Approver != nil, wantApprover)
	}
	if (rt.engineCfg.Runtime.Interaction != nil) != wantApprover {
		t.Fatalf("mode=%v Interaction!=nil 为 %v, 期望 %v", mode, rt.engineCfg.Runtime.Interaction != nil, wantApprover)
	}
}

func callMCPStdioTerminalExec(t *testing.T, ctx context.Context, argumentsJSON string) map[string]any {
	t.Helper()
	const initReq = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"policy-default-e2e","version":"1.0"}}}`
	callReq := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"terminal_exec","arguments":` + argumentsJSON + `}}`
	var outBuf, errBuf bytes.Buffer
	code := runProcessWithContext(ctx, []string{"mcp", "--transport", "stdio"}, strings.NewReader(initReq+"\n"+callReq+"\n"), &outBuf, &errBuf)
	if code != 0 {
		t.Fatalf("mcp --transport stdio 退出码异常: code=%d stderr=%q stdout=%q", code, errBuf.String(), outBuf.String())
	}

	resps := decodeMCPStdioResponsesByID(t, &outBuf)
	if resps[1] == nil || resps[1]["error"] != nil {
		t.Fatalf("MCP initialize 失败: %+v", resps[1])
	}
	return extractMCPToolErrorPayload(t, resps[2])
}

func decodeMCPStdioResponsesByID(t *testing.T, out io.Reader) map[int]map[string]any {
	t.Helper()
	byID := make(map[int]map[string]any)
	sc := bufio.NewScanner(out)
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

func extractMCPToolErrorPayload(t *testing.T, resp map[string]any) map[string]any {
	t.Helper()
	if resp == nil || resp["error"] != nil {
		t.Fatalf("期望工具级 isError 响应，实际 JSON-RPC 响应=%+v", resp)
	}
	resMap, ok := resp["result"].(map[string]any)
	if !ok {
		t.Fatalf("MCP 响应缺少 result 对象: %+v", resp)
	}
	isErr, _ := resMap["isError"].(bool)
	if !isErr {
		t.Fatalf("期望 result.isError == true，实际=%+v", resMap)
	}
	content, ok := resMap["content"].([]any)
	if !ok || len(content) == 0 {
		t.Fatalf("MCP 工具错误响应缺少 content: %+v", resMap)
	}
	first, _ := content[0].(map[string]any)
	rawText, _ := first["text"].(string)
	var payload map[string]any
	if err := jsonv2.Unmarshal([]byte(rawText), &payload); err != nil {
		t.Fatalf("解析工具错误 JSON 载荷失败: %v text=%q", err, rawText)
	}
	return payload
}

func assertMCPElicitationUnsupportedPayload(t *testing.T, payload map[string]any) {
	t.Helper()
	if payload["code"] != "elicitation_unsupported" {
		t.Fatalf("MCP 无审批通道期望返回 code=elicitation_unsupported，实际 payload=%+v", payload)
	}
	if _, hasChal := payload["approval_challenge"]; hasChal {
		t.Fatalf("ADR-023 下严禁签发或外泄 approval_challenge: %+v", payload)
	}
	msg, _ := payload["message"].(string)
	if strings.TrimSpace(msg) == "" || strings.Contains(msg, "envelope_digest") {
		t.Fatalf("elicitation_unsupported 错误消息异常或疑似泄漏摘要字段: %q", msg)
	}
}
