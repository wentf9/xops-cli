package cmdssh

import (
	"context"
	jsonv2 "encoding/json/v2"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
)

func TestRunPolicyActivatedSSHSession_PreservesStdinOnTTYAndProjectsPromptMode(t *testing.T) {
	defer goleak.VerifyNone(t)

	cases := []struct {
		name           string
		policyKVs      [][2]string
		args           []string
		wantPromptMode engine.PrivilegePromptMode
	}{
		{
			name:           "policy_request_tty_yes_command",
			policyKVs:      [][2]string{{"RequestTTY", "yes"}},
			args:           []string{"-o", "RequestTTY=yes", "web", "cat"},
			wantPromptMode: engine.PrivilegePromptUnset,
		},
		{
			name:           "regular_command_on_tty",
			policyKVs:      nil,
			args:           []string{"web", "id"},
			wantPromptMode: engine.PrivilegePromptUnset,
		},
		{
			name:           "privileged_command_on_tty_default_prompt",
			policyKVs:      nil,
			args:           []string{"--sudo", "web", "id"},
			wantPromptMode: engine.PrivilegePromptUnset,
		},
		{
			name:           "privileged_raw_tty_command_force_prompt",
			policyKVs:      nil,
			args:           []string{"-t", "--sudo", "--prompt-password", "web", "cat"},
			wantPromptMode: engine.PrivilegePromptForce,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			parsed, err := ParseSSHArgs(tc.args)
			if err != nil {
				t.Fatalf("ParseSSHArgs(%v): %v", tc.args, err)
			}
			pol := mustTier2Policy(t, tc.policyKVs)
			stub := &prepStub{}
			rt, _, stderr := newPrepRuntime()
			rt.Stdin = strings.NewReader("interactive-tty-payload\n")
			rt.Hooks.StdinIsTTY = func() bool { return true }

			code := dispatchSSHRunnerWith(context.Background(), rt, stub, parsed, false, staticPolicyResolver(pol))
			if code != clikit.ExitOK || stub.explicitCalls != 1 {
				t.Fatalf("策略会话分派失败: code=%d calls=%d stderr=%q", code, stub.explicitCalls, stderr.String())
			}
			if stub.lastExplicitReq.Stdin != rt.Stdin {
				t.Fatalf("策略会话必须原样保留 rt.Stdin（即便 StdinIsTTY=true）")
			}
			if stub.lastExplicitReq.PromptMode != tc.wantPromptMode {
				t.Fatalf("ExplicitSSHSessionRequest.PromptMode = %v, want %v", stub.lastExplicitReq.PromptMode, tc.wantPromptMode)
			}
		})
	}
}

func TestDispatchSSH_JSONRejectsPolicyAndCLITTYAllocation(t *testing.T) {
	defer goleak.VerifyNone(t)

	for _, tc := range []struct {
		name      string
		policyKVs [][2]string
		args      []string
	}{
		{"policy_request_tty_yes", [][2]string{{"RequestTTY", "yes"}}, []string{"--json", "-M", "-L", "8080:127.0.0.1:80", "web", "id"}},
		{"policy_request_tty_force", [][2]string{{"RequestTTY", "force"}}, []string{"--json", "web", "id"}},
		{"global_json_cli_t", nil, []string{"-t", "--sudo", "web", "id"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertDispatchSSHJSONTTYRejected(t, tc.name, tc.policyKVs, tc.args)
		})
	}

	// -T 显式禁用 PTY 时，即便节点策略配置 RequestTTY=yes 也允许 --json 输出。
	parsedNoTTY, err := ParseSSHArgs([]string{"--json", "-T", "web", "id"})
	if err != nil {
		t.Fatalf("ParseSSHArgs(--json -T): %v", err)
	}
	polYes := mustTier2Policy(t, [][2]string{{"RequestTTY", "yes"}})
	stubOK := &prepStub{}
	rtOK, _, errOK := newPrepRuntime()
	if code := dispatchSSHRunnerWith(context.Background(), rtOK, stubOK, parsedNoTTY, true, staticPolicyResolver(polYes)); code != clikit.ExitOK || stubOK.explicitCalls != 1 {
		t.Fatalf("--json -T 覆盖策略 RequestTTY=yes 应放行: code=%d calls=%d stderr=%q", code, stubOK.explicitCalls, errOK.String())
	}
}

func assertDispatchSSHJSONTTYRejected(t *testing.T, name string, policyKVs [][2]string, args []string) {
	t.Helper()
	parsed, err := ParseSSHArgs(args)
	if err != nil {
		t.Fatalf("ParseSSHArgs(%v): %v", args, err)
	}
	pol := mustTier2Policy(t, policyKVs)
	stub := &prepStub{}
	rt, stdout, stderr := newPrepRuntime()
	code := dispatchSSHRunnerWith(context.Background(), rt, stub, parsed, true, staticPolicyResolver(pol))
	if code != clikit.ExitUsage {
		t.Fatalf("%s 期望 ExitUsage，实际=%d stdout=%q stderr=%q", name, code, stdout.String(), stderr.String())
	}
	if stub.masterCalls != 0 || len(stub.fwdReqs) != 0 || stub.explicitCalls != 0 || stub.runSSHCalls != 0 {
		t.Fatalf("%s 必须零主控零转发零拨号: %+v", name, stub)
	}
	var env clikit.ErrorEnvelope
	if uErr := jsonv2.Unmarshal(stdout.Bytes(), &env); uErr != nil || env.OK || env.ErrorCode != "usage_error" {
		t.Fatalf("%s 期望合法 JSON usage_error: err=%v env=%+v raw=%q", name, uErr, env, stdout.String())
	}
}
