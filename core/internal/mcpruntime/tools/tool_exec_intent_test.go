package tools

import (
	"context"
	"errors"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools/internal/toolutil"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestExecRequests_WorkDirAndEnvDeferredBinding(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	fx := mustBuildExecAlignFixture(t)
	outBuf, errBuf := toolutil.NewBoundedBuffer(1024), toolutil.NewBoundedBuffer(1024)

	for _, target := range []string{"fish-auto", "plain-node"} {
		args := mustDecodeTerminalExecArgs(t, `{"action":"exec","target":"`+target+`","command":"pwd","work_dir":"/tmp","env":{"APP_ENV":"prod"}}`)
		req, err := fx.reg.buildExecSingleRequest(ctx, args, algebraic.None[security.RiskLevel](), ports.DeniedApprovalPort(), outBuf, errBuf)
		if err != nil {
			t.Fatalf("buildExecSingleRequest(%s, work_dir+env) 失败: %v", target, err)
		}
		intent, ok := req.CommandIntent.Get()
		if !ok || !intent.IsValid() || !intent.WorkDir().IsSome() || intent.Env()["APP_ENV"] != "prod" {
			t.Fatalf("buildExecSingleRequest(%s) 期望携带完整 CommandIntent，实际=%+v", target, req.CommandIntent)
		}
	}

	fishPrivArgs := mustDecodeTerminalExecArgs(t, `{"action":"exec_privileged","target":"fish-auto","command":"pwd","work_dir":"/tmp","env":{"APP_ENV":"prod"}}`)
	reqFishPriv, err := fx.reg.buildExecPrivilegedRequest(ctx, fishPrivArgs, algebraic.None[security.RiskLevel](), ports.DeniedApprovalPort(), outBuf, errBuf)
	if err != nil {
		t.Fatalf("buildExecPrivilegedRequest(fish-auto, work_dir+env) 失败: %v", err)
	}
	intentFish, ok := reqFishPriv.CommandIntent.Get()
	if !ok || reqFishPriv.Command.IsSome() || reqFishPriv.Privilege.IsValid() || !intentFish.WorkDir().IsSome() || intentFish.Env()["APP_ENV"] != "prod" {
		t.Fatalf("fish-auto 提权命令应统一透传 CommandIntent 交由 session.Service 绑定: ok=%v req=%+v", ok, reqFishPriv)
	}
	assertOptEqual(t, "fish-auto.NodeExecution", reqFishPriv.NodeExecution, algebraic.Some(fx.nodeFish))

	plainPrivArgs := mustDecodeTerminalExecArgs(t, `{"action":"exec_privileged","target":"plain-node","command":"pwd","work_dir":"/tmp","env":{"APP_ENV":"prod"},"privilege_method":"sudo"}`)
	reqPlainPriv, err := fx.reg.buildExecPrivilegedRequest(ctx, plainPrivArgs, algebraic.None[security.RiskLevel](), ports.DeniedApprovalPort(), outBuf, errBuf)
	if err != nil {
		t.Fatalf("buildExecPrivilegedRequest(plain-node, work_dir+env) 失败: %v", err)
	}
	pol, okPol := reqPlainPriv.Policy.Get()
	intent, okInt := reqPlainPriv.CommandIntent.Get()
	if !okPol || pol.Method() != inventory.PrivilegePolicySudo || !okInt || !intent.WorkDir().IsSome() || reqPlainPriv.PromptMode != ports.PrivilegePromptDeny {
		t.Fatalf("plain-node 延迟绑定提权失配: pol=%+v intent=%+v prompt=%v", reqPlainPriv.Policy, reqPlainPriv.CommandIntent, reqPlainPriv.PromptMode)
	}

	srvSpec, err := toolutil.BuildPrivilegeReq(toolutil.PrivilegeInput{
		Command: toolutil.CommandPlanInput{
			Command: "pwd", WorkDir: "/tmp", Env: map[string]string{"APP_ENV": "prod"},
		},
		PrivilegeMethod: algebraic.Some("sudo"),
	})
	if err != nil {
		t.Fatalf("BuildPrivilegeReq(server + work_dir + env) 不应提前失败: %v", err)
	}
	if srvPol, ok := srvSpec.Policy.Get(); !ok || srvPol.Method() != inventory.PrivilegePolicySudo || !srvSpec.CommandIntent.IsSome() {
		t.Fatalf("BuildPrivilegeReq(server + work_dir + env) 期望 Policy(sudo)+CommandIntent，实际=%+v", srvSpec)
	}
}

func TestBatchPrivilegeSpec_ExplicitBoundary(t *testing.T) {
	defer goleak.VerifyNone(t)

	defSpec, err := toolutil.BuildBatchPrivilegeSpec(algebraic.None[string](), "", algebraic.None[bool](), "")
	if err != nil {
		t.Fatalf("BuildBatchPrivilegeSpec(default): %v", err)
	}
	pol, ok := defSpec.Privilege.Get()
	if !ok || !pol.IsValid() || pol.Method() != inventory.PrivilegePolicyNone {
		t.Fatalf("未传 privilege_method 时必须显式产出 PrivilegePolicyNone，实际 ok=%v pol=%+v", ok, pol)
	}

	badCases := []struct {
		name   string
		method algebraic.Option[string]
		user   string
		ni     algebraic.Option[bool]
		pwRef  string
	}{
		{"missing_method_with_user", algebraic.None[string](), "root", algebraic.None[bool](), ""},
		{"missing_method_with_ni", algebraic.None[string](), "", algebraic.Some(true), ""},
		{"missing_method_with_pw", algebraic.None[string](), "", algebraic.None[bool](), "vault/pw"},
		{"explicit_none", algebraic.Some("none"), "", algebraic.None[bool](), ""},
		{"explicit_empty", algebraic.Some(""), "", algebraic.None[bool](), ""},
		{"explicit_invalid", algebraic.Some("pkexec"), "", algebraic.None[bool](), ""},
	}
	for _, tc := range badCases {
		if _, err := toolutil.BuildBatchPrivilegeSpec(tc.method, tc.user, tc.ni, tc.pwRef); !errors.Is(err, protocol.ErrInvalidParams) {
			t.Fatalf("%s 期望 protocol.ErrInvalidParams，实际=%v", tc.name, err)
		}
	}

	sudoSpec, err := toolutil.BuildBatchPrivilegeSpec(algebraic.Some("sudo"), "deploy", algebraic.Some(true), "sim-aes256gcm/sudo-pw")
	if err != nil {
		t.Fatalf("BuildBatchPrivilegeSpec(sudo): %v", err)
	}
	sudoPol, _ := sudoSpec.Privilege.Get()
	wantUser, _ := option.ParseUsername("deploy")
	wantRef, _ := secret.ParseRef("sim-aes256gcm/sudo-pw")
	if sudoPol.Method() != inventory.PrivilegePolicySudo || !sudoPol.NonInteractive() {
		t.Fatalf("sudo 策略失配: %+v", sudoPol)
	}
	assertOptEqual(t, "batch.TargetUser", sudoSpec.TargetUser, algebraic.Some(wantUser))
	assertOptEqual(t, "batch.PasswordRef", sudoSpec.PasswordRef, algebraic.Some(wantRef))

	autoSpec, err := toolutil.BuildBatchPrivilegeSpec(algebraic.Some("auto"), "", algebraic.None[bool](), "")
	if err != nil {
		t.Fatalf("BuildBatchPrivilegeSpec(auto): %v", err)
	}
	if autoPol, ok := autoSpec.Privilege.Get(); !ok || autoPol.Method() != inventory.PrivilegePolicyAuto {
		t.Fatalf("auto 策略失配: ok=%v pol=%+v", ok, autoPol)
	}
}
