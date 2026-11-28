package cmdssh_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdssh"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type m2SSHStub struct {
	sshStub
	lastPrivReq   engine.PrivilegeExecRequest
	resolveErr    error
	activateCalls int
	explicitCalls int
}

var _ clikit.SSHPolicyClient = (*m2SSHStub)(nil)

func (s *m2SSHStub) ExecPrivileged(_ context.Context, req engine.PrivilegeExecRequest) (execution.ExecutionOutcome, error) {
	s.mu.Lock()
	s.lastPrivReq = req
	s.mu.Unlock()
	out, _ := execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	return out, nil
}

func (s *m2SSHStub) ResolveTarget(_ context.Context, _ engine.ResolveTargetRequest) (res engine.ResolvedTarget, err error) {
	return res, s.resolveErr
}

func (s *m2SSHStub) ActivateSSHPolicyForwards(_ context.Context, _ engine.ActivateSSHForwardsRequest) (res engine.SSHForwardsActivationResult, err error) {
	s.activateCalls++
	return res, nil
}

func (s *m2SSHStub) RunExplicitSSHSession(_ context.Context, _ engine.ExplicitSSHSessionRequest) (execution.ExecutionOutcome, error) {
	s.explicitCalls++
	out, _ := execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	return out, nil
}

func newM2SSHRuntime(stub *m2SSHStub, loc *i18n.Localizer) (*clikit.Runtime, *bytes.Buffer, *bytes.Buffer) {
	var stdout, stderr bytes.Buffer
	rt := &clikit.Runtime{
		Stdin:           strings.NewReader(""),
		Stdout:          &stdout,
		Stderr:          &stderr,
		Localizer:       loc,
		ShutdownTimeout: time.Second,
		EngineFactory: func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
			return clikit.EngineHandle{Runner: stub}, nil
		},
	}
	return rt, &stdout, &stderr
}

func TestRunExec_M2FishCshDialects(t *testing.T) {
	defer goleak.VerifyNone(t)

	for _, tc := range []struct {
		name       string
		args       []string
		wantDial   execution.LaunchDialect
		wantInterp execution.Interpreter
	}{
		{"dialect_fish", []string{"--dialect", "fish", "web", "status"}, execution.DialectFish, execution.InterpreterFish},
		{"dialect_csh", []string{"--dialect", "csh", "web", "uname"}, execution.DialectCsh, execution.InterpreterCsh},
		{"interp_fish", []string{"--interpreter", "fish", "web", "status"}, execution.DialectFish, execution.InterpreterFish},
		{"interp_csh", []string{"--interpreter", "csh", "web", "uname"}, execution.DialectCsh, execution.InterpreterCsh},
		{"interp_tcsh", []string{"--interpreter", "tcsh", "web", "uname"}, execution.DialectCsh, execution.InterpreterTcsh},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stub := &m2SSHStub{}
			rt, _, stderr := newM2SSHRuntime(stub, nil)
			if code := cmdssh.RunExec(context.Background(), rt, tc.args); code != clikit.ExitOK {
				t.Fatalf("RunExec(%v) 失败: code=%d stderr=%q", tc.args, code, stderr.String())
			}
			cp, ok := stub.lastExecReq.CommandPlan.Get()
			if !ok || cp.Profile().Dialect() != tc.wantDial || cp.Profile().Interpreter() != tc.wantInterp {
				t.Fatalf("CommandPlan 失配: ok=%v dial=%v interp=%v", ok, cp.Profile().Dialect(), cp.Profile().Interpreter())
			}
		})
	}
}

func TestRunExec_M2PrivilegePolicyAndConflicts(t *testing.T) {
	defer goleak.VerifyNone(t)

	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}

	assertExecPrivilegeAuto(t)
	assertExecPrivilegeSuPattern(t)
	assertExecPrivilegeConflicts(t, cat.For(domi18n.LocaleZh))
}

func assertExecPrivilegeAuto(t *testing.T) {
	t.Helper()
	stub := &m2SSHStub{}
	rt, _, stderr := newM2SSHRuntime(stub, nil)
	code := cmdssh.RunExec(context.Background(), rt, []string{
		"--privilege", "auto", "--privilege-non-interactive",
		"--privilege-user", "root", "--password-ref", "offline/sudo", "--timeout", "30s",
		"web", "id",
	})
	if code != clikit.ExitOK {
		t.Fatalf("RunExec(--privilege auto) 失败: code=%d stderr=%q", code, stderr.String())
	}
	if pol, ok := stub.lastPrivReq.Policy.Get(); !ok || pol.Method() != inventory.PrivilegePolicyAuto || !pol.NonInteractive() {
		t.Fatalf("PrivilegeExecRequest.Policy 失配: ok=%v pol=%v", ok, pol)
	}
	if u, ok := stub.lastPrivReq.TargetUser.Get(); !ok || u.String() != "root" {
		t.Fatalf("TargetUser 失配: ok=%v u=%s", ok, u)
	}
	if ref, ok := stub.lastPrivReq.PasswordRef.Get(); !ok || ref.String() != "offline/sudo" {
		t.Fatalf("PasswordRef 失配: ok=%v ref=%s", ok, ref)
	}
	if d, ok := stub.lastPrivReq.Timeout.Get(); !ok || d.Std() != 30*time.Second {
		t.Fatalf("Timeout 失配: ok=%v d=%v", ok, d)
	}
	if cmd, ok := stub.lastPrivReq.Command.Get(); !ok || !cmd.IsValid() {
		t.Fatal("PrivilegeExecRequest.Command 必须有效")
	}
}

func assertExecPrivilegeSuPattern(t *testing.T) {
	t.Helper()
	stub := &m2SSHStub{}
	rt, _, stderr := newM2SSHRuntime(stub, nil)
	if code := cmdssh.RunExec(context.Background(), rt, []string{
		"--privilege", "su", "--privilege-prompt-pattern", "^Pass:", "web", "whoami",
	}); code != clikit.ExitOK {
		t.Fatalf("RunExec(--privilege su) 失败: code=%d stderr=%q", code, stderr.String())
	}
	if pol, ok := stub.lastPrivReq.Policy.Get(); !ok || pol.Method() != inventory.PrivilegePolicySu || pol.PromptPattern().OrElse("") != "^Pass:" {
		t.Fatalf("su PromptPattern 失配: ok=%v pol=%v", ok, pol)
	}
}

func assertExecPrivilegeConflicts(t *testing.T, zhLoc *i18n.Localizer) {
	t.Helper()
	rtConflict, _, errConflict := newM2SSHRuntime(&m2SSHStub{}, zhLoc)
	if c := cmdssh.RunExec(context.Background(), rtConflict, []string{"--sudo", "--privilege", "auto", "web", "id"}); c != clikit.ExitUsage {
		t.Fatalf("--sudo 与 --privilege 冲突应返回 ExitUsage，实际=%d", c)
	}
	if !strings.Contains(errConflict.String(), "不能与") {
		t.Fatalf("ZH 冲突错误未本地化: %q", errConflict.String())
	}
	for _, bad := range [][]string{
		{"--all", "--privilege", "sudo", "id"},
		{"--privilege", "none", "--privilege-non-interactive", "web", "id"},
		{"--privilege", "sudo", "--privilege-prompt-pattern", "^P:", "web", "id"},
	} {
		rtBad, _, _ := newM2SSHRuntime(&m2SSHStub{}, nil)
		if c := cmdssh.RunExec(context.Background(), rtBad, bad); c != clikit.ExitUsage {
			t.Fatalf("非法 exec 提权参数 %v 应返回 ExitUsage，实际=%d", bad, c)
		}
	}
}

func TestRunSSH_M2ForwardBindOptionsAndPolicyActivation(t *testing.T) {
	defer goleak.VerifyNone(t)

	assertTunnelBindOptions(t)
	assertSSHForwardBindOptionsAndErrors(t)
	assertSSHPolicyPlanProjection(t)
}

func assertTunnelBindOptions(t *testing.T) {
	t.Helper()
	stub := &m2SSHStub{}
	rt, _, stderr := newM2SSHRuntime(stub, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	code := cmdssh.RunTunnel(ctx, rt, []string{
		"-o", "GatewayPorts=yes",
		"-o", "StreamLocalBindUnlink=yes",
		"-o", "StreamLocalBindMask=0177",
		"-L", "8080:127.0.0.1:80",
		"web",
	})
	if code != clikit.ExitOK || len(stub.lastFwdReqs) != 1 {
		t.Fatalf("tunnel BindOptions 失败: code=%d fwds=%d stderr=%q", code, len(stub.lastFwdReqs), stderr.String())
	}
	bo, hasBO := stub.lastFwdReqs[0].BindOptions.Get()
	if !hasBO || bo.GatewayPorts() != option.GatewayPortsYes {
		t.Fatalf("BindOptions.GatewayPorts 失配: has=%v bo=%v", hasBO, bo)
	}
	if unlink, ok := bo.StreamLocalBindUnlink().Get(); !ok || !unlink {
		t.Fatalf("BindOptions.StreamLocalBindUnlink 失配: ok=%v v=%v", ok, unlink)
	}
	if mask, ok := bo.StreamLocalBindMask().Get(); !ok || mask.Value() != 0o177 {
		t.Fatalf("BindOptions.StreamLocalBindMask 失配: ok=%v mask=%v", ok, mask)
	}
}

func assertSSHForwardBindOptionsAndErrors(t *testing.T) {
	t.Helper()
	stubSSH := &m2SSHStub{}
	rtSSH, _, errSSH := newM2SSHRuntime(stubSSH, nil)
	if c := cmdssh.RunSSH(context.Background(), rtSSH, []string{
		"-o", "GatewayPorts=clientspecified", "-L", "9090:127.0.0.1:90", "web", "id",
	}); c != clikit.ExitOK || len(stubSSH.lastFwdReqs) != 1 {
		t.Fatalf("ssh -L BindOptions 失败: code=%d fwds=%d stderr=%q", c, len(stubSSH.lastFwdReqs), errSSH.String())
	}
	if bo, ok := stubSSH.lastFwdReqs[0].BindOptions.Get(); !ok || bo.GatewayPorts() != option.GatewayPortsClientSpecified {
		t.Fatalf("ssh BindOptions 失配: ok=%v bo=%v", ok, bo)
	}
	stubErr := &m2SSHStub{resolveErr: errors.New("resolve boom")}
	rtErr, _, _ := newM2SSHRuntime(stubErr, nil)
	if c := cmdssh.RunSSH(context.Background(), rtErr, []string{"web", "id"}); c != clikit.ExitSSHError {
		t.Fatalf("ResolveTarget 错误应返回 ExitSSHError，实际=%d", c)
	}
	if c := cmdssh.RunSSH(context.Background(), rtErr, []string{"-N", "web"}); c != clikit.ExitSSHError {
		t.Fatalf("ssh -N ResolveTarget 错误应返回 ExitSSHError，实际=%d", c)
	}
}

func assertSSHPolicyPlanProjection(t *testing.T) {
	t.Helper()
	layer := option.UnsetOptionLayer()
	if err := clikit.ApplyOptionKV(&layer, "EscapeChar", "none", "-o"); err != nil {
		t.Fatalf("ApplyOptionKV EscapeChar: %v", err)
	}
	if err := clikit.ApplyOptionKV(&layer, "LocalForward", "127.0.0.1:8080 127.0.0.1:80", "-o"); err != nil {
		t.Fatalf("ApplyOptionKV LocalForward: %v", err)
	}
	ep, _ := netaddr.ParseEndpoint("10.0.0.10:22")
	pol, err := option.ResolveEffectivePolicy(option.OriginManaged, ep, layer, option.UnsetOptionLayer(), option.UnsetOptionLayer(), option.UnsetOptionLayer())
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy: %v", err)
	}
	sshPlan, err := engine.PlanSSHPolicyActivation(pol, false)
	if err != nil {
		t.Fatalf("PlanSSHPolicyActivation: %v", err)
	}
	if !sshPlan.EscapeChar().IsDisabled() || len(sshPlan.Forwards()) != 1 {
		t.Fatalf("SSHPolicyPlan 投影异常: esc=%v fwds=%d", sshPlan.EscapeChar(), len(sshPlan.Forwards()))
	}
}

func TestRunExec_M2ExecutionOverrideSinglePrivilegedAndBatch(t *testing.T) {
	defer goleak.VerifyNone(t)

	// 1. 未传 --dialect/--interpreter/--login 时，单机 / 提权 / 批量三路径 ExecutionOverride 均为 None。
	stubDefault := &m2SSHStub{}
	rtDef, _, errDef := newM2SSHRuntime(stubDefault, nil)
	if code := cmdssh.RunExec(context.Background(), rtDef, []string{"web", "id"}); code != clikit.ExitOK {
		t.Fatalf("默认单机 exec 失败: code=%d stderr=%q", code, errDef.String())
	}
	if stubDefault.lastExecReq.ExecutionOverride.IsSome() {
		t.Fatalf("未传执行标志时 ExecRequest.ExecutionOverride 必须为 None: %+v", stubDefault.lastExecReq.ExecutionOverride)
	}
	if code := cmdssh.RunExec(context.Background(), rtDef, []string{"--sudo", "web", "id"}); code != clikit.ExitOK {
		t.Fatalf("默认提权 exec 失败: code=%d stderr=%q", code, errDef.String())
	}
	if stubDefault.lastPrivReq.ExecutionOverride.IsSome() {
		t.Fatalf("未传执行标志时 PrivilegeExecRequest.ExecutionOverride 必须为 None: %+v", stubDefault.lastPrivReq.ExecutionOverride)
	}
	_ = cmdssh.RunExec(context.Background(), rtDef, []string{"--nodes", "web-1", "--", "id"})
	if stubDefault.lastBatchReq.ExecutionOverride.IsSome() {
		t.Fatalf("未传执行标志时 BatchExecRequest.ExecutionOverride 必须为 None: %+v", stubDefault.lastBatchReq.ExecutionOverride)
	}

	// 2. 显式传入 --interpreter server / --login inherit 时，三路径均填充 ExecutionOverride.IsSome()==true。
	for _, flagArgs := range [][]string{
		{"--interpreter", "server"},
		{"--login", "inherit"},
	} {
		assertExecOverrideServerOnAllPaths(t, flagArgs)
	}
}

func assertExecOverrideServerOnAllPaths(t *testing.T, flagArgs []string) {
	t.Helper()
	stub := &m2SSHStub{}
	rt, _, stderr := newM2SSHRuntime(stub, nil)

	singleArgs := append(append([]string(nil), flagArgs...), "web", "id")
	if code := cmdssh.RunExec(context.Background(), rt, singleArgs); code != clikit.ExitOK {
		t.Fatalf("单机 exec(%v) 失败: code=%d stderr=%q", flagArgs, code, stderr.String())
	}
	if ov, ok := stub.lastExecReq.ExecutionOverride.Get(); !ok || ov.Interpreter() != execution.InterpreterServer || ov.LoginMode() != execution.LoginModeInherit {
		t.Fatalf("单机 ExecRequest.ExecutionOverride 失配(%v): ok=%v ov=%+v", flagArgs, ok, ov)
	}

	privArgs := append(append([]string{"--sudo"}, flagArgs...), "web", "id")
	if code := cmdssh.RunExec(context.Background(), rt, privArgs); code != clikit.ExitOK {
		t.Fatalf("提权 exec(%v) 失败: code=%d stderr=%q", flagArgs, code, stderr.String())
	}
	if ov, ok := stub.lastPrivReq.ExecutionOverride.Get(); !ok || ov.Interpreter() != execution.InterpreterServer || ov.LoginMode() != execution.LoginModeInherit {
		t.Fatalf("提权 PrivilegeExecRequest.ExecutionOverride 失配(%v): ok=%v ov=%+v", flagArgs, ok, ov)
	}

	batchArgs := append(append([]string{"--nodes", "web-1"}, flagArgs...), "--", "id")
	_ = cmdssh.RunExec(context.Background(), rt, batchArgs)
	if ov, ok := stub.lastBatchReq.ExecutionOverride.Get(); !ok || ov.Interpreter() != execution.InterpreterServer || ov.LoginMode() != execution.LoginModeInherit {
		t.Fatalf("批量 BatchExecRequest.ExecutionOverride 失配(%v): ok=%v ov=%+v", flagArgs, ok, ov)
	}
}
