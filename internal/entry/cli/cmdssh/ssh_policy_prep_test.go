package cmdssh

import (
	"bytes"
	"context"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
)

type prepStub struct {
	mu            sync.Mutex
	masterCalls   int
	fwdReqs       []engine.StartForwardRequest
	activateCalls int
	explicitCalls int
	runSSHCalls   int
}

var _ clikit.SSHPolicyClient = (*prepStub)(nil)

func (s *prepStub) Close(context.Context) error { return nil }
func (s *prepStub) RunSSH(context.Context, engine.RunSSHRequest) (execution.ExecutionOutcome, error) {
	s.mu.Lock()
	s.runSSHCalls++
	s.mu.Unlock()
	out, _ := execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	return out, nil
}
func (s *prepStub) ResolveTarget(context.Context, engine.ResolveTargetRequest) (res engine.ResolvedTarget, err error) {
	return res, nil
}
func (s *prepStub) Exec(context.Context, engine.ExecRequest) (execution.ExecutionOutcome, error) {
	out, _ := execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	return out, nil
}
func (s *prepStub) ExecPrivileged(context.Context, engine.PrivilegeExecRequest) (execution.ExecutionOutcome, error) {
	out, _ := execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	return out, nil
}
func (s *prepStub) ProbeShell(context.Context, engine.ProbeShellRequest) (res engine.ShellProbeResult, err error) {
	return res, nil
}
func (s *prepStub) StartForward(_ context.Context, req engine.StartForwardRequest) (info engine.ForwardInfo, err error) {
	s.mu.Lock()
	s.fwdReqs = append(s.fwdReqs, req)
	s.mu.Unlock()
	return info, nil
}
func (s *prepStub) InspectForward(context.Context, plan.ManagedHandle[plan.KindTunnel]) (st engine.ForwardStatus, err error) {
	return st, nil
}
func (s *prepStub) StopForward(context.Context, plan.ManagedHandle[plan.KindTunnel]) error {
	return nil
}
func (s *prepStub) StartControlMaster(context.Context, engine.ControlMasterRequest) (info engine.ControlMasterInfo, err error) {
	s.mu.Lock()
	s.masterCalls++
	s.mu.Unlock()
	return info, nil
}
func (s *prepStub) InspectControlMaster(context.Context, plan.ManagedHandle[plan.KindMux]) (st engine.ControlMasterStatus, err error) {
	return st, nil
}
func (s *prepStub) StopControlMaster(context.Context, plan.ManagedHandle[plan.KindMux]) error {
	return nil
}
func (s *prepStub) ProbeMux(context.Context, engine.MuxControlRequest) (resp engine.MuxControlResponse, err error) {
	return resp, nil
}
func (s *prepStub) ControlMux(context.Context, engine.MuxControlRequest) (resp engine.MuxControlResponse, err error) {
	return resp, nil
}
func (s *prepStub) RunMuxProxy(context.Context, engine.MuxControlRequest, io.ReadCloser, io.Writer) error {
	return nil
}
func (s *prepStub) ActivateSSHPolicyForwards(context.Context, engine.ActivateSSHForwardsRequest) (res engine.SSHForwardsActivationResult, err error) {
	s.mu.Lock()
	s.activateCalls++
	s.mu.Unlock()
	return res, nil
}
func (s *prepStub) RunExplicitSSHSession(context.Context, engine.ExplicitSSHSessionRequest) (execution.ExecutionOutcome, error) {
	s.mu.Lock()
	s.explicitCalls++
	s.mu.Unlock()
	out, _ := execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	return out, nil
}

func newPrepRuntime() (*clikit.Runtime, *bytes.Buffer, *bytes.Buffer) {
	var stdout, stderr bytes.Buffer
	rt := &clikit.Runtime{
		Stdin:           strings.NewReader(""),
		Stdout:          &stdout,
		Stderr:          &stderr,
		ShutdownTimeout: time.Second,
	}
	return rt, &stdout, &stderr
}

func mustTier2Policy(t *testing.T, kvs [][2]string) option.EffectivePolicy {
	t.Helper()
	layer := option.UnsetOptionLayer()
	for _, kv := range kvs {
		if err := clikit.ApplyOptionKV(&layer, kv[0], kv[1], "test"); err != nil {
			t.Fatalf("ApplyOptionKV(%s=%s): %v", kv[0], kv[1], err)
		}
	}
	ep, err := netaddr.ParseEndpoint("10.50.0.10:22")
	if err != nil {
		t.Fatalf("ParseEndpoint: %v", err)
	}
	unset := option.UnsetOptionLayer()
	pol, err := option.ResolveEffectivePolicy(option.OriginManaged, ep, unset, layer, unset, unset)
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy: %v", err)
	}
	return pol
}

func staticPolicyResolver(pol option.EffectivePolicy) targetPolicyResolver {
	return func(context.Context, engine.ResolveTargetRequest) (res engine.ResolvedTarget, _ option.EffectivePolicy, _ error) {
		return res, pol, nil
	}
}

func TestPrepareSSHLaunch_ForkAfterAuthAndBadSessionTypeZeroSideEffects(t *testing.T) {
	defer goleak.VerifyNone(t)

	assertForkAfterAuthZeroSideEffects(t)
	assertBadSessionTypeZeroSideEffects(t)
	assertJSONInteractiveZeroSideEffects(t)
}

func assertForkAfterAuthZeroSideEffects(t *testing.T) {
	t.Helper()
	polFork := mustTier2Policy(t, [][2]string{{"ForkAfterAuthentication", "yes"}})
	for _, args := range [][]string{
		{"-M", "-L", "8080:127.0.0.1:80", "web", "id"},
		{"-N", "-M", "-L", "8080:127.0.0.1:80", "web"},
	} {
		parsed, err := ParseSSHArgs(args)
		if err != nil {
			t.Fatalf("ParseSSHArgs(%v): %v", args, err)
		}
		stub := &prepStub{}
		rt, _, _ := newPrepRuntime()
		if code := dispatchSSHRunnerWith(context.Background(), rt, stub, parsed, false, staticPolicyResolver(polFork)); code != clikit.ExitSSHError {
			t.Fatalf("ForkAfterAuthentication=yes (%v) 期望 ExitSSHError，实际=%d", args, code)
		}
		if stub.masterCalls != 0 || len(stub.fwdReqs) != 0 || stub.activateCalls != 0 || stub.explicitCalls != 0 || stub.runSSHCalls != 0 {
			t.Fatalf("ForkAfterAuthentication=yes 必须零拨号零主控零转发: %+v", stub)
		}
	}
}

func assertBadSessionTypeZeroSideEffects(t *testing.T) {
	t.Helper()
	for _, tc := range []struct {
		name string
		pol  option.EffectivePolicy
		args []string
	}{
		{"subsystem", mustTier2Policy(t, [][2]string{{"SessionType", "subsystem"}}), []string{"-M", "-L", "8080:127.0.0.1:80", "web", "id"}},
		{"none_with_cmd", mustTier2Policy(t, [][2]string{{"SessionType", "none"}}), []string{"-M", "-L", "8080:127.0.0.1:80", "web", "id"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parsed, err := ParseSSHArgs(tc.args)
			if err != nil {
				t.Fatalf("ParseSSHArgs: %v", err)
			}
			stub := &prepStub{}
			rt, _, _ := newPrepRuntime()
			if code := dispatchSSHRunnerWith(context.Background(), rt, stub, parsed, false, staticPolicyResolver(tc.pol)); code != clikit.ExitSSHError {
				t.Fatalf("%s 期望 ExitSSHError，实际=%d", tc.name, code)
			}
			if stub.masterCalls != 0 || len(stub.fwdReqs) != 0 || stub.explicitCalls != 0 {
				t.Fatalf("%s 必须零主控零转发: %+v", tc.name, stub)
			}
		})
	}
}

func assertJSONInteractiveZeroSideEffects(t *testing.T) {
	t.Helper()
	polDefault := mustTier2Policy(t, nil)
	parsedJSON, err := ParseSSHArgs([]string{"--json", "-M", "-L", "8080:127.0.0.1:80", "web"})
	if err != nil {
		t.Fatalf("ParseSSHArgs(--json): %v", err)
	}
	stubJSON := &prepStub{}
	rtJSON, _, _ := newPrepRuntime()
	if code := dispatchSSHRunnerWith(context.Background(), rtJSON, stubJSON, parsedJSON, true, staticPolicyResolver(polDefault)); code != clikit.ExitUsage {
		t.Fatalf("--json 交互冲突期望 ExitUsage，实际=%d", code)
	}
	if stubJSON.masterCalls != 0 || len(stubJSON.fwdReqs) != 0 {
		t.Fatalf("--json 交互冲突必须零主控零转发: %+v", stubJSON)
	}
}

func TestPrepareSSHAndTunnel_ClearAllForwardingsAndTier2BindOptions(t *testing.T) {
	defer goleak.VerifyNone(t)

	polClear := mustTier2Policy(t, [][2]string{
		{"ClearAllForwardings", "yes"},
		{"GatewayPorts", "yes"},
		{"StreamLocalBindUnlink", "yes"},
		{"StreamLocalBindMask", "0077"},
	})

	// 1. ssh -N 带 -L/-R/-D/-w：ClearAllForwardings=yes 仅清空 -L/-R/-D，保留 -w TUN 并透传 Tier-2 BindOptions。
	parsedMixed, err := ParseSSHArgs([]string{"-N", "-L", "8080:127.0.0.1:80", "-R", "9090:127.0.0.1:90", "-D", "1080", "-w", "0:1", "web"})
	if err != nil {
		t.Fatalf("ParseSSHArgs(mixed): %v", err)
	}
	stubMixed := &prepStub{}
	rtMixed, _, errMixed := newPrepRuntime()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if code := dispatchSSHRunnerWith(ctx, rtMixed, stubMixed, parsedMixed, false, staticPolicyResolver(polClear)); code != clikit.ExitOK {
		t.Fatalf("ssh -N ClearAllForwardings+TUN 失败: code=%d stderr=%q", code, errMixed.String())
	}
	if len(stubMixed.fwdReqs) != 1 || stubMixed.fwdReqs[0].Spec.Direction() != engine.ForwardTUN {
		t.Fatalf("ClearAllForwardings=yes 应仅保留 TUN 转发: got=%+v", stubMixed.fwdReqs)
	}
	assertTier2BindOpts(t, stubMixed.fwdReqs[0].BindOptions)

	// 2. ssh -N 仅带 -L 且无 -M/无持久化转发：ClearAllForwardings=yes 清空后在拨号前立即返回 ExitUsage。
	parsedEmpty, err := ParseSSHArgs([]string{"-N", "-L", "8080:127.0.0.1:80", "web"})
	if err != nil {
		t.Fatalf("ParseSSHArgs(empty): %v", err)
	}
	stubEmpty := &prepStub{}
	rtEmpty, _, _ := newPrepRuntime()
	if code := dispatchSSHRunnerWith(context.Background(), rtEmpty, stubEmpty, parsedEmpty, false, staticPolicyResolver(polClear)); code != clikit.ExitUsage {
		t.Fatalf("ssh -N 清空转发后期望 ExitUsage，实际=%d", code)
	}
	if stubEmpty.masterCalls != 0 || len(stubEmpty.fwdReqs) != 0 {
		t.Fatalf("ssh -N 清空转发后禁止拨号或启动转发: %+v", stubEmpty)
	}

	assertTier2BindOptionsOnSSHAndTunnel(t, polClear)
}

func assertTier2BindOptionsOnSSHAndTunnel(t *testing.T, polClear option.EffectivePolicy) {
	t.Helper()
	polBind := mustTier2Policy(t, [][2]string{
		{"GatewayPorts", "yes"},
		{"StreamLocalBindUnlink", "yes"},
		{"StreamLocalBindMask", "0077"},
	})

	// 3. 显式 CLI ssh -L（无 -o 绑定参数）继承 Tier-2/3/4 GatewayPorts/StreamLocalBindUnlink/StreamLocalBindMask。
	parsedSSH, err := ParseSSHArgs([]string{"-L", "8080:127.0.0.1:80", "web", "id"})
	if err != nil {
		t.Fatalf("ParseSSHArgs(ssh -L): %v", err)
	}
	stubSSH := &prepStub{}
	rtSSH, _, errSSH := newPrepRuntime()
	if code := dispatchSSHRunnerWith(context.Background(), rtSSH, stubSSH, parsedSSH, false, staticPolicyResolver(polBind)); code != clikit.ExitOK {
		t.Fatalf("ssh -L Tier-2 BindOptions 失败: code=%d stderr=%q", code, errSSH.String())
	}
	if len(stubSSH.fwdReqs) != 1 || stubSSH.explicitCalls != 1 {
		t.Fatalf("ssh -L 调用计数失配: fwds=%d explicit=%d", len(stubSSH.fwdReqs), stubSSH.explicitCalls)
	}
	assertTier2BindOpts(t, stubSSH.fwdReqs[0].BindOptions)

	// 4. xops tunnel -L 继承 Tier-2 BindOptions；ClearAllForwardings=yes 清空至 0 条返 ExitUsage（0 次 StartForward）。
	parsedTun, err := parseTunnelArgs([]string{"-L", "8080:127.0.0.1:80", "web"})
	if err != nil {
		t.Fatalf("parseTunnelArgs: %v", err)
	}
	stubTun := &prepStub{}
	rtTun, _, errTun := newPrepRuntime()
	ctxTun, cancelTun := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancelTun()
	if code := runTunnelWithRunner(ctxTun, rtTun, stubTun, parsedTun, false, staticPolicyResolver(polBind)); code != clikit.ExitOK {
		t.Fatalf("tunnel -L Tier-2 BindOptions 失败: code=%d stderr=%q", code, errTun.String())
	}
	if len(stubTun.fwdReqs) != 1 {
		t.Fatalf("tunnel -L 期望 1 次 StartForward，实际=%d", len(stubTun.fwdReqs))
	}
	assertTier2BindOpts(t, stubTun.fwdReqs[0].BindOptions)

	stubTunClear := &prepStub{}
	rtTunClear, _, _ := newPrepRuntime()
	if code := runTunnelWithRunner(context.Background(), rtTunClear, stubTunClear, parsedTun, false, staticPolicyResolver(polClear)); code != clikit.ExitUsage {
		t.Fatalf("tunnel ClearAllForwardings=yes 清空至 0 条期望 ExitUsage，实际=%d", code)
	}
	if len(stubTunClear.fwdReqs) != 0 {
		t.Fatalf("tunnel ClearAllForwardings=yes 清空后不得调用 StartForward: %d", len(stubTunClear.fwdReqs))
	}
}

func assertTier2BindOpts(t *testing.T, opt algebraic.Option[engine.ForwardBindOptions]) {
	t.Helper()
	bo, ok := opt.Get()
	if !ok || bo.GatewayPorts() != option.GatewayPortsYes {
		t.Fatalf("BindOptions.GatewayPorts 失配: ok=%v bo=%+v", ok, bo)
	}
	if !bo.StreamLocalBindUnlink().OrElse(false) {
		t.Fatalf("BindOptions.StreamLocalBindUnlink 期望 true: %+v", bo)
	}
	if mask, hasMask := bo.StreamLocalBindMask().Get(); !hasMask || mask.Value() != 0o077 {
		t.Fatalf("BindOptions.StreamLocalBindMask 期望 0077: has=%v mask=%v", hasMask, mask)
	}
}
