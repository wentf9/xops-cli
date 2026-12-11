package engine_test

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestEngine_RealForwarderBindOptionsAndActivationE2E(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	rig := newLoopbackRigBase(t, false)
	clientPub, keyPath := writeTestKeyInRoot(t, rig.rootFS, rig.sshDir, "id_m1fix_fwd")
	srv := newRealSSHNetStub(t, "unused", clientPub)
	eng := mustNewAllDefaultRealEngine(t, rig, sim.NewSimVault(rig.rng.Fork()), srv)
	defer closeEngineChecked(t, eng)

	baseCLI := option.UnsetOptionLayer().
		WithIdentityFiles(mustIdentityPathList(t, keyPath)).
		WithIdentitiesOnly(true).
		WithStrictHostKeyChecking(option.StrictHostKeyCheckingAcceptNew)

	assertRealForwarderGatewayPortsYes(t, ctx, eng, baseCLI)
	assertRealForwarderStreamLocalMasks(t, ctx, eng, baseCLI)
	assertRealForwarderActivationRollbackAndGate(t, ctx, eng, rig, baseCLI, srv)
}

func assertRealForwarderGatewayPortsYes(t *testing.T, ctx context.Context, eng *engine.Engine, baseCLI option.OptionLayer) {
	t.Helper()
	rc := engine.RemoteCall{TargetInput: engine.TargetInput{TargetSpec: "deploy@127.0.0.1:22100", CLIOptions: baseCLI}}
	spec, err := engine.NewForwardSpec(engine.ForwardLocal, "0.0.0.0:0", "10.88.0.1:8080")
	if err != nil {
		t.Fatalf("NewForwardSpec(0.0.0.0:0): %v", err)
	}
	if _, err := eng.Session().StartForward(ctx, engine.StartForwardRequest{RemoteCall: rc, Spec: spec}); err == nil {
		t.Fatal("默认 GatewayPorts=no 必须拒绝 0.0.0.0:0")
	}
	gwYes, err := engine.NewForwardBindOptions(engine.ForwardBindOptionsSpec{GatewayPorts: option.GatewayPortsYes})
	if err != nil {
		t.Fatalf("NewForwardBindOptions(yes): %v", err)
	}
	info, err := eng.Session().StartForward(ctx, engine.StartForwardRequest{
		RemoteCall: rc, Spec: spec, BindOptions: algebraic.Some(gwYes),
	})
	if err != nil {
		t.Fatalf("GatewayPorts=yes StartForward 失败: %v", err)
	}
	_, port, err := net.SplitHostPort(info.BoundAddr())
	if err != nil || port == "" || port == "0" {
		_ = eng.Session().StopForward(ctx, info.Handle())
		t.Fatalf("GatewayPorts=yes BoundAddr 异常: %q err=%v", info.BoundAddr(), err)
	}
	roundTripLoopbackForward(t, ctx, net.JoinHostPort("127.0.0.1", port), "ping-gw\n", "fwd[10.88.0.1:8080]:ping-gw\n")
	if err := eng.Session().StopForward(ctx, info.Handle()); err != nil {
		t.Fatalf("StopForward(gwYes): %v", err)
	}
	<-info.Done()
}

func assertRealForwarderStreamLocalMasks(t *testing.T, ctx context.Context, eng *engine.Engine, baseCLI option.OptionLayer) {
	t.Helper()
	rc := engine.RemoteCall{TargetInput: engine.TargetInput{TargetSpec: "deploy@127.0.0.1:22100", CLIOptions: baseCLI}}
	sockDir := shortEngineMuxDir(t)

	sock600 := filepath.Join(sockDir, "m600.sock")
	spec600, err := engine.NewTypedForwardSpec(engine.ForwardLocal, engine.ForwardEndpointUnix, sock600, engine.ForwardEndpointTCP, "10.88.0.1:8080")
	if err != nil {
		t.Fatalf("NewTypedForwardSpec(sock600): %v", err)
	}
	info600, err := eng.Session().StartForward(ctx, engine.StartForwardRequest{RemoteCall: rc, Spec: spec600})
	if err != nil {
		t.Fatalf("默认 0177 StreamLocal StartForward 失败: %v", err)
	}
	if runtime.GOOS != "windows" {
		assertSocketFilePerm(t, sock600, 0o600)
	}
	roundTripUnixForward(t, ctx, sock600, "ping-u600\n", "fwd[10.88.0.1:8080]:ping-u600\n")
	if err := eng.Session().StopForward(ctx, info600.Handle()); err != nil {
		t.Fatalf("StopForward(sock600): %v", err)
	}
	<-info600.Done()

	mask0117, err := option.ParseStreamLocalBindMask("0117")
	if err != nil {
		t.Fatalf("ParseStreamLocalBindMask(0117): %v", err)
	}
	opts0117, err := engine.NewForwardBindOptions(engine.ForwardBindOptionsSpec{
		GatewayPorts:        option.GatewayPortsNo,
		StreamLocalBindMask: algebraic.Some(mask0117),
	})
	if err != nil {
		t.Fatalf("NewForwardBindOptions(0117): %v", err)
	}
	sock660 := filepath.Join(sockDir, "m660.sock")
	spec660, err := engine.NewTypedForwardSpec(engine.ForwardLocal, engine.ForwardEndpointUnix, sock660, engine.ForwardEndpointTCP, "10.88.0.1:8080")
	if err != nil {
		t.Fatalf("NewTypedForwardSpec(sock660): %v", err)
	}
	info660, err := eng.Session().StartForward(ctx, engine.StartForwardRequest{
		RemoteCall: rc, Spec: spec660, BindOptions: algebraic.Some(opts0117),
	})
	if runtime.GOOS == "windows" {
		if !errors.Is(err, engine.ErrUnsupported) {
			t.Fatalf("Windows StreamLocalBindMask=0117 期望 ErrUnsupported，实际=%v", err)
		}
		return
	}
	if err != nil {
		t.Fatalf("Unix StreamLocalBindMask=0117 StartForward 失败: %v", err)
	}
	assertSocketFilePerm(t, sock660, 0o660)
	roundTripUnixForward(t, ctx, sock660, "ping-u660\n", "fwd[10.88.0.1:8080]:ping-u660\n")
	if err := eng.Session().StopForward(ctx, info660.Handle()); err != nil {
		t.Fatalf("StopForward(sock660): %v", err)
	}
	<-info660.Done()
}

func assertRealForwarderActivationRollbackAndGate(
	t *testing.T,
	ctx context.Context,
	eng *engine.Engine,
	rig *loopbackEngineRig,
	baseCLI option.OptionLayer,
	srv *realSSHNetStub,
) {
	t.Helper()
	var lc net.ListenConfig
	occLn, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen(occupied): %v", err)
	}
	defer func() { _ = occLn.Close() }()
	occAddr := occLn.Addr().String()

	assertRealForwarderExitOnFailureRollback(t, ctx, rig, baseCLI, srv, occAddr)

	secondBind := pickFirstForwardBindAddr(t, ctx, "act2.sock")
	lfs2, err := option.ParseLocalForwardList([]string{secondBind + " 10.88.0.1:8080", occAddr + " 10.88.0.2:8080"})
	if err != nil {
		t.Fatalf("ParseLocalForwardList(partial): %v", err)
	}
	actRes, err := eng.Session().ActivateSSHPolicyForwards(ctx, engine.ActivateSSHForwardsRequest{
		RemoteCall:  engine.RemoteCall{TargetInput: engine.TargetInput{TargetSpec: "deploy@127.0.0.1:22100", CLIOptions: baseCLI.WithLocalForwards(lfs2).WithExitOnForwardFailure(false)}},
		ExplicitCLI: true,
	})
	if err != nil || !actRes.IsValid() || len(actRes.Started()) != 1 || len(actRes.Failed()) != 1 {
		t.Fatalf("ExitOnForwardFailure=false 期望 1 成功 + 1 失败，实际 started=%d failed=%d err=%v", len(actRes.Started()), len(actRes.Failed()), err)
	}
	if fail := actRes.Failed()[0]; fail.Spec().BindAddr() != occAddr || !errors.Is(fail.Err(), ports.ErrDialFailed) {
		t.Fatalf("Failed[0] 失配: bind=%q err=%v", fail.Spec().BindAddr(), fail.Err())
	}
	if runtime.GOOS != "windows" {
		roundTripUnixForward(t, ctx, secondBind, "ping-partial\n", "fwd[10.88.0.1:8080]:ping-partial\n")
	}
	for _, st := range actRes.Started() {
		if err := eng.Session().StopForward(ctx, st.Handle()); err != nil {
			t.Fatalf("StopForward(actRes): %v", err)
		}
		<-st.Done()
	}

	assertStrictAgentNoSwallowGateError(t, ctx, rig, baseCLI, srv)
}

func assertRealForwarderExitOnFailureRollback(
	t *testing.T,
	ctx context.Context,
	rig *loopbackEngineRig,
	baseCLI option.OptionLayer,
	srv *realSSHNetStub,
	occAddr string,
) {
	t.Helper()
	rbEng := mustNewAllDefaultRealEngine(t, rig, sim.NewSimVault(rig.rng.Fork()), srv)
	sub, err := rbEng.SystemBus().Subscribe()
	if err != nil {
		closeEngineChecked(t, rbEng)
		t.Fatalf("SystemBus.Subscribe: %v", err)
	}
	firstBind := pickFirstForwardBindAddr(t, ctx, "act1.sock")
	lfs, err := option.ParseLocalForwardList([]string{firstBind + " 10.88.0.1:8080", occAddr + " 10.88.0.2:8080"})
	if err != nil {
		sub.Close()
		closeEngineChecked(t, rbEng)
		t.Fatalf("ParseLocalForwardList: %v", err)
	}
	_, actErr := rbEng.Session().ActivateSSHPolicyForwards(ctx, engine.ActivateSSHForwardsRequest{
		RemoteCall:  engine.RemoteCall{TargetInput: engine.TargetInput{TargetSpec: "deploy@127.0.0.1:22100", CLIOptions: baseCLI.WithLocalForwards(lfs).WithExitOnForwardFailure(true)}},
		ExplicitCLI: true,
	})
	sub.Close()
	if !errors.Is(actErr, engine.ErrDialFailed) {
		closeEngineChecked(t, rbEng)
		t.Fatalf("ExitOnForwardFailure=true 期望 ErrDialFailed，实际=%v", actErr)
	}
	assertPoolActionObserved(t, ctx, sub, events.PoolActionRetired)
	closeEngineChecked(t, rbEng)
	if runtime.GOOS != "windows" {
		assertSocketRemoved(t, firstBind)
	}
}

func assertStrictAgentNoSwallowGateError(
	t *testing.T,
	ctx context.Context,
	rig *loopbackEngineRig,
	baseCLI option.OptionLayer,
	srv *realSSHNetStub,
) {
	t.Helper()
	gCfg := engine.DefaultGuardrailConfig()
	gCfg.ApprovalThreshold = security.RiskDangerous
	strictEng, err := engine.New(engine.Config{
		Security: engine.SecurityConfig{
			Profile:    engine.PolicyProfileStrictAgent,
			Guardrail:  gCfg,
			AuditSink:  rig.auditSink,
			Reconciler: rig.cluster,
		},
		Runtime: engine.RuntimeConfig{
			Clock:          rig.clk,
			Entropy:        rig.rng.Fork(),
			ScopedFS:       rig.rootFS,
			OperatorReadFS: rig.readFS,
			Env:            rig.env,
		},
		Network: engine.NetworkConfig{
			DialContext: srv.dialFunc(),
		},
	})
	if err != nil {
		t.Fatalf("engine.New(strict): %v", err)
	}
	sub, err := strictEng.SystemBus().Subscribe()
	if err != nil {
		closeEngineChecked(t, strictEng)
		t.Fatalf("SystemBus.Subscribe(strict): %v", err)
	}

	gateBind := pickFirstForwardBindAddr(t, ctx, "gate.sock")
	lfs, _ := option.ParseLocalForwardList([]string{gateBind + " 10.88.0.1:8080"})
	rfs, _ := option.ParseRemoteForwardList([]string{"127.0.0.1:19100 127.0.0.1:3000"})
	cli := baseCLI.WithLocalForwards(lfs).WithRemoteForwards(rfs).WithExitOnForwardFailure(false)
	badRes, actErr := strictEng.Session().ActivateSSHPolicyForwards(ctx, engine.ActivateSSHForwardsRequest{
		RemoteCall:  engine.RemoteCall{TargetInput: engine.TargetInput{TargetSpec: "deploy@127.0.0.1:22100", CLIOptions: cli}},
		ExplicitCLI: true,
	})
	sub.Close()
	if !errors.Is(actErr, engine.ErrApprovalRequired) || !errors.Is(actErr, ports.ErrApprovalChannelUnavailable) || badRes.IsValid() {
		closeEngineChecked(t, strictEng)
		t.Fatalf("ExitOnForwardFailure=false 不得吞审批错: err=%v resValid=%v", actErr, badRes.IsValid())
	}
	assertPoolActionObserved(t, ctx, sub, events.PoolActionRetired)
	closeEngineChecked(t, strictEng)
	if runtime.GOOS != "windows" {
		assertSocketRemoved(t, gateBind)
	}
}

func assertPoolActionObserved(t *testing.T, ctx context.Context, sub *events.SystemSubscription, want events.PoolEventAction) {
	t.Helper()
	for {
		ev, ok, err := sub.Next(ctx)
		if err != nil {
			t.Fatalf("SystemSubscription.Next: %v", err)
		}
		if !ok {
			t.Fatalf("SystemBus 未观测到期望的 PoolEventAction(%s) 回滚事件", want)
		}
		if pe, isPool := ev.(*events.PoolStateEvent); isPool && pe.Action() == want {
			return
		}
	}
}

func pickFirstForwardBindAddr(t *testing.T, ctx context.Context, sockName string) string {
	t.Helper()
	if runtime.GOOS != "windows" {
		return filepath.Join(shortEngineMuxDir(t), sockName)
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen(ephemeral): %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func assertSocketFilePerm(t *testing.T, sockPath string, want os.FileMode) {
	t.Helper()
	fi, err := os.Lstat(sockPath)
	if err != nil {
		t.Fatalf("Lstat(%q): %v", sockPath, err)
	}
	if got := fi.Mode().Perm(); got != want {
		t.Fatalf("Unix 套接字 %q 权限=%04o，期望 %04o", sockPath, got, want)
	}
}

func assertSocketRemoved(t *testing.T, sockPath string) {
	t.Helper()
	if _, err := os.Lstat(sockPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("回滚后 Unix 套接字 %q 必须已清理，实际 err=%v", sockPath, err)
	}
}

func roundTripUnixForward(t *testing.T, ctx context.Context, sockPath, send, want string) {
	t.Helper()
	var nd net.Dialer
	conn, err := nd.DialContext(ctx, "unix", sockPath)
	if err != nil {
		t.Fatalf("Dial unix(%q): %v", sockPath, err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := io.WriteString(conn, send); err != nil {
		t.Fatalf("写入 unix 转发连接失败: %v", err)
	}
	reply, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil || reply != want {
		t.Fatalf("Unix StreamLocal 回显失配: reply=%q err=%v", reply, err)
	}
}
