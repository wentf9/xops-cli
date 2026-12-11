package cmdbind_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/cmdbind"
	"github.com/wentf9/xops-cli/core/ports"
)

var (
	errTestInvalid = ports.ErrInvalidArgument
	errTestProbe   = ports.ErrNotFound
)

type stubShellProbe struct {
	res   ports.ShellProbeResult
	err   error
	calls int
}

func (s *stubShellProbe) ProbeShell(_ context.Context, _ ports.SessionOpener) (ports.ShellProbeResult, error) {
	s.calls++
	return s.res, s.err
}

type stubOpener struct{}

func (stubOpener) OpenSession(_ context.Context) (ports.RemoteSession, error) {
	return nil, ports.ErrUnsupported
}

func mustRemotePath(t *testing.T, raw string) pathalg.RemotePath {
	t.Helper()
	p, err := pathalg.ParseRemotePath(raw)
	if err != nil {
		t.Fatalf("ParseRemotePath(%q): %v", raw, err)
	}
	return p
}

func mustIntent(t *testing.T, spec execution.CommandIntentSpec) execution.CommandIntent {
	t.Helper()
	i, err := execution.NewCommandIntent(spec)
	if err != nil {
		t.Fatalf("NewCommandIntent: %v", err)
	}
	return i
}

func mustPlan(t *testing.T, spec execution.CommandPlanSpec) execution.CommandPlan {
	t.Helper()
	p, err := execution.NewCommandPlan(spec)
	if err != nil {
		t.Fatalf("NewCommandPlan: %v", err)
	}
	return p
}

func TestTargetZeroValueFailClosed(t *testing.T) {
	defer goleak.VerifyNone(t)
	var zeroTarget cmdbind.Target
	if zeroTarget.IsValid() || !zeroTarget.IsZero() || zeroTarget.IsPending() {
		t.Fatalf("零值 Target 必须失败关闭: valid=%v zero=%v pending=%v", zeroTarget.IsValid(), zeroTarget.IsZero(), zeroTarget.IsPending())
	}
	if _, err := zeroTarget.Digest(errTestInvalid); !errors.Is(err, errTestInvalid) {
		t.Fatalf("零值 Target.Digest 期望 errTestInvalid，实际=%v", err)
	}
	if zeroTarget.CommandTexts() != nil || zeroTarget.WorkDir().IsSome() || zeroTarget.Timeout().IsSome() || zeroTarget.MaxOutputBytes() != 0 {
		t.Fatalf("零值 Target 访问器应返回安全空值")
	}
	var zeroPlan execution.CommandPlan
	var zeroIntent execution.CommandIntent
	if _, err := cmdbind.FromPlan(zeroPlan, errTestInvalid); !errors.Is(err, errTestInvalid) {
		t.Fatalf("FromPlan(zero) 期望 errTestInvalid，实际=%v", err)
	}
	if _, err := cmdbind.FromIntent(zeroIntent, errTestInvalid); !errors.Is(err, errTestInvalid) {
		t.Fatalf("FromIntent(zero) 期望 errTestInvalid，实际=%v", err)
	}
}

func TestTargetAccessorsAndMutualExclusion(t *testing.T) {
	defer goleak.VerifyNone(t)
	var zeroPlan execution.CommandPlan
	wd := mustRemotePath(t, "/var/app")
	dur := algebraic.FromStdDuration(15 * time.Second)
	intent := mustIntent(t, execution.CommandIntentSpec{
		Kind: execution.PlanKindCommand, Command: "echo hi\nrm -rf /tmp/x",
		WorkDir: algebraic.Some(wd), Env: map[string]string{"K": "V"},
		Timeout: algebraic.Some(dur), MaxOutputBytes: algebraic.Some(uint64(4096)), PTY: true,
	})
	tgt, err := cmdbind.FromPlanOrIntent(zeroPlan, algebraic.Some(intent), errTestInvalid)
	if err != nil {
		t.Fatalf("FromPlanOrIntent(intent): %v", err)
	}
	if !tgt.IsValid() || !tgt.IsPending() || tgt.Kind() != execution.PlanKindCommand || !tgt.PTY() {
		t.Fatalf("Intent Target 状态异常: valid=%v pending=%v kind=%v pty=%v", tgt.IsValid(), tgt.IsPending(), tgt.Kind(), tgt.PTY())
	}
	if gotWD, ok := tgt.WorkDir().Get(); !ok || !gotWD.Equal(wd) {
		t.Fatalf("Target.WorkDir 失配: got=%v ok=%v", gotWD, ok)
	}
	if gotDur, ok := tgt.Timeout().Get(); !ok || gotDur != dur || tgt.MaxOutputBytes() != 4096 {
		t.Fatalf("Target.Timeout/MaxOutputBytes 失配: dur=%v max=%d", gotDur, tgt.MaxOutputBytes())
	}
	if !slices.Contains(tgt.CommandTexts(), "rm -rf /tmp/x") {
		t.Fatalf("Target.CommandTexts 漏提多行命令: %#v", tgt.CommandTexts())
	}
	if _, err := tgt.Digest(errTestInvalid); err != nil {
		t.Fatalf("Target.Digest(intent): %v", err)
	}
	plan := mustPlan(t, execution.CommandPlanSpec{Kind: execution.PlanKindCommand, Profile: execution.DefaultServerLaunchProfile(), Command: "id"})
	if _, err := cmdbind.FromPlanOrIntent(plan, algebraic.Some(intent), errTestInvalid); !errors.Is(err, errTestInvalid) {
		t.Fatalf("互斥输入期望 errTestInvalid，实际=%v", err)
	}
}

func TestResolveCommandOrIntentDeferAndBind(t *testing.T) {
	defer goleak.VerifyNone(t)
	var zeroPlan execution.CommandPlan
	wd := mustRemotePath(t, "/srv/app")
	intent := mustIntent(t, execution.CommandIntentSpec{
		Kind: execution.PlanKindCommand, Command: "pwd", WorkDir: algebraic.Some(wd), Env: map[string]string{"A": "1"},
	})
	fishProf, _ := execution.NewLaunchProfile(execution.LaunchProfileSpec{
		Dialect: algebraic.Some(execution.DialectFish), Interpreter: execution.InterpreterServer, Login: execution.LoginModeInherit,
	})
	none := algebraic.None[execution.LaunchProfile]()

	t.Run("unknown_dialect_with_workdir_defers_when_probe_allowed", func(t *testing.T) {
		pending, err := cmdbind.ResolveCommandOrIntent(cmdbind.ResolveInput{
			Command: zeroPlan, CommandIntent: algebraic.Some(intent), AllowProbe: true, InvalidErr: errTestInvalid,
		})
		if err != nil || !pending.IsPending() {
			t.Fatalf("期望延迟待探测 Target，实际 pending=%v err=%v", pending.IsPending(), err)
		}
	})
	t.Run("unknown_dialect_with_workdir_fails_when_probe_disallowed", func(t *testing.T) {
		if _, err := cmdbind.ResolveCommandOrIntent(cmdbind.ResolveInput{
			Command: zeroPlan, CommandIntent: algebraic.Some(intent), AllowProbe: false, InvalidErr: errTestInvalid,
		}); !errors.Is(err, errTestInvalid) {
			t.Fatalf("AllowProbe=false 期望 errTestInvalid，实际=%v", err)
		}
	})
	t.Run("known_node_dialect_binds_immediately", func(t *testing.T) {
		assertResolveKnownDialectImmediate(t, zeroPlan, intent, fishProf)
	})
	t.Run("script_upgrades_interpreter_when_node_dialect_known", func(t *testing.T) {
		assertResolveScriptUpgrade(t, zeroPlan, fishProf)
	})
	t.Run("zero_launch_profile_fails_closed", func(t *testing.T) {
		var badProf execution.LaunchProfile
		if _, err := cmdbind.ResolveCommandOrIntent(cmdbind.ResolveInput{
			Command: zeroPlan, CommandIntent: algebraic.Some(intent), Override: none, Node: algebraic.Some(badProf), InvalidErr: errTestInvalid,
		}); !errors.Is(err, errTestInvalid) {
			t.Fatalf("无效 LaunchProfile 期望 errTestInvalid，实际=%v", err)
		}
	})
}

func assertResolveKnownDialectImmediate(t *testing.T, zeroPlan execution.CommandPlan, intent execution.CommandIntent, fishProf execution.LaunchProfile) {
	t.Helper()
	bound, err := cmdbind.ResolveCommandOrIntent(cmdbind.ResolveInput{
		Command: zeroPlan, CommandIntent: algebraic.Some(intent), Node: algebraic.Some(fishProf), AllowProbe: true, InvalidErr: errTestInvalid,
	})
	if err != nil || bound.IsPending() {
		t.Fatalf("已知节点方言应立即绑定，实际 pending=%v err=%v", bound.IsPending(), err)
	}
	if p, ok := bound.Plan(); !ok || p.Profile().Dialect() != execution.DialectFish {
		t.Fatalf("期望绑定为 DialectFish，实际 ok=%v dialect=%v", ok, p.Profile().Dialect())
	}
}

func assertResolveScriptUpgrade(t *testing.T, zeroPlan execution.CommandPlan, fishProf execution.LaunchProfile) {
	t.Helper()
	scriptIntent := mustIntent(t, execution.CommandIntentSpec{Kind: execution.PlanKindScript, Command: "echo ok"})
	scriptTgt, err := cmdbind.ResolveCommandOrIntent(cmdbind.ResolveInput{
		Command: zeroPlan, CommandIntent: algebraic.Some(scriptIntent), Node: algebraic.Some(fishProf),
		AllowProbe: true, UpgradeScriptProf: true, InvalidErr: errTestInvalid,
	})
	if err != nil || scriptTgt.IsPending() {
		t.Fatalf("脚本已定方言应升格绑定，实际 pending=%v err=%v", scriptTgt.IsPending(), err)
	}
	if p, ok := scriptTgt.Plan(); !ok || p.Profile().Interpreter() != execution.InterpreterFish {
		t.Fatalf("期望升格为 InterpreterFish，实际 ok=%v interp=%v", ok, p.Profile().Interpreter())
	}
}

func TestNormalizeShellProbeResultAndPrivilegeDialect(t *testing.T) {
	defer goleak.VerifyNone(t)
	t.Run("zero_probe_result_fails_closed", func(t *testing.T) {
		var zeroRes ports.ShellProbeResult
		if _, err := cmdbind.NormalizeShellProbeResult(zeroRes, errTestProbe); !errors.Is(err, errTestProbe) {
			t.Fatalf("零值 ShellProbeResult 期望 errTestProbe，实际=%v", err)
		}
	})
	t.Run("valid_stage1_and_stage2_probe_results_normalize", assertNormalizeProbeStages)
	t.Run("validate_privilege_outer_dialect_matrix", assertPrivilegeOuterDialectMatrix)
}

func assertNormalizeProbeStages(t *testing.T) {
	for _, stage := range []uint8{1, 2} {
		raw, err := ports.NewShellProbeResult(ports.ShellProbeResultSpec{
			Dialect: execution.DialectPOSIX, Interpreter: execution.InterpreterBash,
			OSFamily: "linux", ProbeStage: stage, RawBanner: "bash",
		})
		if err != nil {
			t.Fatalf("NewShellProbeResult(stage=%d): %v", stage, err)
		}
		norm, err := cmdbind.NormalizeShellProbeResult(raw, errTestProbe)
		if err != nil || norm.ProbeStage() != stage || !norm.LaunchProfile().IsValid() {
			t.Fatalf("NormalizeShellProbeResult(stage=%d) 异常: norm=%+v err=%v", stage, norm, err)
		}
	}
}

func assertPrivilegeOuterDialectMatrix(t *testing.T) {
	for _, okD := range []execution.LaunchDialect{execution.DialectUnknown, execution.DialectPOSIX, execution.DialectFish, execution.DialectCsh} {
		if err := cmdbind.ValidatePrivilegeOuterDialect(okD, errTestInvalid); err != nil {
			t.Fatalf("合法提权外层方言 %v 不应失败: %v", okD, err)
		}
	}
	for _, badD := range []execution.LaunchDialect{execution.DialectPowerShell, execution.DialectCmd, execution.DialectRaw} {
		if err := cmdbind.ValidatePrivilegeOuterDialect(badD, errTestInvalid); !errors.Is(err, ports.ErrUnsupported) {
			t.Fatalf("非法提权外层方言 %v 期望 ports.ErrUnsupported，实际=%v", badD, err)
		}
	}
}

func TestMaterializeOnOpener(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	wd := mustRemotePath(t, "/tmp")
	intent := mustIntent(t, execution.CommandIntentSpec{
		Kind: execution.PlanKindCommand, Command: "pwd", WorkDir: algebraic.Some(wd), Env: map[string]string{"K": "V"},
	})
	pending, err := cmdbind.FromIntent(intent, errTestInvalid)
	if err != nil {
		t.Fatalf("FromIntent: %v", err)
	}

	posixRes, _ := ports.NewShellProbeResult(ports.ShellProbeResultSpec{
		Dialect: execution.DialectPOSIX, Interpreter: execution.InterpreterBash, OSFamily: "linux", ProbeStage: 1,
	})
	psRes, _ := ports.NewShellProbeResult(ports.ShellProbeResultSpec{
		Dialect: execution.DialectPowerShell, Interpreter: execution.InterpreterPwsh, OSFamily: "windows", ProbeStage: 1,
	})

	t.Run("command_probe_binds_posix_dialect", func(t *testing.T) {
		probe := &stubShellProbe{res: posixRes}
		plan, err := cmdbind.MaterializeOnOpener(ctx, probe, stubOpener{}, pending, false, errTestInvalid, errTestProbe)
		if err != nil || plan.Profile().Dialect() != execution.DialectPOSIX || plan.Profile().Interpreter() != execution.InterpreterServer || probe.calls != 1 {
			t.Fatalf("POSIX 延迟绑定异常: plan=%+v calls=%d err=%v", plan, probe.calls, err)
		}
	})

	t.Run("privilege_probe_rejects_powershell", func(t *testing.T) {
		psProbe := &stubShellProbe{res: psRes}
		if _, err := cmdbind.MaterializeOnOpener(ctx, psProbe, stubOpener{}, pending, true, errTestInvalid, errTestProbe); !errors.Is(err, ports.ErrUnsupported) {
			t.Fatalf("提权探测 PowerShell 期望 ports.ErrUnsupported，实际=%v", err)
		}
	})

	t.Run("privilege_reprojects_unknown_dialect_plan", func(t *testing.T) {
		unkPlan := mustPlan(t, execution.CommandPlanSpec{
			Kind: execution.PlanKindCommand, Profile: execution.DefaultServerLaunchProfile(), Command: "id",
		})
		unkTarget, _ := cmdbind.FromPlan(unkPlan, errTestInvalid)
		reprojProbe := &stubShellProbe{res: posixRes}
		reproj, err := cmdbind.MaterializeOnOpener(ctx, reprojProbe, stubOpener{}, unkTarget, true, errTestInvalid, errTestProbe)
		if err != nil || reproj.Profile().Dialect() != execution.DialectPOSIX || reprojProbe.calls != 1 {
			t.Fatalf("提权 DialectUnknown 重投影异常: dialect=%v calls=%d err=%v", reproj.Profile().Dialect(), reprojProbe.calls, err)
		}
	})

	t.Run("zero_probe_result_fails_closed", func(t *testing.T) {
		badProbe := &stubShellProbe{}
		if _, err := cmdbind.MaterializeOnOpener(ctx, badProbe, stubOpener{}, pending, false, errTestInvalid, errTestProbe); !errors.Is(err, errTestProbe) {
			t.Fatalf("零值探针结果期望 errTestProbe，实际=%v", err)
		}
	})

	t.Run("zero_target_fails_closed", func(t *testing.T) {
		var zeroTgt cmdbind.Target
		if _, err := cmdbind.MaterializeOnOpener(ctx, &stubShellProbe{res: posixRes}, stubOpener{}, zeroTgt, false, errTestInvalid, errTestProbe); !errors.Is(err, errTestInvalid) {
			t.Fatalf("零值 Target 期望 errTestInvalid，实际=%v", err)
		}
	})
}
