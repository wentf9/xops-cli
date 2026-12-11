package sessplan

import (
	"context"
	"maps"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/cmdbind"
	"github.com/wentf9/xops-cli/core/ports"
)

type ExecutionInheritanceSpec struct {
	CLI              algebraic.Option[execution.LaunchProfile]
	PlaybookStep     algebraic.Option[execution.LaunchProfile]
	PlaybookSettings algebraic.Option[execution.LaunchProfile]
	Node             algebraic.Option[execution.LaunchProfile]
	Global           algebraic.Option[execution.LaunchProfile]
}

func ResolveLaunchProfile(spec ExecutionInheritanceSpec) (execution.LaunchProfile, error) {
	layers := [5]algebraic.Option[execution.LaunchProfile]{
		spec.CLI, spec.PlaybookStep, spec.PlaybookSettings, spec.Node, spec.Global,
	}
	var chosen algebraic.Option[execution.LaunchProfile]
	for _, opt := range layers {
		p, ok := opt.Get()
		if !ok {
			continue
		}
		if !p.IsValid() {
			return algebraic.Zero[execution.LaunchProfile](), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "LaunchProfile"))
		}
		if chosen.IsNone() {
			chosen = algebraic.Some(p)
		}
	}
	return chosen.OrElse(execution.DefaultServerLaunchProfile()), nil
}

func ApplyInheritedLaunchProfile(cmd execution.CommandPlan, target execution.LaunchProfile) (execution.CommandPlan, error) {
	if !cmd.IsValid() {
		return algebraic.Zero[execution.CommandPlan](), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "CommandPlan"))
	}
	if !target.IsValid() {
		return algebraic.Zero[execution.CommandPlan](), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "LaunchProfile"))
	}
	if cmd.Profile().Equal(target) {
		return cmd, nil
	}
	return execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind:           cmd.Kind(),
		Profile:        target,
		Command:        cmd.Command(),
		Argv:           cmd.Argv(),
		WorkDir:        cmd.WorkDir(),
		Env:            cmd.Env(),
		Timeout:        cmd.Timeout(),
		MaxOutputBytes: algebraic.Some(cmd.MaxOutputBytes()),
		PTY:            cmd.PTY(),
	})
}

func ResolveEffectiveCommand(
	cmd execution.CommandPlan,
	override, node, global algebraic.Option[execution.LaunchProfile],
) (execution.CommandPlan, error) {
	tgt, err := cmdbind.ResolveCommandOrIntent(cmdbind.ResolveInput{
		Command: cmd, Override: override, Node: node, Global: global, InvalidErr: ErrInvalidRequest,
	})
	if err != nil {
		return algebraic.Zero[execution.CommandPlan](), err
	}
	eff, _ := tgt.Plan()
	return eff, nil
}

func ResolveEffectiveCommandOrIntent(
	cmd execution.CommandPlan,
	intentOpt algebraic.Option[execution.CommandIntent],
	override, node, global algebraic.Option[execution.LaunchProfile],
	allowProbe bool,
) (cmdbind.Target, error) {
	return cmdbind.ResolveCommandOrIntent(cmdbind.ResolveInput{
		Command: cmd, CommandIntent: intentOpt, Override: override, Node: node, Global: global,
		AllowProbe: allowProbe, InvalidErr: ErrInvalidRequest,
	})
}

func ResolveEffectiveCommandWithWorkDir(
	cmd execution.CommandPlan,
	intentOpt algebraic.Option[execution.CommandIntent],
	workDir algebraic.Option[pathalg.RemotePath],
	override, node, global algebraic.Option[execution.LaunchProfile],
	allowProbe bool,
) (cmdbind.Target, error) {
	wd, hasWD := workDir.Get()
	if !hasWD {
		return ResolveEffectiveCommandOrIntent(cmd, intentOpt, override, node, global, allowProbe)
	}
	if !wd.IsValid() {
		return algebraic.Zero[cmdbind.Target](), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "WorkDir"))
	}
	if intent, hasIntent := intentOpt.Get(); hasIntent {
		return resolveIntentWithWorkDir(cmd, intent, workDir, override, node, global, allowProbe)
	}
	return resolvePlanWithWorkDir(cmd, workDir, override, node, global, allowProbe)
}

func resolveIntentWithWorkDir(
	cmd execution.CommandPlan,
	intent execution.CommandIntent,
	workDir algebraic.Option[pathalg.RemotePath],
	override, node, global algebraic.Option[execution.LaunchProfile],
	allowProbe bool,
) (cmdbind.Target, error) {
	if !cmd.IsZero() {
		return algebraic.Zero[cmdbind.Target](), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonMutuallyExclusive, domi18n.Str("first", "Command"), domi18n.Str("second", "CommandIntent"))
	}
	if !intent.IsValid() {
		return algebraic.Zero[cmdbind.Target](), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "CommandIntent"))
	}
	if intent.WorkDir().IsSome() {
		return algebraic.Zero[cmdbind.Target](), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonMutuallyExclusive, domi18n.Str("first", "CommandIntent.WorkDir"), domi18n.Str("second", "WorkDir"))
	}
	withWD, err := execution.NewCommandIntent(execution.CommandIntentSpec{
		Kind: intent.Kind(), Command: intent.Command(), Argv: intent.Argv(), WorkDir: workDir,
		Env: intent.Env(), Timeout: intent.Timeout(), MaxOutputBytes: algebraic.Some(intent.MaxOutputBytes()), PTY: intent.PTY(),
	})
	if err != nil {
		return algebraic.Zero[cmdbind.Target](), domi18n.WrapSentinel(ErrInvalidRequest, err)
	}
	return ResolveEffectiveCommandOrIntent(algebraic.Zero[execution.CommandPlan](), algebraic.Some(withWD), override, node, global, allowProbe)
}

func resolvePlanWithWorkDir(
	cmd execution.CommandPlan,
	workDir algebraic.Option[pathalg.RemotePath],
	override, node, global algebraic.Option[execution.LaunchProfile],
	allowProbe bool,
) (cmdbind.Target, error) {
	if !cmd.IsValid() {
		return algebraic.Zero[cmdbind.Target](), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "CommandPlan"))
	}
	if cmd.WorkDir().IsSome() {
		return algebraic.Zero[cmdbind.Target](), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonMutuallyExclusive, domi18n.Str("first", "Command.WorkDir"), domi18n.Str("second", "WorkDir"))
	}
	if cmd.Profile().Equal(execution.DefaultServerLaunchProfile()) {
		return liftPlanToIntentWithWorkDir(cmd, workDir, override, node, global, allowProbe)
	}
	baseTgt, err := ResolveEffectiveCommandOrIntent(cmd, algebraic.None[execution.CommandIntent](), override, node, global, allowProbe)
	if err != nil {
		return algebraic.Zero[cmdbind.Target](), err
	}
	basePlan, ok := baseTgt.Plan()
	if !ok {
		return algebraic.Zero[cmdbind.Target](), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "CommandPlan"))
	}
	if basePlan.Profile().Equal(execution.DefaultServerLaunchProfile()) {
		return liftPlanToIntentWithWorkDir(
			basePlan,
			workDir,
			algebraic.None[execution.LaunchProfile](),
			algebraic.None[execution.LaunchProfile](),
			algebraic.None[execution.LaunchProfile](),
			allowProbe,
		)
	}
	rebuilt, err := rebuildPlanWithWorkDir(basePlan, workDir)
	if err != nil {
		return algebraic.Zero[cmdbind.Target](), domi18n.WrapSentinel(ErrInvalidRequest, err)
	}
	return cmdbind.FromPlan(rebuilt, ErrInvalidRequest)
}

func liftPlanToIntentWithWorkDir(
	cmd execution.CommandPlan,
	workDir algebraic.Option[pathalg.RemotePath],
	override, node, global algebraic.Option[execution.LaunchProfile],
	allowProbe bool,
) (cmdbind.Target, error) {
	intent, err := execution.NewCommandIntent(execution.CommandIntentSpec{
		Kind: cmd.Kind(), Command: cmd.Command(), Argv: cmd.Argv(), WorkDir: workDir,
		Env: cmd.Env(), Timeout: cmd.Timeout(), MaxOutputBytes: algebraic.Some(cmd.MaxOutputBytes()), PTY: cmd.PTY(),
	})
	if err != nil {
		return algebraic.Zero[cmdbind.Target](), domi18n.WrapSentinel(ErrInvalidRequest, err)
	}
	return ResolveEffectiveCommandOrIntent(algebraic.Zero[execution.CommandPlan](), algebraic.Some(intent), override, node, global, allowProbe)
}

func rebuildPlanWithWorkDir(cmd execution.CommandPlan, workDir algebraic.Option[pathalg.RemotePath]) (execution.CommandPlan, error) {
	return execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind: cmd.Kind(), Profile: cmd.Profile(), Command: cmd.Command(), Argv: cmd.Argv(),
		WorkDir: workDir, Env: cmd.Env(), Timeout: cmd.Timeout(),
		MaxOutputBytes: algebraic.Some(cmd.MaxOutputBytes()), PTY: cmd.PTY(),
	})
}

// For Windows dialects (cmd/PowerShell), strip the leading '/' from SFTP drive paths ("/C:/..." -> "C:/...") so cd/Set-Location succeed.
func NormalizeWindowsWorkDirPlan(cmd execution.CommandPlan) (execution.CommandPlan, error) {
	if !cmd.IsValid() {
		return cmd, nil
	}
	dialect := cmd.Profile().Dialect()
	if dialect != execution.DialectCmd && dialect != execution.DialectPowerShell {
		return cmd, nil
	}
	wd, ok := cmd.WorkDir().Get()
	if !ok || !wd.IsValid() || !wd.IsAbs() {
		return cmd, nil
	}
	winAbs, isWin := wd.AsSFTPWindowsAbs()
	if !isWin {
		return cmd, nil
	}
	normWD, err := pathalg.ParseRemotePath(strings.TrimPrefix(winAbs.String(), "/"))
	if err != nil {
		return algebraic.Zero[execution.CommandPlan](), domi18n.WrapSentinel(ErrInvalidRequest, err)
	}
	rebuilt, err := rebuildPlanWithWorkDir(cmd, algebraic.Some(normWD))
	if err != nil {
		return algebraic.Zero[execution.CommandPlan](), domi18n.WrapSentinel(ErrInvalidRequest, err)
	}
	return rebuilt, nil
}

func MaterializeSessionCommand(
	ctx context.Context,
	shellProbe ports.ShellProbePort,
	//xops:borrowed
	opener ports.SessionOpener,
	tgt cmdbind.Target,
) (execution.CommandPlan, error) {
	cmd, err := cmdbind.MaterializeOnOpener(ctx, shellProbe, opener, tgt, false, ErrInvalidRequest, ErrInvalidProbeResult)
	if err != nil {
		return algebraic.Zero[execution.CommandPlan](), err
	}
	return NormalizeWindowsWorkDirPlan(cmd)
}

func MergeSessionEnv(sendEnv, setEnv map[string]string) map[string]string {
	if len(sendEnv) == 0 && len(setEnv) == 0 {
		return nil
	}
	out := make(map[string]string, len(sendEnv)+len(setEnv))
	maps.Copy(out, sendEnv)
	maps.Copy(out, setEnv)
	return out
}
