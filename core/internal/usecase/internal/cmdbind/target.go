// Package cmdbind 提供跨 session 与 automation 用例共享的命令目标绑定辅助。
package cmdbind

import (
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/cmdtexts"
)

//xops:failclosed
type targetMode uint8

const (
	targetModeInvalid targetMode = iota
	targetModePlan
	targetModeIntent
)

//xops:opaque
//xops:failclosed
type Target struct {
	plan   execution.CommandPlan
	intent execution.CommandIntent
	mode   targetMode
}

type ResolveInput struct {
	Command           execution.CommandPlan
	CommandIntent     algebraic.Option[execution.CommandIntent]
	Override          algebraic.Option[execution.LaunchProfile]
	Node              algebraic.Option[execution.LaunchProfile]
	Global            algebraic.Option[execution.LaunchProfile]
	AllowProbe        bool
	UpgradeScriptProf bool
	InvalidErr        error
}

func FromPlan(cmd execution.CommandPlan, invalidErr error) (Target, error) {
	if !cmd.IsValid() {
		return Target{}, fieldValueInvalidErr(invalidErr, "CommandPlan")
	}
	return Target{plan: cmd, mode: targetModePlan}, nil
}

func FromIntent(intent execution.CommandIntent, invalidErr error) (Target, error) {
	if !intent.IsValid() {
		return Target{}, fieldValueInvalidErr(invalidErr, "CommandIntent")
	}
	return Target{intent: intent, mode: targetModeIntent}, nil
}

func FromPlanOrIntent(
	cmd execution.CommandPlan,
	intentOpt algebraic.Option[execution.CommandIntent],
	invalidErr error,
) (Target, error) {
	intent, hasIntent := intentOpt.Get()
	if !hasIntent {
		return FromPlan(cmd, invalidErr)
	}
	if !cmd.IsZero() {
		return Target{}, mutuallyExclusiveErr(invalidErr, "Command", "CommandIntent")
	}
	return FromIntent(intent, invalidErr)
}

func ResolveCommandOrIntent(in ResolveInput) (Target, error) {
	intent, hasIntent := in.CommandIntent.Get()
	if !hasIntent {
		effCmd, err := resolveBoundPlan(in.Command, in.Override, in.Node, in.Global, in.UpgradeScriptProf, in.InvalidErr)
		if err != nil {
			return Target{}, err
		}
		return Target{plan: effCmd, mode: targetModePlan}, nil
	}
	if !in.Command.IsZero() {
		return Target{}, mutuallyExclusiveErr(in.InvalidErr, "Command", "CommandIntent")
	}
	if !intent.IsValid() {
		return Target{}, fieldValueInvalidErr(in.InvalidErr, "CommandIntent")
	}
	resolved, err := resolveLaunchProfileLayers(in.Override, in.Node, in.Global, in.InvalidErr)
	if err != nil {
		return Target{}, err
	}
	if resolved.Dialect() == execution.DialectUnknown && intent.NeedsKnownDialect() && in.AllowProbe {
		return Target{intent: intent, mode: targetModeIntent}, nil
	}
	if in.UpgradeScriptProf && intent.Kind() == execution.PlanKindScript {
		resolved = UpgradeServerScriptProfile(resolved)
	}
	bound, err := intent.Bind(resolved)
	if err != nil {
		return Target{}, wrapSentinelIfSet(in.InvalidErr, err)
	}
	return Target{plan: bound, mode: targetModePlan}, nil
}

func UpgradeServerScriptProfile(prof execution.LaunchProfile) execution.LaunchProfile {
	if prof.Interpreter() != execution.InterpreterServer {
		return prof
	}
	switch prof.Dialect() {
	case execution.DialectFish:
		if p, err := execution.NewLaunchProfile(execution.LaunchProfileSpec{
			Dialect:     algebraic.Some(execution.DialectFish),
			Interpreter: execution.InterpreterFish,
			Login:       execution.LoginModeInherit,
		}); err == nil {
			return p
		}
	case execution.DialectCsh:
		if p, err := execution.NewLaunchProfile(execution.LaunchProfileSpec{
			Dialect:     algebraic.Some(execution.DialectCsh),
			Interpreter: execution.InterpreterCsh,
			Login:       execution.LoginModeInherit,
		}); err == nil {
			return p
		}
	case execution.DialectPowerShell:
		if p, err := execution.NewLaunchProfile(execution.LaunchProfileSpec{
			Dialect:     algebraic.Some(execution.DialectPowerShell),
			Interpreter: execution.InterpreterPwsh,
			Login:       execution.LoginModeInherit,
		}); err == nil {
			return p
		}
	case execution.DialectCmd:
		return prof
	}
	if posixSH, err := execution.POSIXLaunchProfile(execution.InterpreterSH, execution.LoginModeInherit); err == nil {
		return posixSH
	}
	return prof
}

func (t Target) IsValid() bool {
	return (t.mode == targetModePlan && t.plan.IsValid()) || (t.mode == targetModeIntent && t.intent.IsValid())
}

func (t Target) IsZero() bool { return t.mode == targetModeInvalid }

func (t Target) IsPending() bool { return t.mode == targetModeIntent && t.intent.IsValid() }

func (t Target) Plan() (execution.CommandPlan, bool) {
	if t.mode == targetModePlan && t.plan.IsValid() {
		return t.plan, true
	}
	return algebraic.Zero[execution.CommandPlan](), false
}

func (t Target) Intent() (execution.CommandIntent, bool) {
	if t.mode == targetModeIntent && t.intent.IsValid() {
		return t.intent, true
	}
	return algebraic.Zero[execution.CommandIntent](), false
}

func (t Target) Kind() execution.PlanKind {
	if p, ok := t.Plan(); ok {
		return p.Kind()
	}
	if i, ok := t.Intent(); ok {
		return i.Kind()
	}
	return execution.PlanKindInvalid
}

func (t Target) PTY() bool {
	if p, ok := t.Plan(); ok {
		return p.PTY()
	}
	if i, ok := t.Intent(); ok {
		return i.PTY()
	}
	return false
}

func (t Target) WorkDir() algebraic.Option[pathalg.RemotePath] {
	if p, ok := t.Plan(); ok {
		return p.WorkDir()
	}
	if i, ok := t.Intent(); ok {
		return i.WorkDir()
	}
	return algebraic.None[pathalg.RemotePath]()
}

func (t Target) Timeout() algebraic.Option[algebraic.Duration] {
	if p, ok := t.Plan(); ok {
		return p.Timeout()
	}
	if i, ok := t.Intent(); ok {
		return i.Timeout()
	}
	return algebraic.None[algebraic.Duration]()
}

func (t Target) MaxOutputBytes() uint64 {
	if p, ok := t.Plan(); ok {
		return p.MaxOutputBytes()
	}
	if i, ok := t.Intent(); ok {
		return i.MaxOutputBytes()
	}
	return 0
}

func (t Target) Digest(invalidErr error) (security.Digest, error) {
	if p, ok := t.Plan(); ok {
		return p.Digest()
	}
	if i, ok := t.Intent(); ok {
		return i.Digest()
	}
	return algebraic.Zero[security.Digest](), fieldValueInvalidErr(invalidErr, "CommandPlan")
}

func (t Target) RedactedSummary() string {
	if p, ok := t.Plan(); ok {
		return p.RedactedSummary()
	}
	if i, ok := t.Intent(); ok {
		return i.RedactedSummary()
	}
	return ""
}

func (t Target) AuditCommandPayload() string {
	if p, ok := t.Plan(); ok {
		return p.AuditCommandPayload()
	}
	if i, ok := t.Intent(); ok {
		return i.AuditCommandPayload()
	}
	return ""
}

func (t Target) CommandTexts() []string {
	if p, ok := t.Plan(); ok {
		return cmdtexts.FromCommandPlan(p)
	}
	if i, ok := t.Intent(); ok {
		return cmdtexts.FromCommandIntent(i)
	}
	return nil
}

func resolveBoundPlan(
	cmd execution.CommandPlan,
	override, node, global algebraic.Option[execution.LaunchProfile],
	upgradeScriptProf bool,
	invalidErr error,
) (execution.CommandPlan, error) {
	if !cmd.IsValid() {
		return algebraic.Zero[execution.CommandPlan](), fieldValueInvalidErr(invalidErr, "CommandPlan")
	}
	resolved, err := resolveLaunchProfileLayers(override, node, global, invalidErr)
	if err != nil {
		return algebraic.Zero[execution.CommandPlan](), err
	}
	if cmd.Kind() == execution.PlanKindScript {
		if override.IsSome() {
			if upgradeScriptProf {
				resolved = UpgradeServerScriptProfile(resolved)
			}
			return rebuildPlanWithProfile(cmd, resolved)
		}
		if d := resolved.Dialect(); d.IsValid() && d != execution.DialectUnknown && d != cmd.Profile().Dialect() {
			return cmd.WithOuterDialect(d)
		}
		return cmd, nil
	}
	if override.IsSome() {
		return rebuildPlanWithProfile(cmd, resolved)
	}
	if !cmd.Profile().Equal(execution.DefaultServerLaunchProfile()) {
		return cmd, nil
	}
	return rebuildPlanWithProfile(cmd, resolved)
}

func resolveLaunchProfileLayers(
	override, node, global algebraic.Option[execution.LaunchProfile],
	invalidErr error,
) (execution.LaunchProfile, error) {
	var chosen algebraic.Option[execution.LaunchProfile]
	for _, opt := range [...]algebraic.Option[execution.LaunchProfile]{override, node, global} {
		p, ok := opt.Get()
		if !ok {
			continue
		}
		if !p.IsValid() {
			return algebraic.Zero[execution.LaunchProfile](), fieldValueInvalidErr(invalidErr, "LaunchProfile")
		}
		if chosen.IsNone() {
			chosen = algebraic.Some(p)
		}
	}
	return chosen.OrElse(execution.DefaultServerLaunchProfile()), nil
}

func rebuildPlanWithProfile(cmd execution.CommandPlan, target execution.LaunchProfile) (execution.CommandPlan, error) {
	if cmd.Profile().Equal(target) {
		return cmd, nil
	}
	return execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind: cmd.Kind(), Profile: target, Command: cmd.Command(), Argv: cmd.Argv(),
		WorkDir: cmd.WorkDir(), Env: cmd.Env(), Timeout: cmd.Timeout(),
		MaxOutputBytes: algebraic.Some(cmd.MaxOutputBytes()), PTY: cmd.PTY(),
	})
}

func fieldValueInvalidErr(sentinel error, field string) error {
	if sentinel != nil {
		return domi18n.EF(sentinel, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", field))
	}
	return domi18n.E(domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", field))
}

func mutuallyExclusiveErr(sentinel error, first, second string) error {
	if sentinel != nil {
		return domi18n.EF(sentinel, domi18n.KeyCommonMutuallyExclusive, domi18n.Str("first", first), domi18n.Str("second", second))
	}
	return domi18n.E(domi18n.KeyCommonMutuallyExclusive, domi18n.Str("first", first), domi18n.Str("second", second))
}

func wrapSentinelIfSet(sentinel, err error) error {
	if sentinel != nil {
		return domi18n.WrapSentinel(sentinel, err)
	}
	return err
}
