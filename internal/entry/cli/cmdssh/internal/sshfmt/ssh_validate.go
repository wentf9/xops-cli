package sshfmt

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/cliflag"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func (p *sshFlagParser) finish(pos []string) (SSHCommandArgs, error) {
	if len(pos) == 0 || strings.TrimSpace(pos[0]) == "" {
		return SSHCommandArgs{}, i18n.EF(clikit.ErrUsage, i18n.KeyCLISSHMissingTarget)
	}
	target := strings.TrimSpace(pos[0])
	if err := AppendParsedTUNSpecs(p.tunMode, p.rawTUNs, &p.forwards); err != nil {
		return SSHCommandArgs{}, err
	}
	if err := p.applyDeferredControlMaster(); err != nil {
		return SSHCommandArgs{}, err
	}
	if err := p.layer.Validate(); err != nil {
		return SSHCommandArgs{}, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidOptionLayer)
	}
	priv, err := clikit.FinalizePrivilegeFlags(p.priv)
	if err != nil {
		return SSHCommandArgs{}, err
	}
	rem, err := clikit.FinalizeRememberFlags(p.remember)
	if err != nil {
		return SSHCommandArgs{}, err
	}
	var cmdArgs []string
	if len(pos) > 1 {
		cmdArgs = append([]string(nil), pos[1:]...)
	}
	if err := validateSSHFlagCombinations(p, cmdArgs); err != nil {
		return SSHCommandArgs{}, err
	}
	if err := validateSSHPrivilegeConflicts(p, priv); err != nil {
		return SSHCommandArgs{}, err
	}
	if err := validateSSHRememberConflicts(p, rem); err != nil {
		return SSHCommandArgs{}, err
	}
	explicitFA := false
	if fa, ok := p.layer.ForwardAgentSpec().Get(); ok && fa.IsEnabled() {
		explicitFA = true
	}
	explicitFX11 := p.layer.ForwardX11().OrElse(false)
	return SSHCommandArgs{
		Common:               p.common,
		TargetSpec:           target,
		CommandArgs:          cmdArgs,
		CLIOptions:           p.layer,
		RequestTTY:           p.ttyMode,
		DNSServers:           append([]string(nil), p.common.DNSServers...),
		Policy:               p.common.Policy,
		JSON:                 p.common.JSON,
		Diag:                 p.diag,
		Forwards:             p.forwards,
		TUNMode:              p.tunMode,
		MuxAction:            p.muxAction,
		ControlSocket:        p.ctlSocket,
		MasterCount:          p.masterCnt,
		NoCommand:            p.noCommand,
		Background:           p.background,
		StdioForward:         p.stdioFwd,
		ExplicitForwardAgent: explicitFA,
		ExplicitForwardX11:   explicitFX11,
		Subsystem:            p.subsystem,
		DumpConfig:           p.dumpConfig,
		Privilege:            priv,
		Remember:             rem,
	}, nil
}

func (p *sshFlagParser) applyDeferredControlMaster() error {
	if !p.masterWins || p.masterCnt == 0 {
		return nil
	}
	mode := "yes"
	if p.masterCnt >= 2 {
		mode = "ask"
	}
	mLayer := option.UnsetOptionLayer()
	if err := clikit.ApplyOptionKV(&mLayer, "ControlMaster", mode, "-M"); err != nil {
		return err
	}
	p.layer = mLayer.Compose(p.layer)
	return nil
}

func validateSSHFlagCombinations(p *sshFlagParser, cmdArgs []string) error {
	if err := validateSSHCmdArgConflicts(p, cmdArgs); err != nil {
		return err
	}
	if err := validateSSHMutualExclusions(p); err != nil {
		return err
	}
	return validateSSHJSONTTYConflict(p)
}

func validateSSHJSONTTYConflict(p *sshFlagParser) error {
	if !p.common.JSON || p.dumpConfig || p.noCommand || p.background || p.muxAction.IsValid() || p.stdioFwd != "" {
		return nil
	}
	if IsEffectiveSSHTTYEnabled(p.ttyMode, p.layer.RequestTTY().OrElse(option.RequestTTYUnset)) {
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIInteractiveNoJSON, i18n.Str("mode", "ssh"))
	}
	return nil
}

func IsRequestTTYEnabled(mode engine.RequestTTYMode) bool {
	return mode == engine.RequestTTYYes || mode == engine.RequestTTYForce
}

func IsEffectiveSSHTTYEnabled(cliMode engine.RequestTTYMode, polMode option.RequestTTYMode) bool {
	if !cliMode.IsZero() {
		return IsRequestTTYEnabled(cliMode)
	}
	return polMode == option.RequestTTYYes || polMode == option.RequestTTYForce
}

func HasExplicitSSHJSONTTYConflict(args SSHCommandArgs) bool {
	if args.DumpConfig || args.NoCommand || args.Background || args.MuxAction.IsValid() || args.StdioForward != "" {
		return false
	}
	return IsEffectiveSSHTTYEnabled(args.RequestTTY, args.CLIOptions.RequestTTY().OrElse(option.RequestTTYUnset))
}

func validateSSHCmdArgConflicts(p *sshFlagParser, cmdArgs []string) error {
	if len(cmdArgs) == 0 {
		return nil
	}
	for _, bad := range []struct {
		active bool
		flag   string
	}{
		{p.noCommand, "-N"}, {p.stdioFwd != "", "-W"},
		{p.dumpConfig, "-G"}, {p.muxAction.IsValid(), "-O"},
	} {
		if bad.active {
			return i18n.EF(clikit.ErrUsage, i18n.KeyCLISSHFlagConflictCmd, i18n.Str("flag", bad.flag))
		}
	}
	return nil
}

func validateSSHMutualExclusions(p *sshFlagParser) error {
	if p.muxAction.IsValid() && p.background {
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLISSHControlConflictBg)
	}
	for _, pair := range []struct {
		both bool
		a, b string
	}{
		{p.stdioFwd != "" && p.noCommand, "-W", "-N"},
		{p.stdioFwd != "" && p.background, "-W", "-f"},
		{p.stdioFwd != "" && p.muxAction.IsValid(), "-W", "-O"},
		{p.stdioFwd != "" && p.dumpConfig, "-W", "-G"},
		{p.stdioFwd != "" && p.subsystem, "-W", "-s"},
		{p.noCommand && p.subsystem, "-N", "-s"},
		{p.dumpConfig && p.muxAction.IsValid(), "-G", "-O"},
		{p.dumpConfig && p.background, "-G", "-f"},
		{p.muxAction.IsValid() && p.subsystem, "-O", "-s"},
	} {
		if pair.both {
			return i18n.EF(clikit.ErrUsage, i18n.KeyCLIMutuallyExclusiveFlags, i18n.Str("flag_a", pair.a), i18n.Str("flag_b", pair.b))
		}
	}
	return nil
}

func validateSSHPrivilegeConflicts(p *sshFlagParser, priv clikit.PrivilegeFlags) error {
	if !priv.IsActive() {
		return nil
	}
	for _, bad := range []struct {
		active bool
		flag   string
	}{
		{p.noCommand, "-N"},
		{p.background, "-f"},
		{p.stdioFwd != "", "-W"},
		{p.subsystem, "-s"},
		{p.dumpConfig, "-G"},
		{p.muxAction.IsValid(), "-O"},
	} {
		if bad.active {
			return i18n.EF(clikit.ErrUsage, i18n.KeyCLISSHPrivFlagConflict, i18n.Str("flag", bad.flag))
		}
	}
	return nil
}

func validateSSHRememberConflicts(p *sshFlagParser, rem clikit.RememberFlags) error {
	if !rem.Enabled {
		return nil
	}
	for _, bad := range []struct {
		active bool
		flag   string
	}{
		{p.dumpConfig, "-G"},
		{p.muxAction.IsValid(), "-O"},
		{p.background, "-f"},
		{p.layer.ForkAfterAuthentication().OrElse(false), "ForkAfterAuthentication=yes"},
		{p.noCommand, "-N"},
		{p.stdioFwd != "", "-W"},
	} {
		if bad.active {
			return i18n.EF(clikit.ErrUsage, i18n.KeyCLIRememberConflictFlag, i18n.Str("flag", bad.flag))
		}
	}
	return nil
}

func MergeSSHConfigDumpCLIOptions(parsed SSHCommandArgs) (option.OptionLayer, error) {
	opts := parsed.CLIOptions
	switch parsed.RequestTTY {
	case engine.RequestTTYYes:
		opts = opts.WithRequestTTY(option.RequestTTYYes)
	case engine.RequestTTYForce:
		opts = opts.WithRequestTTY(option.RequestTTYForce)
	case engine.RequestTTYNo:
		opts = opts.WithRequestTTY(option.RequestTTYNo)
	}
	if parsed.NoCommand {
		opts = opts.WithSessionType(option.SessionTypeNone)
	}
	if parsed.Subsystem {
		opts = opts.WithSessionType(option.SessionTypeSubsystem)
	}
	return ApplySSHConfigDumpForwards(opts, parsed.Forwards)
}

func ApplySSHConfigDumpForwards(opts option.OptionLayer, forwards []engine.ForwardSpec) (option.OptionLayer, error) {
	for _, fwd := range forwards {
		var err error
		switch fwd.Direction() {
		case engine.ForwardLocal:
			err = clikit.ApplyOptionKV(&opts, "LocalForward", fwd.BindAddr()+" "+fwd.TargetAddr(), "-L")
		case engine.ForwardRemote:
			raw := fwd.BindAddr()
			if fwd.TargetAddr() != "" {
				raw = raw + " " + fwd.TargetAddr()
			}
			err = clikit.ApplyOptionKV(&opts, "RemoteForward", raw, "-R")
		case engine.ForwardDynamic:
			err = clikit.ApplyOptionKV(&opts, "DynamicForward", fwd.BindAddr(), "-D")
		case engine.ForwardTUN:
			opts = opts.WithTunnel(option.TunnelPointToPoint)
			rawDev := fwd.BindAddr() + ":" + fwd.TargetAddr()
			if tunDev, tErr := option.ParseTunnelDevice(rawDev); tErr == nil {
				opts = opts.WithTunnelDevice(tunDev)
			}
		}
		if err != nil {
			return opts, err
		}
	}
	return opts, nil
}

func ParseOptionalControlSocket(raw string) (algebraic.Option[pathalg.LocalSourcePath], error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.EqualFold(trimmed, "none") {
		return algebraic.None[pathalg.LocalSourcePath](), nil
	}
	p, err := pathalg.ParseLocalSourcePath(trimmed)
	if err != nil {
		return algebraic.None[pathalg.LocalSourcePath](), i18n.WrapS(
			clikit.ErrUsage, err, i18n.KeyCLIInvalidField,
			i18n.Msg("field", i18n.NewMessage(i18n.KeyCLIFieldControlSocketPath)),
			i18n.BoundStr("value", raw),
		)
	}
	return algebraic.Some(p), nil
}

func SplitSubsystemArgs(isSubsystem bool, cmdArgs []string) (subsystem string, remaining []string) {
	if !isSubsystem {
		return "", cmdArgs
	}
	if len(cmdArgs) == 0 {
		return "", nil
	}
	return strings.TrimSpace(strings.Join(cmdArgs, " ")), nil
}

func ApplyForwardOccurrence(
	occ cliflag.Occurrence,
	forwards *[]engine.ForwardSpec,
	rawTUNs *[]string,
	tunMode *engine.TUNMode,
) (bool, error) {
	switch occ.ID {
	case "local-forward":
		return true, AppendParsedFwd(engine.ForwardLocal, occ.Value, forwards)
	case "remote-forward":
		return true, AppendParsedFwd(engine.ForwardRemote, occ.Value, forwards)
	case "dynamic-forward":
		return true, AppendParsedFwd(engine.ForwardDynamic, occ.Value, forwards)
	case "tun-forward":
		*rawTUNs = append(*rawTUNs, occ.Value)
		return true, nil
	case "tun-mode":
		m, err := engine.ParseTUNMode(occ.Value)
		if err != nil {
			return true, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.BoundStr("flag", clikit.OccFlagLabel(occ)), i18n.BoundStr("value", occ.Value))
		}
		*tunMode = m
		return true, nil
	default:
		return false, nil
	}
}

func AppendParsedFwd(dir engine.ForwardDirection, val string, dst *[]engine.ForwardSpec) error {
	spec, err := ParseForwardFlagSpec(dir, val)
	if err != nil {
		return err
	}
	*dst = append(*dst, spec)
	return nil
}

func AppendParsedTUNSpecs(mode engine.TUNMode, rawTUNs []string, dst *[]engine.ForwardSpec) error {
	for _, rawTUN := range rawTUNs {
		spec, err := ParseTUNForwardSpec(mode, rawTUN)
		if err != nil {
			return err
		}
		*dst = append(*dst, spec)
	}
	return nil
}
