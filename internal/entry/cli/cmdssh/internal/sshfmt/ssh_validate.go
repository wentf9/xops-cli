package sshfmt

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func (p *sshFlagParser) finish() (SSHCommandArgs, error) {
	if p.common.ShowHelp {
		return SSHCommandArgs{ShowHelp: true}, nil
	}
	pos := p.cur.Rest()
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
	return SSHCommandArgs{
		TargetSpec:           target,
		CommandArgs:          cmdArgs,
		CLIOptions:           p.layer,
		RequestTTY:           p.ttyMode,
		ConfigFile:           p.common.ConfigFile,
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
	return validateSSHMutualExclusions(p)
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
		{p.noCommand, "-N"},
		{p.stdioFwd != "", "-W"},
	} {
		if bad.active {
			return i18n.EF(clikit.ErrUsage, i18n.KeyCLIRememberConflictFlag, i18n.Str("flag", bad.flag))
		}
	}
	return nil
}

// MergeSSHConfigDumpCLIOptions 将 `-t/-T/-N/-s/-L/-R/-D/-w` 命令行标志折叠入 `-G` 展开用的 Tier-1 OptionLayer。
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

// ApplySSHConfigDumpForwards 将命令行显式声明的转发规则折叠入 `-G` 配置展开选项层。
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

// ParseOptionalControlSocket 解析可选控制套接字路径（空串或 "none" 返回 None）。
func ParseOptionalControlSocket(raw string) (algebraic.Option[pathalg.LocalSourcePath], error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.EqualFold(trimmed, "none") {
		return algebraic.None[pathalg.LocalSourcePath](), nil
	}
	p, err := pathalg.ParseLocalSourcePath(trimmed)
	if err != nil {
		return algebraic.None[pathalg.LocalSourcePath](), i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidField, i18n.Msg("field", i18n.NewMessage(i18n.KeyCLIFieldControlSocketPath)), i18n.BoundStr("value", raw))
	}
	return algebraic.Some(p), nil
}

// SplitSubsystemArgs 根据是否启用 `-s` 子系统模式切分远端参数。
func SplitSubsystemArgs(isSubsystem bool, cmdArgs []string) (subsystem string, remaining []string) {
	if !isSubsystem {
		return "", cmdArgs
	}
	if len(cmdArgs) == 0 {
		return "", nil
	}
	return strings.TrimSpace(strings.Join(cmdArgs, " ")), nil
}

// ParseTUNModeLongFlag 解析 `--tun-mode` 长选项并写入 dst。
func ParseTUNModeLongFlag(cur *clikit.FlagCursor, name, inlineVal string, hasEq bool, dst *engine.TUNMode) error {
	raw, err := cur.ConsumeLongValue(name, inlineVal, hasEq)
	if err != nil {
		return err
	}
	m, err := engine.ParseTUNMode(raw)
	if err != nil {
		return i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--tun-mode"), i18n.BoundStr("value", raw))
	}
	*dst = m
	return nil
}

// ApplyShortForwardFlag 解析 `-L/-R/-D/-w` 转发短选项并追加至目标切片。
func ApplyShortForwardFlag(ch byte, val string, forwards *[]engine.ForwardSpec, rawTUNs *[]string) error {
	switch ch {
	case 'L':
		return AppendParsedFwd(engine.ForwardLocal, val, forwards)
	case 'R':
		return AppendParsedFwd(engine.ForwardRemote, val, forwards)
	case 'D':
		return AppendParsedFwd(engine.ForwardDynamic, val, forwards)
	case 'w':
		*rawTUNs = append(*rawTUNs, val)
		return nil
	default:
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownShortFlag, i18n.Str("flag", string(ch)))
	}
}

// AppendParsedFwd 解析单条转发规格并追加到 dst。
func AppendParsedFwd(dir engine.ForwardDirection, val string, dst *[]engine.ForwardSpec) error {
	spec, err := clikit.ParseForwardFlagSpec(dir, val)
	if err != nil {
		return err
	}
	*dst = append(*dst, spec)
	return nil
}

// AppendParsedTUNSpecs 按给定 TUNMode 批量解析 `-w` 原始规格并追加至转发列表。
func AppendParsedTUNSpecs(mode engine.TUNMode, rawTUNs []string, dst *[]engine.ForwardSpec) error {
	for _, rawTUN := range rawTUNs {
		spec, err := clikit.ParseTUNForwardSpec(mode, rawTUN)
		if err != nil {
			return err
		}
		*dst = append(*dst, spec)
	}
	return nil
}
