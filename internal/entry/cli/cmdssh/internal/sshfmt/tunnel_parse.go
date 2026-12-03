package sshfmt

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/cliflag"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/clispec"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// TunnelArgs 保存 `xops tunnel`（别名 `forward`）解析产出的目标与强类型转发规格列表。
type TunnelArgs struct {
	Common   clikit.CommonFlags
	Diag     clikit.DiagnosticFlags
	CLIOpts  option.OptionLayer
	Target   string
	Forwards []engine.ForwardSpec
	RawTUNs  []string
	TUNMode  engine.TUNMode
}

// ParseTunnelArgs 委托 cliflag.Parse(clispec.Tunnel(), args) 解析 `xops tunnel` 全部子动作、
// 通用标志、10 项 OpenSSH 长别名、诊断与转发标志（依托 OptionalSubcommand 支持前置标志后匹配子命令与 help）；
// 命中 `-h`/`--help` 或 `help` 子命令时先于业务标志回放委托 clikit.ResolveHelpCommon 统一补扫与校验 `--lang`/`--json`（R-N7）。
func ParseTunnelArgs(args []string) (TunnelArgs, error) {
	spec := clispec.Tunnel()
	parsed, err := cliflag.Parse(spec, args)
	if err != nil {
		return TunnelArgs{}, err
	}
	if parsed.ShowHelp || parsed.Subcommand == "help" {
		helpCommon, hErr := clikit.ResolveHelpCommon(spec, args, clikit.CommonFlags{})
		if hErr != nil {
			return TunnelArgs{}, hErr
		}
		return TunnelArgs{Common: helpCommon}, nil
	}
	out := TunnelArgs{
		CLIOpts: option.UnsetOptionLayer(),
		TUNMode: engine.TUNModePointToPoint,
	}
	hasNonCommon := false
	for _, occ := range parsed.Occurrences {
		nonCommon, applyErr := applyTunnelOccurrence(occ, &out)
		if applyErr != nil {
			return TunnelArgs{}, applyErr
		}
		if nonCommon {
			hasNonCommon = true
		}
	}
	if parsed.Subcommand == "" && len(parsed.Positionals) == 0 && !parsed.HasDash && !hasNonCommon {
		out.Common.ShowHelp = true
		return out, nil
	}
	return finalizeTunnelArgs(parsed.Subcommand, parsed.Positionals, out)
}

func applyTunnelOccurrence(occ cliflag.Occurrence, out *TunnelArgs) (bool, error) {
	if handled, err := clikit.ApplyCommonOccurrence(occ, &out.Common); handled || err != nil {
		return false, err
	}
	if handled, err := clikit.ApplyCommonSSHOccurrence(occ, &out.CLIOpts); handled || err != nil {
		return true, err
	}
	if clikit.ApplyDiagOccurrence(occ, &out.Diag) {
		return true, nil
	}
	if handled, err := ApplyForwardOccurrence(occ, &out.Forwards, &out.RawTUNs, &out.TUNMode); handled || err != nil {
		return true, err
	}
	return true, i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", clikit.OccFlagLabel(occ)))
}

func finalizeTunnelArgs(sub string, pos []string, out TunnelArgs) (TunnelArgs, error) {
	if err := applyTunnelSubcommandPositionals(sub, pos, &out); err != nil {
		return TunnelArgs{}, err
	}
	if err := AppendParsedTUNSpecs(out.TUNMode, out.RawTUNs, &out.Forwards); err != nil {
		return TunnelArgs{}, err
	}
	out.Target = strings.TrimSpace(out.Target)
	if out.Target == "" {
		return TunnelArgs{}, i18n.EF(clikit.ErrUsage, i18n.KeyCLISSHMissingTarget)
	}
	if len(out.Forwards) == 0 {
		return TunnelArgs{}, i18n.EF(clikit.ErrUsage, i18n.KeyCLITunnelRequiresForward)
	}
	if err := out.CLIOpts.Validate(); err != nil {
		return TunnelArgs{}, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidOptionLayer)
	}
	return out, nil
}

func applyTunnelSubcommandPositionals(sub string, pos []string, out *TunnelArgs) error {
	switch sub {
	case "", "start":
		if len(pos) != 1 {
			return i18n.EF(clikit.ErrUsage, i18n.KeyCLIArgCountExact, i18n.Str("cmd", strings.TrimSpace("tunnel "+sub)), i18n.Int("count", 1), i18n.Str("usage", "<target>"))
		}
		out.Target = pos[0]
		return nil
	case "local", "remote":
		if len(pos) != 2 {
			return i18n.EF(clikit.ErrUsage, i18n.KeyCLIArgCountExact, i18n.Str("cmd", "tunnel "+sub), i18n.Int("count", 2), i18n.Str("usage", "<target> <bind:target>"))
		}
		out.Target = pos[0]
		dir := engine.ForwardLocal
		if sub == "remote" {
			dir = engine.ForwardRemote
		}
		return AppendParsedFwd(dir, pos[1], &out.Forwards)
	case "dynamic":
		if len(pos) != 2 {
			return i18n.EF(clikit.ErrUsage, i18n.KeyCLIArgCountExact, i18n.Str("cmd", "tunnel dynamic"), i18n.Int("count", 2), i18n.Str("usage", "<target> <[bind:]port>"))
		}
		out.Target = pos[0]
		return AppendParsedFwd(engine.ForwardDynamic, pos[1], &out.Forwards)
	case "tun":
		if len(pos) != 2 {
			return i18n.EF(clikit.ErrUsage, i18n.KeyCLIArgCountExact, i18n.Str("cmd", "tunnel tun"), i18n.Int("count", 2), i18n.Str("usage", "<target> <local[:remote]>"))
		}
		out.Target = pos[0]
		out.RawTUNs = append(out.RawTUNs, pos[1])
		return nil
	default:
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownSubcommand, i18n.Str("cmd", "tunnel"), i18n.BoundStr("sub", sub))
	}
}
