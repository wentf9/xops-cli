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

// MuxArgs 保存 `xops mux` 子命令族解析产出的动作、目标、套接字路径与转发选项。
type MuxArgs struct {
	Sub               string
	Common            clikit.CommonFlags
	Diag              clikit.DiagnosticFlags
	CLIOpts           option.OptionLayer
	Target            string
	SocketPath        string
	Daemon            bool
	DetachedHandshake string
	Forwards          []engine.ForwardSpec
	RawTUNs           []string
	TUNMode           engine.TUNMode
}

// MuxSubcommandToAction 将 `xops mux` 二级子命令词映射为强类型 engine.MuxControlAction。
func MuxSubcommandToAction(sub string) (engine.MuxControlAction, error) {
	switch sub {
	case "check", "status":
		return engine.MuxActionCheck, nil
	case "info", "conninfo":
		return engine.MuxActionConnInfo, nil
	case "channels":
		return engine.MuxActionChannels, nil
	case "forward":
		return engine.MuxActionForward, nil
	case "cancel":
		return engine.MuxActionCancel, nil
	case "exit":
		return engine.MuxActionExit, nil
	case "stop":
		return engine.MuxActionStop, nil
	case "proxy":
		return engine.MuxActionProxy, nil
	default:
		return engine.MuxActionInvalid, i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownSubcommand, i18n.Str("cmd", "mux"), i18n.BoundStr("sub", sub))
	}
}

// ParseMuxArgs 委托 clispec.MuxSubcommand 与 cliflag.Parse 解析 `xops mux <subcommand>` 后续参数与标志，
// 统一支持全部 12 项动作词、11 项 OpenSSH 长别名、`-f`/`--daemon` 合一及 `--socket`/`--control-path`/`-S`；
// 命中独立 `-h`/`--help` 时先于业务标志回放调用 clikit.ResolveHelpCommon 补扫并校验 `--lang`/`--json`（R-N7）。
func ParseMuxArgs(sub string, args []string) (MuxArgs, error) {
	leafSpec, ok := clispec.MuxSubcommand(sub)
	if !ok {
		return MuxArgs{}, i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownSubcommand, i18n.Str("cmd", "mux"), i18n.BoundStr("sub", sub))
	}
	parsed, err := cliflag.Parse(leafSpec, args)
	if err != nil {
		return MuxArgs{}, err
	}
	if parsed.ShowHelp {
		helpCommon, hErr := clikit.ResolveHelpCommon(leafSpec, args, clikit.CommonFlags{})
		if hErr != nil {
			return MuxArgs{}, hErr
		}
		return MuxArgs{Sub: sub, Common: helpCommon}, nil
	}
	out := MuxArgs{
		Sub:     sub,
		CLIOpts: option.UnsetOptionLayer(),
		TUNMode: engine.TUNModePointToPoint,
	}
	for _, occ := range parsed.Occurrences {
		if err := applyMuxOccurrence(occ, &out); err != nil {
			return MuxArgs{}, err
		}
	}
	return finalizeMuxArgs(parsed.Positionals, out)
}

func applyMuxOccurrence(occ cliflag.Occurrence, out *MuxArgs) error {
	if handled, err := clikit.ApplyCommonOccurrence(occ, &out.Common); handled || err != nil {
		return err
	}
	if handled, err := clikit.ApplyCommonSSHOccurrence(occ, &out.CLIOpts); handled || err != nil {
		return err
	}
	if clikit.ApplyDiagOccurrence(occ, &out.Diag) {
		return nil
	}
	if handled, err := ApplyForwardOccurrence(occ, &out.Forwards, &out.RawTUNs, &out.TUNMode); handled || err != nil {
		return err
	}
	return applyMuxDedicatedOccurrence(occ, out)
}

func applyMuxDedicatedOccurrence(occ cliflag.Occurrence, out *MuxArgs) error {
	switch occ.ID {
	case "control-path":
		wasUnset := out.CLIOpts.Control().Path().IsUnset()
		if err := clikit.ApplyOptionKV(&out.CLIOpts, "ControlPath", occ.Value, clikit.OccFlagLabel(occ)); err != nil {
			return err
		}
		if wasUnset {
			out.SocketPath = occ.Value
		}
		return nil
	case "daemon":
		out.Daemon = occ.BoolVal
		return nil
	case "detached-handshake":
		trimmed := strings.TrimSpace(occ.Value)
		if trimmed == "" {
			return i18n.EF(clikit.ErrUsage, i18n.KeyCLIMuxDetachedHandshakeEmpty)
		}
		out.DetachedHandshake = trimmed
		return nil
	default:
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", clikit.OccFlagLabel(occ)))
	}
}

func finalizeMuxArgs(pos []string, out MuxArgs) (MuxArgs, error) {
	if out.DetachedHandshake != "" && out.Sub != "daemon" {
		return MuxArgs{}, i18n.EF(clikit.ErrUsage, i18n.KeyCLIMuxDetachedHandshakeConflict)
	}
	if err := AppendParsedTUNSpecs(out.TUNMode, out.RawTUNs, &out.Forwards); err != nil {
		return MuxArgs{}, err
	}
	if err := assignMuxTarget(pos, &out); err != nil {
		return MuxArgs{}, err
	}
	if (out.Sub == "start" || out.Sub == "daemon") && out.DetachedHandshake == "" && !out.CLIOpts.Control().Master().IsSet() {
		if err := clikit.ApplyOptionKV(&out.CLIOpts, "ControlMaster", "yes", "mux "+out.Sub); err != nil {
			return MuxArgs{}, err
		}
	}
	if err := out.CLIOpts.Validate(); err != nil {
		return MuxArgs{}, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidOptionLayer)
	}
	return out, nil
}

func assignMuxTarget(pos []string, out *MuxArgs) error {
	if out.Sub == "daemon" && out.DetachedHandshake != "" {
		if len(pos) > 1 {
			return i18n.EF(clikit.ErrUsage, i18n.KeyCLIArgCountExact, i18n.BoundStr("cmd", "mux daemon"), i18n.Int("count", 0), i18n.Str("usage", "--detached-handshake <sock>"))
		}
		if len(pos) == 1 {
			out.Target = strings.TrimSpace(pos[0])
		}
		return nil
	}
	if len(pos) != 1 || strings.TrimSpace(pos[0]) == "" {
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIArgCountExact, i18n.BoundStr("cmd", "mux "+out.Sub), i18n.Int("count", 1), i18n.Str("usage", "<target>"))
	}
	out.Target = strings.TrimSpace(pos[0])
	return nil
}
