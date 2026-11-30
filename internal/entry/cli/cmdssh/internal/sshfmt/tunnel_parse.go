package sshfmt

import (
	"strings"
	"unicode/utf8"

	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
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

// ParseTunnelArgs 解析 `xops tunnel` 全部子动作、标志与位置参数。
func ParseTunnelArgs(args []string) (TunnelArgs, error) {
	sub := ""
	rest := args
	switch args[0] {
	case "start", "local", "remote", "dynamic", "tun":
		sub = args[0]
		rest = args[1:]
	}
	out := TunnelArgs{
		CLIOpts: option.UnsetOptionLayer(),
		TUNMode: engine.TUNModePointToPoint,
	}
	cur := clikit.NewFlagCursor(rest)
	var pos []string
	for cur.HasNext() {
		tok := cur.Peek()
		if tok == "--" {
			cur.Next()
			pos = append(pos, cur.Rest()...)
			break
		}
		if tok == "-h" || tok == "--help" {
			out.Common.ShowHelp = true
			return out, nil
		}
		if !strings.HasPrefix(tok, "-") || tok == "-" {
			pos = append(pos, cur.Next())
			continue
		}
		if err := parseTunnelFlag(cur, &out); err != nil {
			return TunnelArgs{}, err
		}
		if out.Common.ShowHelp {
			return out, nil
		}
	}
	return finalizeTunnelArgs(sub, pos, out)
}

func parseTunnelFlag(cur *clikit.FlagCursor, out *TunnelArgs) error {
	if strings.HasPrefix(cur.Peek(), "--") {
		if consumed, err := clikit.TryConsumeCommonLongFlag(cur, &out.Common); err != nil || consumed {
			return err
		}
		tok := cur.Next()
		name, inlineVal, hasEq := clikit.SplitLongFlag(tok)
		if name == "tun-mode" {
			return ParseTUNModeLongFlag(cur, name, inlineVal, hasEq, &out.TUNMode)
		}
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", tok))
	}
	tok := cur.Next()
	return parseTunnelShortCluster(cur, tok[1:], out)
}

func parseTunnelShortCluster(cur *clikit.FlagCursor, cluster string, out *TunnelArgs) error {
	for i := 0; i < len(cluster); i++ {
		ch := cluster[i]
		rest := cluster[i+1:]
		if out.Diag.ApplyShortFlag(ch) {
			continue
		}
		if ok, consumedRest, err := clikit.ApplyCommonSSHShortOption(cur, ch, rest, &out.CLIOpts, &out.Common.ConfigFile); ok || err != nil {
			if err != nil || consumedRest {
				return err
			}
			continue
		}
		done, err := applyTunnelDedicatedShortFlag(cur, ch, rest, cluster, out)
		if err != nil || done {
			return err
		}
	}
	return nil
}

func applyTunnelDedicatedShortFlag(cur *clikit.FlagCursor, ch byte, rest, cluster string, out *TunnelArgs) (done bool, err error) {
	switch ch {
	case 'h':
		if rest != "" {
			return true, i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownShortFlag, i18n.BoundStr("flag", cluster))
		}
		out.Common.ShowHelp = true
		return true, nil
	case 'L', 'R', 'D', 'w':
		val, err := cur.ConsumeShortArg(ch, rest)
		if err != nil {
			return true, err
		}
		return true, ApplyShortForwardFlag(ch, val, &out.Forwards, &out.RawTUNs)
	default:
		r, _ := utf8.DecodeRuneInString(string(ch))
		return true, i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownShortFlag, i18n.BoundStr("flag", string(r)))
	}
}

func finalizeTunnelArgs(sub string, pos []string, out TunnelArgs) (TunnelArgs, error) {
	if err := applyTunnelSubcommandPositionals(sub, pos, &out); err != nil {
		return TunnelArgs{}, err
	}
	if err := AppendParsedTUNSpecs(out.TUNMode, out.RawTUNs, &out.Forwards); err != nil {
		return TunnelArgs{}, err
	}
	if strings.TrimSpace(out.Target) == "" {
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
