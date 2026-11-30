package sshfmt

import (
	"strings"
	"unicode/utf8"

	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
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

// ParseMuxArgs 解析 `xops mux <subcommand>` 后续参数与标志。
func ParseMuxArgs(sub string, args []string) (MuxArgs, error) {
	out := MuxArgs{
		Sub:     sub,
		CLIOpts: option.UnsetOptionLayer(),
		TUNMode: engine.TUNModePointToPoint,
	}
	cur := clikit.NewFlagCursor(args)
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
		if err := parseMuxFlag(cur, &out); err != nil {
			return MuxArgs{}, err
		}
		if out.Common.ShowHelp {
			return out, nil
		}
	}
	return finalizeMuxArgs(pos, out)
}

func parseMuxFlag(cur *clikit.FlagCursor, out *MuxArgs) error {
	if strings.HasPrefix(cur.Peek(), "--") {
		return parseMuxLongFlag(cur, out)
	}
	tok := cur.Next()
	return parseMuxShortCluster(cur, tok[1:], out)
}

func parseMuxLongFlag(cur *clikit.FlagCursor, out *MuxArgs) error {
	if consumed, err := clikit.TryConsumeCommonLongFlag(cur, &out.Common); err != nil || consumed {
		return err
	}
	tok := cur.Next()
	name, inlineVal, hasEq := clikit.SplitLongFlag(tok)
	switch name {
	case "socket":
		raw, err := cur.ConsumeLongValue(name, inlineVal, hasEq)
		if err != nil {
			return err
		}
		out.SocketPath = raw
		return clikit.ApplyOptionKV(&out.CLIOpts, "ControlPath", raw, "--socket")
	case "daemon":
		v, err := clikit.ParseOptionalBool(name, inlineVal, hasEq)
		out.Daemon = v
		return err
	case "detached-handshake":
		raw, err := cur.ConsumeLongValue(name, inlineVal, hasEq)
		if err != nil {
			return err
		}
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			return i18n.EF(clikit.ErrUsage, i18n.KeyCLIMuxDetachedHandshakeEmpty)
		}
		out.DetachedHandshake = trimmed
		return nil
	case "tun-mode":
		return ParseTUNModeLongFlag(cur, name, inlineVal, hasEq, &out.TUNMode)
	default:
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", tok))
	}
}

func parseMuxShortCluster(cur *clikit.FlagCursor, cluster string, out *MuxArgs) error {
	for i := 0; i < len(cluster); i++ {
		ch := cluster[i]
		if out.Diag.ApplyShortFlag(ch) {
			continue
		}
		if ok, consumedRest, err := clikit.ApplyCommonSSHShortOption(cur, ch, cluster[i+1:], &out.CLIOpts, &out.Common.ConfigFile); ok || err != nil {
			if err != nil || consumedRest {
				return err
			}
			continue
		}
		done, err := applyMuxDedicatedShortFlag(cur, ch, cluster[i+1:], out)
		if err != nil || done {
			return err
		}
	}
	return nil
}

func applyMuxDedicatedShortFlag(cur *clikit.FlagCursor, ch byte, rest string, out *MuxArgs) (done bool, err error) {
	switch ch {
	case 'h':
		out.Common.ShowHelp = true
		return true, nil
	case 'f':
		out.Daemon = true
		return false, nil
	case 'S':
		val, err := cur.ConsumeShortArg('S', rest)
		if err != nil {
			return true, err
		}
		out.SocketPath = val
		return true, clikit.ApplyOptionKV(&out.CLIOpts, "ControlPath", val, "-S")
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

func finalizeMuxArgs(pos []string, out MuxArgs) (MuxArgs, error) {
	if !isKnownMuxSubcommand(out.Sub) {
		return MuxArgs{}, i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownSubcommand, i18n.Str("cmd", "mux"), i18n.BoundStr("sub", out.Sub))
	}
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

func isKnownMuxSubcommand(sub string) bool {
	switch sub {
	case "start", "check", "status", "info", "conninfo", "channels", "forward", "cancel", "exit", "stop", "proxy", "daemon":
		return true
	default:
		return false
	}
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
