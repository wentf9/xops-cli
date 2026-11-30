package cmdssh

import (
	"context"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdssh/internal/sshfmt"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type tunnelArgs struct {
	common   clikit.CommonFlags
	diag     clikit.DiagnosticFlags
	cliOpts  option.OptionLayer
	target   string
	forwards []engine.ForwardSpec
	rawTUNs  []string
	tunMode  engine.TUNMode
}

// RunTunnel 执行 `xops tunnel`（别名 `forward`），支持 start / local / remote / dynamic / tun 及 OpenSSH -L/-R/-D/-w 风格。
func RunTunnel(ctx context.Context, rt *clikit.Runtime, args []string) int {
	prefix, rest, err := clikit.ConsumeSubcommandPrefix(args)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSON(prefix.JSON || clikit.HasJSONFlagForCommand("tunnel", args)), err)
	}
	rt = rt.WithPrefix(prefix)
	if prefix.ShowHelp || len(rest) == 0 || rest[0] == "help" {
		_, _ = io.WriteString(rt.Stdout, TunnelHelpText(rt.Loc()))
		return clikit.ExitOK
	}
	parsed, err := parseTunnelArgs(rest)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSON(clikit.HasJSONFlagForCommand("tunnel", rest)), err)
	}
	if parsed.common.ShowHelp {
		_, _ = io.WriteString(rt.Stdout, TunnelHelpText(rt.Loc()))
		return clikit.ExitOK
	}
	jsonOut := rt.EffectiveJSON(parsed.common.JSON)
	initOpts := rt.EffectiveInitOptions(parsed.common.ConfigFile, parsed.common.Policy)
	return rt.WithEngineDiagnostic(ctx, initOpts, parsed.diag, clikit.ExitSSHError, jsonOut, func(scopedRT *clikit.Runtime, runner clikit.SessionRunner) int {
		return runTunnelWithRunner(ctx, scopedRT, runner, parsed, jsonOut, nil)
	})
}

func runTunnelWithRunner(
	ctx context.Context,
	rt *clikit.Runtime,
	runner clikit.SessionRunner,
	parsed tunnelArgs,
	jsonOut bool,
	resolveFn targetPolicyResolver,
) (exitCode int) {
	client, err := requireSSHClient(runner)
	if err != nil {
		return rt.Fail(clikit.ExitSSHError, jsonOut, err)
	}
	launch, failCode, err := prepareTunnelLaunchContext(ctx, client, parsed, resolveFn)
	if err != nil {
		return rt.Fail(failCode, jsonOut, err)
	}
	infos, err := startForwardsWithBindOptions(ctx, client, launch.rc, launch.forwards, launch.bindOpts)
	if err != nil {
		return rt.Fail(clikit.ExitSSHError, jsonOut, err)
	}
	defer func() { sshfmt.ReportCleanupError(rt, stopForwards(ctx, client, infos), &exitCode) }()
	sshfmt.AnnounceActiveSession(rt, jsonOut, parsed.target, infos, nil)
	if err := waitForwards(ctx, infos, nil); err != nil {
		return sshfmt.FailAfterAnnounce(rt, jsonOut, err)
	}
	return clikit.ExitOK
}

func parseTunnelArgs(args []string) (tunnelArgs, error) {
	sub := ""
	rest := args
	switch args[0] {
	case "start", "local", "remote", "dynamic", "tun":
		sub = args[0]
		rest = args[1:]
	}
	out := tunnelArgs{
		cliOpts: option.UnsetOptionLayer(),
		tunMode: engine.TUNModePointToPoint,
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
			out.common.ShowHelp = true
			return out, nil
		}
		if !strings.HasPrefix(tok, "-") || tok == "-" {
			pos = append(pos, cur.Next())
			continue
		}
		if err := parseTunnelFlag(cur, &out); err != nil {
			return tunnelArgs{}, err
		}
		if out.common.ShowHelp {
			return out, nil
		}
	}
	return finalizeTunnelArgs(sub, pos, out)
}

func parseTunnelFlag(cur *clikit.FlagCursor, out *tunnelArgs) error {
	if strings.HasPrefix(cur.Peek(), "--") {
		if consumed, err := clikit.TryConsumeCommonLongFlag(cur, &out.common); err != nil || consumed {
			return err
		}
		tok := cur.Next()
		name, inlineVal, hasEq := clikit.SplitLongFlag(tok)
		if name == "tun-mode" {
			return parseTUNModeLongFlag(cur, name, inlineVal, hasEq, &out.tunMode)
		}
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", tok))
	}
	tok := cur.Next()
	return parseTunnelShortCluster(cur, tok[1:], out)
}

func parseTunnelShortCluster(cur *clikit.FlagCursor, cluster string, out *tunnelArgs) error {
	for i := 0; i < len(cluster); i++ {
		ch := cluster[i]
		rest := cluster[i+1:]
		if out.diag.ApplyShortFlag(ch) {
			continue
		}
		if ok, consumedRest, err := clikit.ApplyCommonSSHShortOption(cur, ch, rest, &out.cliOpts, &out.common.ConfigFile); ok || err != nil {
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

func applyTunnelDedicatedShortFlag(cur *clikit.FlagCursor, ch byte, rest, cluster string, out *tunnelArgs) (done bool, err error) {
	switch ch {
	case 'h':
		if rest != "" {
			return true, i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownShortFlag, i18n.BoundStr("flag", cluster))
		}
		out.common.ShowHelp = true
		return true, nil
	case 'L', 'R', 'D', 'w':
		val, err := cur.ConsumeShortArg(ch, rest)
		if err != nil {
			return true, err
		}
		return true, applyShortForwardFlag(ch, val, &out.forwards, &out.rawTUNs)
	default:
		r, _ := utf8.DecodeRuneInString(string(ch))
		return true, i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownShortFlag, i18n.BoundStr("flag", string(r)))
	}
}

func appendParsedFwd(dir engine.ForwardDirection, val string, dst *[]engine.ForwardSpec) error {
	spec, err := clikit.ParseForwardFlagSpec(dir, val)
	if err != nil {
		return err
	}
	*dst = append(*dst, spec)
	return nil
}

func finalizeTunnelArgs(sub string, pos []string, out tunnelArgs) (tunnelArgs, error) {
	if err := applyTunnelSubcommandPositionals(sub, pos, &out); err != nil {
		return tunnelArgs{}, err
	}
	if err := appendParsedTUNSpecs(out.tunMode, out.rawTUNs, &out.forwards); err != nil {
		return tunnelArgs{}, err
	}
	if strings.TrimSpace(out.target) == "" {
		return tunnelArgs{}, i18n.EF(clikit.ErrUsage, i18n.KeyCLISSHMissingTarget)
	}
	if len(out.forwards) == 0 {
		return tunnelArgs{}, i18n.EF(clikit.ErrUsage, i18n.KeyCLITunnelRequiresForward)
	}
	if err := out.cliOpts.Validate(); err != nil {
		return tunnelArgs{}, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidOptionLayer)
	}
	return out, nil
}

func applyTunnelSubcommandPositionals(sub string, pos []string, out *tunnelArgs) error {
	switch sub {
	case "", "start":
		if len(pos) != 1 {
			return i18n.EF(clikit.ErrUsage, i18n.KeyCLIArgCountExact, i18n.Str("cmd", strings.TrimSpace("tunnel "+sub)), i18n.Int("count", 1), i18n.Str("usage", "<target>"))
		}
		out.target = pos[0]
		return nil
	case "local", "remote":
		if len(pos) != 2 {
			return i18n.EF(clikit.ErrUsage, i18n.KeyCLIArgCountExact, i18n.Str("cmd", "tunnel "+sub), i18n.Int("count", 2), i18n.Str("usage", "<target> <bind:target>"))
		}
		out.target = pos[0]
		dir := engine.ForwardLocal
		if sub == "remote" {
			dir = engine.ForwardRemote
		}
		return appendParsedFwd(dir, pos[1], &out.forwards)
	case "dynamic":
		if len(pos) != 2 {
			return i18n.EF(clikit.ErrUsage, i18n.KeyCLIArgCountExact, i18n.Str("cmd", "tunnel dynamic"), i18n.Int("count", 2), i18n.Str("usage", "<target> <[bind:]port>"))
		}
		out.target = pos[0]
		return appendParsedFwd(engine.ForwardDynamic, pos[1], &out.forwards)
	case "tun":
		if len(pos) != 2 {
			return i18n.EF(clikit.ErrUsage, i18n.KeyCLIArgCountExact, i18n.Str("cmd", "tunnel tun"), i18n.Int("count", 2), i18n.Str("usage", "<target> <local[:remote]>"))
		}
		out.target = pos[0]
		out.rawTUNs = append(out.rawTUNs, pos[1])
		return nil
	default:
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownSubcommand, i18n.Str("cmd", "tunnel"), i18n.BoundStr("sub", sub))
	}
}
