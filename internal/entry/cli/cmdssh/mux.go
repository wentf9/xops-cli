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

type muxArgs struct {
	sub               string
	common            clikit.CommonFlags
	diag              clikit.DiagnosticFlags
	cliOpts           option.OptionLayer
	target            string
	socketPath        string
	daemon            bool
	detachedHandshake string
	forwards          []engine.ForwardSpec
	rawTUNs           []string
	tunMode           engine.TUNMode
}

// RunMux 执行 `xops mux` 子命令族：start / check(status) / info(conninfo) / channels / forward / cancel / exit / stop / proxy / daemon。
func RunMux(ctx context.Context, rt *clikit.Runtime, args []string) int {
	d := rt.PrepareSubcommand("mux", args, MuxHelpText)
	if d.Handled {
		return d.ExitCode
	}
	rt, sub, rest := d.RT, d.Sub, d.Rest
	parsed, err := parseMuxArgs(sub, rest)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSON(clikit.HasJSONFlagForCommand("mux", rest)), err)
	}
	if parsed.common.ShowHelp {
		_, _ = io.WriteString(rt.Stdout, MuxHelpText(rt.Loc()))
		return clikit.ExitOK
	}
	jsonOut := rt.EffectiveJSON(parsed.common.JSON)
	if parsed.sub == "daemon" {
		return runMuxDaemon(ctx, rt, parsed, jsonOut)
	}
	if parsed.sub == "start" && parsed.daemon {
		return runMuxStartBackground(ctx, rt, parsed, jsonOut)
	}
	initOpts := rt.EffectiveInitOptions(parsed.common.ConfigFile, parsed.common.Policy)
	return rt.WithEngineDiagnostic(ctx, initOpts, parsed.diag, clikit.ExitSSHError, jsonOut, func(scopedRT *clikit.Runtime, runner clikit.SessionRunner) int {
		client, err := requireSSHClient(runner)
		if err != nil {
			return scopedRT.Fail(clikit.ExitSSHError, jsonOut, err)
		}
		return dispatchMuxAction(ctx, scopedRT, runner, client, parsed, jsonOut)
	})
}

func runMuxStartBackground(ctx context.Context, rt *clikit.Runtime, parsed muxArgs, jsonOut bool) int {
	if rt.Hooks.SpawnDetachedMux == nil {
		return runMuxDaemon(ctx, rt, parsed, jsonOut)
	}
	sockOpt, err := parseOptionalControlSocket(parsed.socketPath)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	initOpts := rt.EffectiveInitOptions(parsed.common.ConfigFile, parsed.common.Policy)
	initOpts.Quiet = parsed.diag.Quiet
	res, err := rt.Hooks.SpawnDetachedMux(ctx, clikit.DetachedMuxSpawnRequest{
		InitOptions:  initOpts,
		Locale:       rt.EffectiveLocale(),
		TargetSpec:   parsed.target,
		CLIOptions:   parsed.cliOpts,
		Forwards:     parsed.forwards,
		SocketPath:   sockOpt,
		NoCommand:    true,
		BatchMode:    parsed.cliOpts.BatchMode().OrElse(false),
		VerboseLevel: parsed.diag.Verbosity,
		Stdin:        rt.Stdin,
		Stdout:       rt.Stdout,
		Stderr:       rt.Stderr,
	})
	if err != nil {
		return rt.Fail(clikit.ExitSSHError, jsonOut, err)
	}
	return sshfmt.RenderDetachedMuxResult(rt, jsonOut, parsed.target, res)
}

func runMuxDaemon(ctx context.Context, rt *clikit.Runtime, parsed muxArgs, jsonOut bool) int {
	if rt.Hooks.RunMuxDaemon == nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, i18n.EF(clikit.ErrNotConfigured, i18n.KeyCLIHookNotConfigured, i18n.Str("hook", "RunMuxDaemon")))
	}
	sockOpt, err := parseOptionalControlSocket(parsed.socketPath)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	initOpts := rt.EffectiveInitOptions(parsed.common.ConfigFile, parsed.common.Policy)
	initOpts.Quiet = parsed.diag.Quiet
	req := clikit.MuxDaemonStartRequest{
		InitOptions:             initOpts,
		Locale:                  rt.EffectiveLocale(),
		TargetSpec:              parsed.target,
		CLIOptions:              parsed.cliOpts,
		Forwards:                parsed.forwards,
		SocketPath:              sockOpt,
		DetachedHandshakeSocket: parsed.detachedHandshake,
		NoCommand:               true,
		Stdin:                   rt.Stdin,
		Stdout:                  rt.Stdout,
		Stderr:                  rt.Stderr,
	}
	if err := rt.Hooks.RunMuxDaemon(ctx, req); err != nil {
		return rt.Fail(clikit.ExitSSHError, jsonOut, err)
	}
	return clikit.ExitOK
}

func dispatchMuxAction(ctx context.Context, rt *clikit.Runtime, runner clikit.SessionRunner, client clikit.SSHClient, parsed muxArgs, jsonOut bool) int {
	rc := engine.RemoteCall{
		TargetInput: engine.TargetInput{
			TargetSpec:          parsed.target,
			CLIOptions:          parsed.cliOpts,
			AllowDNSResolve:     true,
			AllowFullAdHocTier4: true,
		},
	}
	if parsed.sub == "start" {
		return runMuxStartForeground(ctx, rt, client, rc, parsed, jsonOut)
	}
	sockOpt, err := parseOptionalControlSocket(parsed.socketPath)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	act, err := muxSubcommandToAction(parsed.sub)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	req := engine.MuxControlRequest{RemoteCall: rc, SocketPath: sockOpt, Action: act}
	return dispatchMuxControlRequest(ctx, rt, runner, client, req, parsed.forwards, parsed.cliOpts, parsed.sub, jsonOut)
}

func runMuxStartForeground(ctx context.Context, rt *clikit.Runtime, client clikit.SSHClient, rc engine.RemoteCall, parsed muxArgs, jsonOut bool) (exitCode int) {
	cm, err := client.StartControlMaster(ctx, engine.ControlMasterRequest{RemoteCall: rc})
	if err != nil {
		return rt.Fail(clikit.ExitSSHError, jsonOut, err)
	}
	defer func() { sshfmt.ReportCleanupError(rt, stopControlMaster(ctx, client, cm), &exitCode) }()
	infos, err := startForwards(ctx, client, rc, parsed.forwards)
	if err != nil {
		return rt.Fail(clikit.ExitSSHError, jsonOut, err)
	}
	defer func() { sshfmt.ReportCleanupError(rt, stopForwards(ctx, client, infos), &exitCode) }()
	sshfmt.AnnounceActiveSession(rt, jsonOut, parsed.target, infos, &cm)
	if err := waitForwards(ctx, infos, &cm); err != nil {
		return sshfmt.FailAfterAnnounce(rt, jsonOut, err)
	}
	return clikit.ExitOK
}

func muxSubcommandToAction(sub string) (engine.MuxControlAction, error) {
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

func parseMuxArgs(sub string, args []string) (muxArgs, error) {
	out := muxArgs{
		sub:     sub,
		cliOpts: option.UnsetOptionLayer(),
		tunMode: engine.TUNModePointToPoint,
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
			out.common.ShowHelp = true
			return out, nil
		}
		if !strings.HasPrefix(tok, "-") || tok == "-" {
			pos = append(pos, cur.Next())
			continue
		}
		if err := parseMuxFlag(cur, &out); err != nil {
			return muxArgs{}, err
		}
		if out.common.ShowHelp {
			return out, nil
		}
	}
	return finalizeMuxArgs(pos, out)
}

func parseMuxFlag(cur *clikit.FlagCursor, out *muxArgs) error {
	if strings.HasPrefix(cur.Peek(), "--") {
		return parseMuxLongFlag(cur, out)
	}
	tok := cur.Next()
	return parseMuxShortCluster(cur, tok[1:], out)
}

func parseMuxLongFlag(cur *clikit.FlagCursor, out *muxArgs) error {
	if consumed, err := clikit.TryConsumeCommonLongFlag(cur, &out.common); err != nil || consumed {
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
		out.socketPath = raw
		return clikit.ApplyOptionKV(&out.cliOpts, "ControlPath", raw, "--socket")
	case "daemon":
		v, err := clikit.ParseOptionalBool(name, inlineVal, hasEq)
		out.daemon = v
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
		out.detachedHandshake = trimmed
		return nil
	case "tun-mode":
		return parseTUNModeLongFlag(cur, name, inlineVal, hasEq, &out.tunMode)
	default:
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", tok))
	}
}

func parseMuxShortCluster(cur *clikit.FlagCursor, cluster string, out *muxArgs) error {
	for i := 0; i < len(cluster); i++ {
		ch := cluster[i]
		if out.diag.ApplyShortFlag(ch) {
			continue
		}
		if ok, consumedRest, err := clikit.ApplyCommonSSHShortOption(cur, ch, cluster[i+1:], &out.cliOpts, &out.common.ConfigFile); ok || err != nil {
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

func applyMuxDedicatedShortFlag(cur *clikit.FlagCursor, ch byte, rest string, out *muxArgs) (done bool, err error) {
	switch ch {
	case 'h':
		out.common.ShowHelp = true
		return true, nil
	case 'f':
		out.daemon = true
		return false, nil
	case 'S':
		val, err := cur.ConsumeShortArg('S', rest)
		if err != nil {
			return true, err
		}
		out.socketPath = val
		return true, clikit.ApplyOptionKV(&out.cliOpts, "ControlPath", val, "-S")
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

func finalizeMuxArgs(pos []string, out muxArgs) (muxArgs, error) {
	if !isKnownMuxSubcommand(out.sub) {
		return muxArgs{}, i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownSubcommand, i18n.Str("cmd", "mux"), i18n.BoundStr("sub", out.sub))
	}
	if out.detachedHandshake != "" && out.sub != "daemon" {
		return muxArgs{}, i18n.EF(clikit.ErrUsage, i18n.KeyCLIMuxDetachedHandshakeConflict)
	}
	if err := appendParsedTUNSpecs(out.tunMode, out.rawTUNs, &out.forwards); err != nil {
		return muxArgs{}, err
	}
	if err := assignMuxTarget(pos, &out); err != nil {
		return muxArgs{}, err
	}
	if (out.sub == "start" || out.sub == "daemon") && out.detachedHandshake == "" && !out.cliOpts.Control().Master().IsSet() {
		if err := clikit.ApplyOptionKV(&out.cliOpts, "ControlMaster", "yes", "mux "+out.sub); err != nil {
			return muxArgs{}, err
		}
	}
	if err := out.cliOpts.Validate(); err != nil {
		return muxArgs{}, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidOptionLayer)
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

func assignMuxTarget(pos []string, out *muxArgs) error {
	if out.sub == "daemon" && out.detachedHandshake != "" {
		if len(pos) > 1 {
			return i18n.EF(clikit.ErrUsage, i18n.KeyCLIArgCountExact, i18n.BoundStr("cmd", "mux daemon"), i18n.Int("count", 0), i18n.Str("usage", "--detached-handshake <sock>"))
		}
		if len(pos) == 1 {
			out.target = strings.TrimSpace(pos[0])
		}
		return nil
	}
	if len(pos) != 1 || strings.TrimSpace(pos[0]) == "" {
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIArgCountExact, i18n.BoundStr("cmd", "mux "+out.sub), i18n.Int("count", 1), i18n.Str("usage", "<target>"))
	}
	out.target = strings.TrimSpace(pos[0])
	return nil
}
