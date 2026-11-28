package cmdasset

import (
	"bytes"
	"context"
	"io"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetfmt"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const maxConfigImportBytes int64 = 16 << 20

type importArgs struct {
	common        clikit.CommonFlags
	format        string
	filePath      string
	sourceName    string
	symlinkPolicy pathalg.SymlinkPolicy
	expRevRaw     string
	planOnly      bool
	dryRun        bool
}

// RunConfig 执行 `xops config` 命令族（`config import` 与 `config formats`，100% 零 v1 兼容代码）。
func RunConfig(ctx context.Context, rt *clikit.Runtime, args []string) int {
	d := rt.PrepareSubcommand("config", args, ConfigHelpText)
	if d.Handled {
		return d.ExitCode
	}
	rt, sub, rest := d.RT, d.Sub, d.Rest
	switch sub {
	case "import":
		return runConfigImport(ctx, rt, rest)
	case "formats":
		return runConfigFormats(ctx, rt, rest)
	default:
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSON(clikit.HasJSONFlagForCommand("config", rest)), i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownSubcommand, i18n.Str("cmd", "config"), i18n.BoundStr("sub", sub)))
	}
}

func runConfigFormats(ctx context.Context, rt *clikit.Runtime, args []string) int {
	common, err := assetfmt.ParseCommonOnly(args)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSON(clikit.HasJSONFlagForCommand("config", args)), err)
	}
	if common.ShowHelp {
		_, _ = io.WriteString(rt.Stdout, ConfigHelpText(rt.Loc()))
		return clikit.ExitOK
	}
	jsonOut := rt.EffectiveJSON(common.JSON)
	initOpts := rt.EffectiveInitOptions(common.ConfigFile, common.Policy)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(runner clikit.SessionRunner) int {
		client, err := assetfmt.RequireInventoryClient(runner)
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		return assetfmt.RenderImportFormats(rt, client.SupportedImportFormats(), jsonOut)
	})
}

func runConfigImport(ctx context.Context, rt *clikit.Runtime, args []string) int {
	parsed, err := parseImportArgs(args)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSON(clikit.HasJSONFlagForCommand("config", args)), err)
	}
	if parsed.common.ShowHelp {
		_, _ = io.WriteString(rt.Stdout, ConfigHelpText(rt.Loc()))
		return clikit.ExitOK
	}
	jsonOut := rt.EffectiveJSON(parsed.common.JSON)
	expRev, err := assetfmt.ParseOptionalRevision(parsed.expRevRaw)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	raw, inferredName, err := rt.ReadLocalInput(ctx, parsed.filePath, parsed.symlinkPolicy, maxConfigImportBytes)
	if err != nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, err)
	}
	sourceName := strings.TrimSpace(parsed.sourceName)
	if sourceName == "" {
		sourceName = inferredName
	}
	initOpts := rt.EffectiveInitOptions(parsed.common.ConfigFile, parsed.common.Policy)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(runner clikit.SessionRunner) int {
		client, err := assetfmt.RequireInventoryClient(runner)
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		req := engine.ImportRequest{
			Format:           parsed.format,
			SourceName:       sourceName,
			Reader:           bytes.NewReader(raw),
			ExpectedRevision: expRev,
			DryRun:           parsed.dryRun,
		}
		if parsed.planOnly {
			preview, err := client.PlanImport(ctx, req)
			if err != nil {
				return rt.Fail(clikit.ExitGeneral, jsonOut, err)
			}
			return assetfmt.RenderImportPlan(rt, preview, jsonOut)
		}
		res, err := client.ApplyImport(ctx, req)
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		return assetfmt.RenderImportApply(rt, res, jsonOut)
	})
}

func renderImportReportText(loc *i18n.Localizer, w io.Writer, labelKey domi18n.MessageID, rev engine.Revision, applied bool, rep inventory.ImportReport) {
	assetfmt.RenderImportReportText(loc, w, labelKey, rev, applied, rep)
}

func parseImportArgs(args []string) (importArgs, error) {
	out := importArgs{symlinkPolicy: pathalg.SymlinkReject}
	if err := assetfmt.ParseLongFlags(args, &out.common, func(cur *clikit.FlagCursor, tok string) error {
		return parseImportToken(cur, tok, &out)
	}); err != nil {
		return importArgs{}, err
	}
	if out.common.ShowHelp {
		return out, nil
	}
	if strings.TrimSpace(out.format) == "" {
		return importArgs{}, i18n.EF(clikit.ErrUsage, i18n.KeyCLIMissingRequiredFlag, i18n.Str("cmd", "config import"), i18n.Str("flag", "--format"))
	}
	return out, nil
}

func parseImportToken(cur *clikit.FlagCursor, tok string, out *importArgs) error {
	if strings.HasPrefix(tok, "-F") {
		val, err := cur.ConsumeShortArg('F', tok[2:])
		if err != nil {
			return err
		}
		return clikit.SetConfigFile(&out.common.ConfigFile, val)
	}
	if strings.HasPrefix(tok, "--") {
		return parseImportLongFlag(cur, tok, out)
	}
	if strings.HasPrefix(tok, "-") && tok != "-" {
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownShortFlag, i18n.BoundStr("flag", strings.TrimPrefix(tok, "-")))
	}
	if out.filePath == "" {
		out.filePath = tok
		return nil
	}
	return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnexpectedArg, i18n.BoundStr("arg", tok))
}

func parseImportLongFlag(cur *clikit.FlagCursor, rawTok string, out *importArgs) error {
	name, inlineVal, hasEq := clikit.SplitLongFlag(rawTok)
	switch name {
	case "plan":
		v, err := clikit.ParseOptionalBool(name, inlineVal, hasEq)
		out.planOnly = v
		return err
	case "dry-run":
		v, err := clikit.ParseOptionalBool(name, inlineVal, hasEq)
		out.dryRun = v
		return err
	case "stdin":
		v, err := clikit.ParseOptionalBool(name, inlineVal, hasEq)
		if err == nil && v {
			out.filePath = "-"
		}
		return err
	}
	val, err := cur.ConsumeLongValue(name, inlineVal, hasEq)
	if err != nil {
		return err
	}
	switch name {
	case "format":
		out.format = strings.ToLower(strings.TrimSpace(val))
	case "file":
		out.filePath = val
	case "source-name":
		out.sourceName = val
	case "expected-revision":
		out.expRevRaw = val
	case "symlink-policy":
		p, err := pathalg.ParseSymlinkPolicy(val)
		if err != nil {
			return i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--symlink-policy"), i18n.BoundStr("value", val))
		}
		out.symlinkPolicy = p
	default:
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", rawTok))
	}
	return nil
}
