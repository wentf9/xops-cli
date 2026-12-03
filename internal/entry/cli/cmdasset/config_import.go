package cmdasset

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetfmt"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const maxConfigImportBytes int64 = 16 << 20

type importArgs struct {
	common         clikit.CommonFlags
	format         string
	filePath       string
	explicitFile   bool
	explicitStdin  bool
	sourceName     string
	syncSource     string
	symlinkPolicy  pathalg.SymlinkPolicy
	expRevRaw      string
	followIncludes bool
	syncMode       bool
	prune          bool
	planOnly       bool
	dryRun         bool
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
	initOpts := rt.EffectiveInitOptionsFromCommon(common)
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
	req, err := buildConfigImportRequest(ctx, rt, parsed)
	if err != nil {
		code := clikit.ExitGeneral
		if errors.Is(err, clikit.ErrUsage) {
			code = clikit.ExitUsage
		}
		return rt.Fail(code, jsonOut, err)
	}
	initOpts := rt.EffectiveInitOptionsFromCommon(parsed.common)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(runner clikit.SessionRunner) int {
		client, err := assetfmt.RequireInventoryClient(runner)
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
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
		return assetfmt.RenderImportApply(rt, res, parsed.syncMode, jsonOut)
	})
}

func buildConfigImportRequest(ctx context.Context, rt *clikit.Runtime, parsed importArgs) (engine.ImportRequest, error) {
	expRev, err := assetfmt.ParseOptionalRevision(parsed.expRevRaw)
	if err != nil {
		return engine.ImportRequest{}, err
	}
	mode := resolveImportSyncMode(parsed)
	syncScopeOpt, err := resolveImportSyncScope(parsed)
	if err != nil {
		return engine.ImportRequest{}, err
	}
	req := engine.ImportRequest{
		Format:           parsed.format,
		FollowIncludes:   parsed.followIncludes,
		SyncMode:         mode,
		SyncScope:        syncScopeOpt,
		ExpectedRevision: expRev,
		DryRun:           parsed.dryRun,
	}
	if isImportStdinArgs(parsed) {
		raw, inferredName, rErr := rt.ReadLocalInput(ctx, "-", pathalg.SymlinkReject, maxConfigImportBytes)
		if rErr != nil {
			return engine.ImportRequest{}, rErr
		}
		req.SourceName = pickNonEmpty(strings.TrimSpace(parsed.sourceName), inferredName)
		req.Reader = bytes.NewReader(raw)
		// --stdin 路径保持 req.SymlinkPolicy 为零值 pathalg.SymlinkReject，满足 Core Reader 互斥守卫（R-B9）。
		return req, nil
	}
	fp, fErr := resolveImportFilePath(rt, parsed.filePath)
	if fErr != nil {
		return engine.ImportRequest{}, fErr
	}
	req.FilePath = algebraic.Some(fp)
	req.SymlinkPolicy = parsed.symlinkPolicy
	req.SourceName = pickNonEmpty(strings.TrimSpace(parsed.sourceName), fp.String())
	return req, nil
}

func resolveImportSyncMode(parsed importArgs) inventory.ImportSyncMode {
	if !parsed.syncMode {
		return inventory.ImportSyncAddOnly
	}
	if parsed.prune {
		return inventory.ImportSyncPrune
	}
	return inventory.ImportSyncUpsert
}

func resolveImportSyncScope(parsed importArgs) (algebraic.Option[inventory.SyncScope], error) {
	key := strings.TrimSpace(parsed.syncSource)
	if key == "" && parsed.syncMode && isImportStdinArgs(parsed) {
		key = strings.TrimSpace(parsed.sourceName)
	}
	if key == "" {
		return algebraic.None[inventory.SyncScope](), nil
	}
	sc, err := inventory.NewSyncScope(parsed.format, key)
	if err != nil {
		return algebraic.None[inventory.SyncScope](), i18n.WrapS(
			clikit.ErrUsage, err, i18n.KeyCLIInvalidField,
			i18n.Msg("field", i18n.NewMessage(i18n.KeyCLIFieldSyncSource)),
			i18n.BoundStr("value", key),
		)
	}
	return algebraic.Some(sc), nil
}

func resolveImportFilePath(rt *clikit.Runtime, raw string) (fp pathalg.LocalSourcePath, err error) {
	trimmed := strings.TrimSpace(raw)
	expanded, err := expandImportTildePath(rt, raw, trimmed)
	if err != nil {
		return fp, err
	}
	fp, err = pathalg.ParseLocalSourcePath(expanded)
	if err != nil {
		return fp, i18n.WrapS(
			clikit.ErrUsage, err, i18n.KeyCLIInvalidField,
			i18n.Msg("field", i18n.NewMessage(i18n.KeyCLIFieldLocalFilePath)),
			i18n.BoundStr("value", raw),
		)
	}
	if !fp.IsAbs() && rt != nil && rt.Hooks.ResolveWorkDir != nil {
		if wd, wErr := rt.Hooks.ResolveWorkDir(); wErr == nil && wd.IsValid() {
			rel := strings.TrimPrefix(strings.ReplaceAll(fp.String(), `\`, "/"), "./")
			if absFP, aErr := pathalg.ParseLocalSourcePath(strings.TrimRight(wd.String(), "/\\") + "/" + rel); aErr == nil && absFP.IsValid() {
				return absFP, nil
			}
		}
	}
	return fp, nil
}

// expandImportTildePath 经组合根注入的 ResolveHomeDir 展开字面量 `~/` / `~\` 路径（零 os.UserHomeDir），
// 未注入或解析失败时严格失败关闭，绝不将 `~/` 误拼为 `<cwd>/~/...`。
func expandImportTildePath(rt *clikit.Runtime, raw, trimmed string) (string, error) {
	if trimmed != "~" && !strings.HasPrefix(trimmed, "~/") && !strings.HasPrefix(trimmed, `~\`) {
		return trimmed, nil
	}
	if rt == nil || rt.Hooks.ResolveHomeDir == nil {
		return "", i18n.EF(clikit.ErrNotConfigured, i18n.KeyCLIHookNotConfigured, i18n.Str("hook", "ResolveHomeDir"))
	}
	homeDir, err := rt.Hooks.ResolveHomeDir()
	if err != nil {
		return "", err
	}
	if !homeDir.IsValid() {
		return "", i18n.EF(
			clikit.ErrUsage, i18n.KeyCLIInvalidField,
			i18n.Msg("field", i18n.NewMessage(i18n.KeyCLIFieldLocalFilePath)),
			i18n.BoundStr("value", raw),
		)
	}
	if trimmed == "~" {
		return homeDir.String(), nil
	}
	return strings.TrimRight(homeDir.String(), `/\`) + "/" + trimmed[2:], nil
}

func isImportStdinArgs(parsed importArgs) bool {
	if parsed.explicitStdin {
		return true
	}
	trimmed := strings.TrimSpace(parsed.filePath)
	if parsed.explicitFile {
		return trimmed == "-"
	}
	return trimmed == "" || trimmed == "-"
}

func pickNonEmpty(primary, fallback string) string {
	if primary != "" {
		return primary
	}
	return fallback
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
	if err := validateImportArgs(out); err != nil {
		return importArgs{}, err
	}
	return out, nil
}

func validateImportArgs(out importArgs) error {
	if strings.TrimSpace(out.format) == "" {
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIMissingRequiredFlag, i18n.Str("cmd", "config import"), i18n.Str("flag", "--format"))
	}
	if out.explicitStdin && (out.explicitFile || strings.TrimSpace(out.filePath) != "") {
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIMutuallyExclusiveFlags, i18n.Str("flag_a", "--file"), i18n.Str("flag_b", "--stdin"))
	}
	if out.prune && !out.syncMode {
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIConfigImportPruneRequiresSync)
	}
	stdinMode := isImportStdinArgs(out)
	if out.followIncludes && stdinMode {
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIConfigImportFollowIncludesNeedsFile)
	}
	if out.syncMode && stdinMode && strings.TrimSpace(out.syncSource) == "" && strings.TrimSpace(out.sourceName) == "" {
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIConfigImportSyncSourceRequired)
	}
	return nil
}

func parseImportToken(cur *clikit.FlagCursor, tok string, out *importArgs) error {
	if strings.HasPrefix(tok, "--") {
		return parseImportLongFlag(cur, tok, out)
	}
	if strings.HasPrefix(tok, "-") && tok != "-" {
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownShortFlag, i18n.BoundStr("flag", strings.TrimPrefix(tok, "-")))
	}
	if out.filePath == "" && !out.explicitFile {
		out.filePath = tok
		return nil
	}
	return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnexpectedArg, i18n.BoundStr("arg", tok))
}

func parseImportLongFlag(cur *clikit.FlagCursor, rawTok string, out *importArgs) error {
	name, inlineVal, hasEq := clikit.SplitLongFlag(rawTok)
	if handled, err := applyImportBoolFlag(name, inlineVal, hasEq, out); handled || err != nil {
		return err
	}
	val, err := cur.ConsumeLongValue(name, inlineVal, hasEq)
	if err != nil {
		return err
	}
	return applyImportValueFlag(name, val, rawTok, out)
}

func applyImportBoolFlag(name, inlineVal string, hasEq bool, out *importArgs) (bool, error) {
	switch name {
	case "plan":
		v, err := clikit.ParseOptionalBool(name, inlineVal, hasEq)
		out.planOnly = v
		return true, err
	case "dry-run":
		v, err := clikit.ParseOptionalBool(name, inlineVal, hasEq)
		out.dryRun = v
		return true, err
	case "follow-includes":
		v, err := clikit.ParseOptionalBool(name, inlineVal, hasEq)
		out.followIncludes = v
		return true, err
	case "sync":
		v, err := clikit.ParseOptionalBool(name, inlineVal, hasEq)
		out.syncMode = v
		return true, err
	case "prune":
		v, err := clikit.ParseOptionalBool(name, inlineVal, hasEq)
		out.prune = v
		return true, err
	case "stdin":
		v, err := clikit.ParseOptionalBool(name, inlineVal, hasEq)
		if err == nil && v {
			out.explicitStdin = true
		}
		return true, err
	default:
		return false, nil
	}
}

func applyImportValueFlag(name, val, rawTok string, out *importArgs) error {
	switch name {
	case "format":
		out.format = strings.ToLower(strings.TrimSpace(val))
	case "file":
		out.filePath = val
		out.explicitFile = true
	case "source-name":
		out.sourceName = val
	case "sync-source":
		out.syncSource = val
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
