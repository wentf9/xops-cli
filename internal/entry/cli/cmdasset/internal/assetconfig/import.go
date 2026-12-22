package assetconfig

import (
	"bytes"
	"context"
	"errors"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/cliflag"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetfmt"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const (
	maxConfigImportBytes       int64 = 16 << 20
	maxConfigImportProfiles          = 8
	configImportFormatDetectSz int64 = 64 << 10
)

type importArgs struct {
	common               clikit.CommonFlags
	format               string
	filePath             string
	explicitFile         bool
	explicitStdin        bool
	sourceName           string
	syncSource           string
	symlinkPolicy        pathalg.SymlinkPolicy
	expRevRaw            string
	followIncludes       bool
	syncMode             bool
	prune                bool
	planOnly             bool
	dryRun               bool
	ignoreUnknownColumns bool
	enrollPasswords      bool
	targetStore          string
	targetStoreSet       bool
	columnMap            map[string]string
	columnMapSeen        map[string]bool
	defaultProfiles      []inventory.ProfileID
	defaultProfileSeen   map[inventory.ProfileID]bool
	defaultIdentity      algebraic.Option[inventory.IdentityID]
	defaultAuthKind      string
	defaultUser          algebraic.Option[option.Username]
	sheet                string
}

func RunFormats(rt *clikit.Runtime, args []string, helpFn func(*i18n.Localizer) string) int {
	spec := assetfmt.ConfigLeafSpec("formats")
	var common clikit.CommonFlags
	_, err := assetfmt.ParseSpecFlags(spec, args, false, &common, nil)
	lr := assetfmt.FinishLeafParse(rt, spec, args, common, err, helpFn)
	if lr.Handled {
		return lr.ExitCode
	}
	return assetfmt.RenderImportFormats(lr.RT, builtinImportFormats(), lr.JSONOut)
}

func builtinImportFormats() []string {
	return []string{"csv", "openssh", "xlsx"}
}

type configImportClient interface {
	PlanImport(ctx context.Context, req engine.ImportRequest) (engine.ImportPreview, error)
	ApplyImport(ctx context.Context, req engine.ImportRequest) (engine.ImportResult, error)
}

var _ configImportClient = (*engine.InventoryFacade)(nil)

func RunImport(ctx context.Context, rt *clikit.Runtime, args []string, helpFn func(*i18n.Localizer) string) int {
	spec := assetfmt.ConfigLeafSpec("import")
	parsed, err := parseImportArgs(spec, args)
	lr := assetfmt.FinishLeafParse(rt, spec, args, parsed.common, err, helpFn)
	if lr.Handled {
		return lr.ExitCode
	}
	rt, jsonOut := lr.RT, lr.JSONOut
	if parsed.enrollPasswords && rt.EffectiveInitOptionsFromCommon(parsed.common).PolicyProfile == engine.PolicyProfileStrictAgent {
		return rt.Fail(clikit.ExitSSHError, jsonOut, engine.ErrAuthorizationDenied)
	}
	req, cleanup, err := buildConfigImportRequest(ctx, rt, parsed)
	if cleanup != nil {
		defer cleanup()
	}
	if err != nil {
		code := clikit.ExitGeneral
		if errors.Is(err, clikit.ErrUsage) {
			code = clikit.ExitUsage
		}
		return rt.Fail(code, jsonOut, err)
	}
	if parsed.enrollPasswords {
		return runConfigImportEnroll(ctx, rt, parsed, req, jsonOut)
	}
	initOpts := rt.EffectiveInitOptionsFromCommon(parsed.common)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(clients clikit.EngineClients) int {
		client, err := clikit.RequireCap[configImportClient](clients.Inventory, "ConfigImportClient")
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
		return assetfmt.RenderImportApply(rt, res, parsed.syncMode, parsed.dryRun, jsonOut)
	})
}

func buildConfigImportRequest(ctx context.Context, rt *clikit.Runtime, parsed importArgs) (req engine.ImportRequest, cleanup func(), err error) {
	expRev, err := assetfmt.ParseOptionalRevision(parsed.expRevRaw)
	if err != nil {
		return engine.ImportRequest{}, nil, err
	}
	mode := resolveImportSyncMode(parsed)
	req = engine.ImportRequest{
		FollowIncludes:       parsed.followIncludes,
		SyncMode:             mode,
		ExpectedRevision:     expRev,
		DryRun:               parsed.dryRun,
		IgnoreUnknownColumns: parsed.ignoreUnknownColumns,
		ColumnMap:            parsed.columnMap,
		DefaultProfiles:      parsed.defaultProfiles,
		DefaultIdentity:      parsed.defaultIdentity,
		DefaultAuthKind:      parsed.defaultAuthKind,
		DefaultUser:          parsed.defaultUser,
		Sheet:                parsed.sheet,
	}
	if isImportStdinArgs(parsed) {
		raw, inferredName, rErr := rt.ReadLocalInput(ctx, "-", pathalg.SymlinkReject, maxConfigImportBytes)
		if rErr != nil {
			return engine.ImportRequest{}, nil, rErr
		}
		rawCleanup := func() { clear(raw) }
		defer func() {
			if err != nil {
				rawCleanup()
			}
		}()
		if parsed.format == "" {
			if assetfmt.IsOLE2Content(raw) {
				return engine.ImportRequest{}, nil, i18n.EF(clikit.ErrUsage, i18n.KeyCLIConfigImportXLSUnsupported)
			}
			parsed.format = assetfmt.DetectImportFormatFromContent(raw)
		}
		if parsed.format == "" {
			return engine.ImportRequest{}, nil, i18n.EF(clikit.ErrUsage, i18n.KeyCLIConfigImportFormatUndetected)
		}
		syncScopeOpt, sErr := resolveImportSyncScope(parsed)
		if sErr != nil {
			return engine.ImportRequest{}, nil, sErr
		}
		req.Format = parsed.format
		req.SyncScope = syncScopeOpt
		req.SourceName = pickNonEmpty(strings.TrimSpace(parsed.sourceName), inferredName)
		req.Reader = bytes.NewReader(raw)
		return req, rawCleanup, nil
	}
	fp, fErr := resolveImportFilePath(rt, parsed.filePath)
	if fErr != nil {
		return engine.ImportRequest{}, nil, fErr
	}
	if parsed.format == "" {
		detected, dErr := detectImportFormatForFile(ctx, rt, fp, parsed.symlinkPolicy)
		if dErr != nil {
			return engine.ImportRequest{}, nil, dErr
		}
		parsed.format = detected
	}
	syncScopeOpt, sErr := resolveImportSyncScope(parsed)
	if sErr != nil {
		return engine.ImportRequest{}, nil, sErr
	}
	req.Format = parsed.format
	req.SyncScope = syncScopeOpt
	req.FilePath = algebraic.Some(fp)
	req.SymlinkPolicy = parsed.symlinkPolicy
	req.SourceName = pickNonEmpty(strings.TrimSpace(parsed.sourceName), fp.String())
	return req, nil, nil
}

func detectImportFormatForFile(ctx context.Context, rt *clikit.Runtime, fp pathalg.LocalSourcePath, symPol pathalg.SymlinkPolicy) (string, error) {
	if strings.HasSuffix(strings.ToLower(fp.String()), ".xls") {
		return "", i18n.EF(clikit.ErrUsage, i18n.KeyCLIConfigImportXLSUnsupported)
	}
	if fmtName := assetfmt.DetectImportFormatFromPath(fp.String()); fmtName != "" {
		return fmtName, nil
	}
	if rt != nil && rt.Hooks.ReadOperatorFile != nil {
		sample, err := rt.Hooks.ReadOperatorFile(ctx, fp, symPol, configImportFormatDetectSz)
		if err != nil {
			return "", err
		}
		if assetfmt.IsOLE2Content(sample) {
			return "", i18n.EF(clikit.ErrUsage, i18n.KeyCLIConfigImportXLSUnsupported)
		}
		if fmtName := assetfmt.DetectImportFormatFromContent(sample); fmtName != "" {
			return fmtName, nil
		}
	}
	return "", i18n.EF(clikit.ErrUsage, i18n.KeyCLIConfigImportFormatUndetected)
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

func parseImportArgs(spec cliflag.CommandSpec, args []string) (importArgs, error) {
	out := importArgs{symlinkPolicy: pathalg.SymlinkReject}
	pos, err := assetfmt.ParseSpecFlags(spec, args, true, &out.common, func(occ cliflag.Occurrence) error {
		return applyImportOccurrence(occ, &out)
	})
	if err != nil || out.common.ShowHelp {
		return out, err
	}
	if err := assignImportPositional(pos, &out); err != nil {
		return importArgs{}, err
	}
	if err := validateImportArgs(out); err != nil {
		return importArgs{}, err
	}
	return out, nil
}

func assignImportPositional(pos []string, out *importArgs) error {
	if len(pos) == 0 {
		return nil
	}
	if out.explicitFile {
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnexpectedArg, i18n.BoundStr("arg", pos[0]))
	}
	if len(pos) > 1 {
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnexpectedArg, i18n.BoundStr("arg", pos[1]))
	}
	if strings.TrimSpace(pos[0]) == "" {
		return i18n.EF(
			clikit.ErrUsage, i18n.KeyCLIInvalidField,
			i18n.Msg("field", i18n.NewMessage(i18n.KeyCLIFieldLocalFilePath)),
			i18n.BoundStr("value", pos[0]),
		)
	}
	out.filePath = pos[0]
	return nil
}

func validateImportArgs(out importArgs) error {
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
	if out.defaultIdentity.IsSome() && out.defaultAuthKind != "" {
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIMutuallyExclusiveFlags, i18n.Str("flag_a", "--identity"), i18n.Str("flag_b", "--auth-kind"))
	}
	return validateImportEnrollArgs(out)
}

func applyImportOccurrence(occ cliflag.Occurrence, out *importArgs) error {
	switch occ.ID {
	case "plan":
		out.planOnly = occ.BoolVal
	case "dry-run":
		out.dryRun = occ.BoolVal
	case "follow-includes":
		out.followIncludes = occ.BoolVal
	case "sync":
		out.syncMode = occ.BoolVal
	case "prune":
		out.prune = occ.BoolVal
	case "stdin":
		out.explicitStdin = occ.BoolVal
	case "ignore-unknown-columns":
		out.ignoreUnknownColumns = occ.BoolVal
	case "enroll-passwords":
		out.enrollPasswords = occ.BoolVal
	case "store":
		out.targetStore = occ.Value
		out.targetStoreSet = true
	case "column-map":
		return applyImportColumnMap(occ.Value, out)
	case "profile":
		return applyImportProfiles(occ.Value, out)
	case "identity":
		id, err := inventory.ParseIdentityID(strings.TrimSpace(occ.Value))
		if err != nil {
			return i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--identity"), i18n.BoundStr("value", occ.Value))
		}
		out.defaultIdentity = algebraic.Some(id)
	case "auth-kind":
		kind := strings.ToLower(strings.TrimSpace(occ.Value))
		if kind != "agent" && kind != "password_prompt" && kind != "private_key" {
			return i18n.EF(clikit.ErrUsage, i18n.KeyCLIInvalidFlagValueEnum,
				i18n.Str("flag", "--auth-kind"), i18n.Str("allowed", "agent|password_prompt|private_key"), i18n.BoundStr("value", occ.Value))
		}
		out.defaultAuthKind = kind
	case "default-user":
		u, err := option.ParseUsername(strings.TrimSpace(occ.Value))
		if err != nil {
			return i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--default-user"), i18n.BoundStr("value", occ.Value))
		}
		out.defaultUser = algebraic.Some(u)
	case "sheet":
		s := strings.TrimSpace(occ.Value)
		if s == "" {
			return i18n.EF(clikit.ErrUsage, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--sheet"), i18n.BoundStr("value", occ.Value))
		}
		out.sheet = s
	case "format":
		out.format = strings.ToLower(strings.TrimSpace(occ.Value))
	case "file":
		out.filePath = occ.Value
		out.explicitFile = true
	case "source-name":
		out.sourceName = occ.Value
	case "sync-source":
		out.syncSource = occ.Value
	case "expected-revision":
		out.expRevRaw = occ.Value
	case "symlink-policy":
		p, err := pathalg.ParseSymlinkPolicy(occ.Value)
		if err != nil || !p.AllowsOperatorRead() {
			return i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--symlink-policy"), i18n.BoundStr("value", occ.Value))
		}
		out.symlinkPolicy = p
	default:
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", clikit.OccFlagLabel(occ)))
	}
	return nil
}

func applyImportColumnMap(raw string, out *importArgs) error {
	src, dst, err := clikit.ParseKeyValue("--column-map", raw)
	if err != nil {
		return err
	}
	ts, td := strings.TrimSpace(src), strings.TrimSpace(dst)
	normSrc := strings.ToLower(ts)
	if ts == "" || td == "" || out.columnMapSeen[normSrc] {
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIInvalidKeyValue, i18n.BoundStr("flag", "--column-map"), i18n.BoundStr("value", raw))
	}
	if out.columnMap == nil {
		out.columnMap = make(map[string]string)
		out.columnMapSeen = make(map[string]bool)
	}
	out.columnMap[ts] = td
	out.columnMapSeen[normSrc] = true
	return nil
}

func applyImportProfiles(raw string, out *importArgs) error {
	parts := strings.Split(raw, ",")
	added := 0
	for _, part := range parts {
		trimmed := strings.TrimSpace(part)
		if trimmed == "" {
			continue
		}
		pid, err := inventory.ParseProfileID(trimmed)
		if err != nil {
			return i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--profile"), i18n.BoundStr("value", trimmed))
		}
		if out.defaultProfileSeen == nil {
			out.defaultProfileSeen = make(map[inventory.ProfileID]bool)
		}
		if out.defaultProfileSeen[pid] {
			added++
			continue
		}
		if len(out.defaultProfiles) >= maxConfigImportProfiles {
			return i18n.EF(clikit.ErrUsage, i18n.KeyHostStoreTableTooManyProfiles, i18n.Int("max", maxConfigImportProfiles))
		}
		out.defaultProfileSeen[pid] = true
		out.defaultProfiles = append(out.defaultProfiles, pid)
		added++
	}
	if added == 0 {
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--profile"), i18n.BoundStr("value", raw))
	}
	return nil
}
