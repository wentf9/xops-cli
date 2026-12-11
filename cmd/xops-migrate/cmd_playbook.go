package main

import (
	"context"
	"errors"
	"io"
	"maps"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/internal/cliflag"
	"github.com/wentf9/xops-cli/internal/host/store"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/migrate/apply"
	"github.com/wentf9/xops-cli/internal/migrate/legacyschema"
	"github.com/wentf9/xops-cli/internal/migrate/transform"
	"github.com/wentf9/xops-cli/internal/migrate/wizard"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

type playbookConfigContext struct {
	hostToNodeIDs map[string][]string
	nodeIDRemaps  map[string]string
	tagRemaps     map[string]string
}

func (rt *cliRuntime) runPlaybook(ctx context.Context, args []string) int {
	flags, err := parsePlaybookCmdFlags(args)
	if err != nil {
		return rt.failSubParseError(preScanPlaybook, args, flags.common, err)
	}
	if flags.showHelp {
		return rt.writeSubcommandHelp(preScanPlaybook, args, i18n.KeyMigrateCLIHelpPlaybook)
	}
	rt = rt.withCommon(flags.common)
	jsonOut := rt.effectiveJSON(flags.common)

	workDir, err := rt.resolveWorkDir()
	if err != nil {
		return rt.fail(exitGeneral, jsonOut, err)
	}
	homeDir, _, err := rt.resolveHostDirs(workDir)
	if err != nil {
		return rt.fail(exitGeneral, jsonOut, err)
	}

	inDir, inFile, inDisplay, err := splitDisplayPath(flags.inputPath, workDir, homeDir, "--input")
	if err != nil {
		return rt.fail(exitUsage, jsonOut, err)
	}
	scopedFS := rt.scopedFS()
	raw, err := readScopedRegularFileBounded(ctx, scopedFS, inDir, inFile, apply.MaxPlaybookReadBytes, inDisplay)
	if err != nil {
		return rt.fail(exitGeneral, jsonOut, err)
	}
	legacyPB, err := legacyschema.DecodeLegacyPlaybookYAML(raw)
	if err != nil {
		return rt.fail(exitGeneral, jsonOut, err)
	}

	cfgCtx, err := rt.loadOptionalPlaybookConfigContext(ctx, flags.configPath, workDir, homeDir)
	if err != nil {
		return rt.fail(exitGeneral, jsonOut, err)
	}

	isTTY := rt.prompterStreamTTY()
	interactive := !flags.nonInteractive && isTTY && !jsonOut
	outcome, resolveErr := wizard.ResolvePlaybookPlan(ctx, wizard.PlaybookWizardRequest{
		Legacy: legacyPB,
		BaseOptions: transform.PlaybookTransformOptions{
			SourceName:         inDisplay,
			HostToNodeIDs:      cfgCtx.hostToNodeIDs,
			NodeIDRemaps:       cfgCtx.nodeIDRemaps,
			TagRemaps:          cfgCtx.tagRemaps,
			ExpandPlaybookVars: flags.expandVars,
		},
		Interactive: interactive,
		Prompter:    rt.buildPrompter(interactive),
		Out:         rt.stderr,
		Localizer:   rt.loc,
		JSONOutput:  jsonOut,
	})
	if resolveErr != nil {
		return rt.handlePlaybookResolveError(inDisplay, flags.outputPath, jsonOut, outcome, resolveErr)
	}
	return rt.finishPlaybookOutput(ctx, flags, workDir, homeDir, inDisplay, jsonOut, outcome)
}

func (rt *cliRuntime) handlePlaybookResolveError(
	inDisplay, outPath string,
	jsonOut bool,
	outcome wizard.PlaybookWizardOutcome,
	resolveErr error,
) int {
	if errors.Is(resolveErr, wizard.ErrNonInteractiveBlocked) && outcome.Plan.Report.HasBlocking() {
		if rErr := rt.renderPlaybookReport(rt.stdout, rt.stdoutStyle(jsonOut), inDisplay, outPath, jsonOut, outcome.Plan); rErr != nil {
			return rt.fail(exitGeneral, false, rErr)
		}
		return exitGeneral
	}
	return rt.fail(exitGeneral, jsonOut, resolveErr)
}

func (rt *cliRuntime) finishPlaybookOutput(
	ctx context.Context,
	flags playbookCmdFlags,
	workDir, homeDir pathalg.LocalDir,
	inDisplay string,
	jsonOut bool,
	outcome wizard.PlaybookWizardOutcome,
) int {
	outPath := strings.TrimSpace(flags.outputPath)
	if outPath == "" || outPath == "-" {
		return rt.finishPlaybookStdout(inDisplay, jsonOut, outcome)
	}
	outDir, outFile, _, err := splitDisplayPath(outPath, workDir, homeDir, "--output")
	if err != nil {
		return rt.fail(exitUsage, jsonOut, err)
	}
	res, err := apply.ApplyPlaybook(ctx, apply.PlaybookApplyRequest{
		Plan:       outcome.Plan,
		OutputDir:  outDir,
		OutputFile: outFile,
		ScopedFS:   rt.scopedFS(),
		Overwrite:  flags.overwrite,
	})
	if err != nil {
		return rt.fail(exitGeneral, jsonOut, err)
	}
	if err := rt.renderPlaybookReport(rt.stdout, rt.stdoutStyle(jsonOut), inDisplay, res.OutputPath, jsonOut, outcome.Plan); err != nil {
		return rt.fail(exitGeneral, false, err)
	}
	return exitOK
}

func (rt *cliRuntime) finishPlaybookStdout(
	inDisplay string,
	jsonOut bool,
	outcome wizard.PlaybookWizardOutcome,
) int {
	if jsonOut {
		if err := rt.renderPlaybookReport(rt.stdout, termstyle.Disabled(), inDisplay, "-", true, outcome.Plan); err != nil {
			return rt.fail(exitGeneral, false, err)
		}
		return exitOK
	}
	encoded, _, err := wizard.EncodeAndVerifyPlaybookYAML(outcome.Plan)
	if err != nil {
		return rt.fail(exitGeneral, false, i18n.WrapS(apply.ErrDryLoadFailed, err, i18n.KeyMigrateApplyDryLoadFailed))
	}
	if _, err := rt.stdout.Write(encoded); err != nil {
		return rt.fail(exitGeneral, false, err)
	}
	if err := rt.renderPlaybookReport(rt.stderr, rt.stderrStyle(false), inDisplay, "stdout", false, outcome.Plan); err != nil {
		return rt.fail(exitGeneral, false, err)
	}
	return exitOK
}

func (rt *cliRuntime) renderPlaybookReport(
	w io.Writer,
	st termstyle.Styler,
	source, dest string,
	jsonOut bool,
	plan transform.PlaybookMigrationPlan,
) error {
	if jsonOut {
		return wizard.RenderPlaybookReportJSON(w, plan)
	}
	return wizard.RenderPlaybookReportTextWithPathsStyled(w, rt.loc, st, source, dest, plan)
}

func (rt *cliRuntime) loadOptionalPlaybookConfigContext(
	ctx context.Context,
	rawConfigPath string,
	workDir, homeDir pathalg.LocalDir,
) (playbookConfigContext, error) {
	if strings.TrimSpace(rawConfigPath) == "" {
		return playbookConfigContext{}, nil
	}
	cfgDir, cfgFile, cfgDisplay, err := splitDisplayPath(rawConfigPath, workDir, homeDir, "--config")
	if err != nil {
		return playbookConfigContext{}, err
	}
	raw, err := readScopedRegularFileBounded(ctx, rt.scopedFS(), cfgDir, cfgFile, apply.MaxConfigReadBytes, cfgDisplay)
	if err != nil {
		return playbookConfigContext{}, err
	}
	legacyCfg, decErr := legacyschema.DecodeLegacyConfigYAML(raw)
	if decErr == nil {
		plan, tErr := transform.TransformConfig(ctx, legacyCfg, transform.ConfigTransformOptions{
			AllowLossy:         true,
			SourcePathResolver: buildSourcePathResolver(cfgDir, homeDir),
		})
		if tErr != nil {
			return playbookConfigContext{}, tErr
		}
		return playbookConfigContext{
			hostToNodeIDs: plan.HostToNodeIDs,
			nodeIDRemaps:  plan.NodeIDRemaps,
			tagRemaps:     plan.TagRemaps,
		}, nil
	}
	doc, _, v2Err := store.DecodeConfigDocumentYAML(raw)
	if v2Err == nil {
		return playbookConfigContext{
			hostToNodeIDs: buildV2HostToNodeIDs(doc),
		}, nil
	}
	return playbookConfigContext{}, decErr
}

func buildV2HostToNodeIDs(doc store.ConfigDocument) map[string][]string {
	out := make(map[string][]string)
	for _, nodeID := range slices.Sorted(maps.Keys(doc.Inventory.Nodes)) {
		indexV2NodeHostKeys(out, nodeID, doc.Inventory.Nodes[nodeID], doc.Inventory.Hosts)
	}
	for k, list := range out {
		slices.Sort(list)
		out[k] = slices.Compact(list)
	}
	return out
}

func indexV2NodeHostKeys(out map[string][]string, nodeID string, node store.NodeDTO, hosts map[string]store.HostDTO) {
	if node.Host == "" {
		return
	}
	out[node.Host] = append(out[node.Host], nodeID)
	host, ok := hosts[node.Host]
	if !ok {
		return
	}
	if host.Address != "" {
		out[host.Address] = append(out[host.Address], nodeID)
	}
	for _, alias := range host.Aliases {
		if alias != "" {
			out[alias] = append(out[alias], nodeID)
		}
	}
}

func parsePlaybookCmdFlags(args []string) (playbookCmdFlags, error) {
	var out playbookCmdFlags
	parsed, err := cliflag.Parse(migratePlaybookSpec(), args)
	if err != nil {
		return out, err
	}
	if parsed.ShowHelp {
		out.showHelp = true
		return out, nil
	}
	for _, occ := range parsed.Occurrences {
		if err := applyPlaybookOccurrence(occ, &out); err != nil {
			return out, err
		}
	}
	return out, finalizePlaybookPositionals(&out, parsed.Positionals)
}

func applyPlaybookOccurrence(occ cliflag.Occurrence, out *playbookCmdFlags) error {
	if handled, err := applyCommonOccurrence(occ, &out.common); handled || err != nil {
		return err
	}
	switch occ.ID {
	case "input":
		if err := requireNonBlankOccValue(occ); err != nil {
			return err
		}
		out.inputPath = occ.Value
		out.hasInputFlag = true
		return nil
	case "output":
		if err := requireNonBlankOccValue(occ); err != nil {
			return err
		}
		out.outputPath = occ.Value
		return nil
	case "config":
		if err := requireNonBlankOccValue(occ); err != nil {
			return err
		}
		out.configPath = occ.Value
		return nil
	case "expand-vars":
		out.expandVars = occ.BoolVal
		return nil
	case "overwrite":
		out.overwrite = occ.BoolVal
		return nil
	case "non-interactive":
		out.nonInteractive = occ.BoolVal
		return nil
	default:
		return i18n.EF(errCLIUsage, i18n.KeyMigrateCLIUnknownFlag, i18n.BoundStr("flag", migrateOccLabel(occ)))
	}
}

func finalizePlaybookPositionals(out *playbookCmdFlags, pos []string) error {
	if out.hasInputFlag && len(pos) > 0 {
		return i18n.EF(errCLIUsage, i18n.KeyCLIUnexpectedArg, i18n.BoundStr("arg", pos[0]))
	}
	if len(pos) > 1 {
		return i18n.EF(errCLIUsage, i18n.KeyCLIUnexpectedArg, i18n.BoundStr("arg", pos[1]))
	}
	if len(pos) == 1 {
		if strings.TrimSpace(pos[0]) == "" {
			return i18n.EF(errCLIUsage, i18n.KeyMigrateCLIMissingInput, i18n.Str("cmd", "playbook"))
		}
		out.inputPath = pos[0]
	}
	if strings.TrimSpace(out.inputPath) == "" {
		return i18n.EF(errCLIUsage, i18n.KeyMigrateCLIMissingInput, i18n.Str("cmd", "playbook"))
	}
	return nil
}
