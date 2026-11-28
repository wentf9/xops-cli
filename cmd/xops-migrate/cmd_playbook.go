package main

import (
	"context"
	"errors"
	"io"
	"maps"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/internal/host/store"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/migrate/apply"
	"github.com/wentf9/xops-cli/internal/migrate/legacyschema"
	"github.com/wentf9/xops-cli/internal/migrate/transform"
	"github.com/wentf9/xops-cli/internal/migrate/wizard"
)

type playbookConfigContext struct {
	hostToNodeIDs map[string][]string
	nodeIDRemaps  map[string]string
	tagRemaps     map[string]string
}

// runPlaybook 执行 `xops-migrate playbook`：经 ScopedRootFS 只读解析旧版 Playbook YAML，
// 可选读取旧版或 v2 配置以展开 targets.hosts，运行静态防损与向导决策，按需原子写出 v2 YAML 并复验。
func (rt *cliRuntime) runPlaybook(ctx context.Context, args []string) int {
	flags, err := parsePlaybookCmdFlags(args)
	if err != nil {
		return rt.fail(exitUsage, rt.jsonOut, err)
	}
	if flags.showHelp {
		_, _ = io.WriteString(rt.stdout, rt.loc.T(i18n.KeyMigrateCLIHelpPlaybook))
		return exitOK
	}
	jsonOut := rt.effectiveJSON(flags.jsonOut, flags.jsonExplicit)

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

	_, isTTY, err := rt.buildInteraction()
	if err != nil {
		return rt.fail(exitGeneral, jsonOut, err)
	}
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
		if rErr := rt.renderPlaybookReport(rt.stdout, inDisplay, outPath, jsonOut, outcome.Plan); rErr != nil {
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
	if err := rt.renderPlaybookReport(rt.stdout, inDisplay, res.OutputPath, jsonOut, outcome.Plan); err != nil {
		return rt.fail(exitGeneral, false, err)
	}
	return exitOK
}

// finishPlaybookStdout 处理缺省 --output 与显式 -o -：
//   - --json 模式维持向 stdout 写出纯规范 JSON 报告（零磁盘文件）；
//   - 默认人类模式先执行与 apply.ApplyPlaybook 同源的编码与 v2 AST 回读校验，
//     再将 v2 Playbook YAML 写出至 stdout、人类摘要与告警路由至 stderr，严禁创建名为 "-" 的文件。
func (rt *cliRuntime) finishPlaybookStdout(
	inDisplay string,
	jsonOut bool,
	outcome wizard.PlaybookWizardOutcome,
) int {
	if jsonOut {
		if err := rt.renderPlaybookReport(rt.stdout, inDisplay, "-", true, outcome.Plan); err != nil {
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
	if err := rt.renderPlaybookReport(rt.stderr, inDisplay, "stdout", false, outcome.Plan); err != nil {
		return rt.fail(exitGeneral, false, err)
	}
	return exitOK
}

func (rt *cliRuntime) renderPlaybookReport(
	w io.Writer,
	source, dest string,
	jsonOut bool,
	plan transform.PlaybookMigrationPlan,
) error {
	if jsonOut {
		return wizard.RenderPlaybookReportJSON(w, plan)
	}
	return wizard.RenderPlaybookReportTextWithPaths(w, rt.loc, source, dest, plan)
}

// loadOptionalPlaybookConfigContext 从 --config 读取旧版 xops_config.yaml 或 v2 config.yaml，
// 提取 HostToNodeIDs / NodeIDRemaps / TagRemaps 供 targets.hosts 展开（零写盘）。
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
	positionalOnly := false
	for i := 0; i < len(args); i++ {
		skip, stop, err := parsePlaybookArgToken(args, i, &positionalOnly, &out)
		if err != nil {
			return out, err
		}
		if stop {
			return out, nil
		}
		i += skip
	}
	if strings.TrimSpace(out.inputPath) == "" {
		return out, i18n.EF(errCLIUsage, i18n.KeyMigrateCLIMissingInput, i18n.Str("cmd", "playbook"))
	}
	return out, nil
}

func parsePlaybookArgToken(args []string, idx int, positionalOnly *bool, out *playbookCmdFlags) (skip int, stop bool, err error) {
	tok := args[idx]
	if !*positionalOnly {
		if tok == "--" {
			*positionalOnly = true
			return 0, false, nil
		}
		if tok == "-h" || tok == "--help" {
			out.showHelp = true
			return 0, true, nil
		}
		if strings.HasPrefix(tok, "-") && tok != "-" {
			s, err := consumePlaybookFlag(args, idx, out)
			return s, false, err
		}
	}
	return 0, false, assignPlaybookPositional(out, tok)
}

func assignPlaybookPositional(out *playbookCmdFlags, arg string) error {
	if strings.TrimSpace(out.inputPath) != "" {
		return i18n.EF(errCLIUsage, i18n.KeyMigrateCLIUnknownFlag, i18n.BoundStr("flag", arg))
	}
	out.inputPath = arg
	return nil
}

func consumePlaybookFlag(args []string, idx int, out *playbookCmdFlags) (int, error) {
	tok := args[idx]
	switch tok {
	case "-i":
		val, skip, err := consumeRequiredFlagValue(args, idx, "-i", "", false)
		if err == nil {
			out.inputPath = val
		}
		return skip, err
	case "-o":
		val, skip, err := consumeRequiredFlagValue(args, idx, "-o", "", false)
		if err == nil {
			out.outputPath = val
		}
		return skip, err
	}
	if !strings.HasPrefix(tok, "--") {
		return 0, i18n.EF(errCLIUsage, i18n.KeyMigrateCLIUnknownFlag, i18n.BoundStr("flag", tok))
	}
	return consumePlaybookLongFlag(args, idx, out)
}

func consumePlaybookLongFlag(args []string, idx int, out *playbookCmdFlags) (int, error) {
	tok := args[idx]
	name, inlineVal, hasEq := splitLongFlag(tok)
	switch name {
	case "input":
		val, skip, err := consumeRequiredFlagValue(args, idx, "--input", inlineVal, hasEq)
		if err == nil {
			out.inputPath = val
		}
		return skip, err
	case "output":
		val, skip, err := consumeRequiredFlagValue(args, idx, "--output", inlineVal, hasEq)
		if err == nil {
			out.outputPath = val
		}
		return skip, err
	case "config", "source":
		val, skip, err := consumeRequiredFlagValue(args, idx, "--"+name, inlineVal, hasEq)
		if err == nil {
			out.configPath = val
		}
		return skip, err
	case "lang":
		_, skip, err := consumeRequiredFlagValue(args, idx, "--lang", inlineVal, hasEq)
		return skip, err
	case "json":
		v, err := parseBoolFlag("--json", inlineVal, hasEq)
		if err != nil {
			return 0, err
		}
		out.jsonOut = v
		out.jsonExplicit = true
		return 0, nil
	case "expand-vars", "allow-lossy":
		v, err := parseBoolFlag("--"+name, inlineVal, hasEq)
		if err == nil {
			out.expandVars = v
		}
		return 0, err
	case "overwrite":
		v, err := parseBoolFlag("--overwrite", inlineVal, hasEq)
		if err == nil {
			out.overwrite = v
		}
		return 0, err
	case "non-interactive":
		v, err := parseBoolFlag("--non-interactive", inlineVal, hasEq)
		if err == nil {
			out.nonInteractive = v
		}
		return 0, err
	default:
		return 0, i18n.EF(errCLIUsage, i18n.KeyMigrateCLIUnknownFlag, i18n.BoundStr("flag", tok))
	}
}
