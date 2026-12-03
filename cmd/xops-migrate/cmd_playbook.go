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
		return rt.failSubParseError(preScanPlaybook, args, flags.common, err)
	}
	if flags.showHelp {
		return rt.writeSubcommandHelp(preScanPlaybook, args, i18n.KeyMigrateCLIHelpPlaybook)
	}
	rt = rt.withCommonLocale(flags.common.locale)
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

// parsePlaybookCmdFlags 解析 `playbook` 标志与位置输入参数：
// 位置参数延迟至循环结束且非帮助态时按显式槽位校验，保证 `playbook a.yaml b.yaml -h` 短路帮助
// 且杜绝空/空白位置参数被后续参数静默覆盖（ADR-022 R-M16 / R-N8）。
func parsePlaybookCmdFlags(args []string) (playbookCmdFlags, error) {
	var out playbookCmdFlags
	var positionals []string
	for i := 0; i < len(args); i++ {
		tok := args[i]
		if tok == "--" {
			positionals = append(positionals, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(tok, "-") || tok == "-" {
			positionals = append(positionals, tok)
			continue
		}
		if tok == "-h" || tok == "--help" {
			out.showHelp = true
			return out, nil
		}
		skip, err := consumePlaybookFlag(args, i, &out)
		if err != nil {
			return out, err
		}
		i += skip
	}
	return out, finalizePlaybookPositionals(&out, positionals)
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

func consumePlaybookFlag(args []string, idx int, out *playbookCmdFlags) (int, error) {
	tok := args[idx]
	if strings.HasPrefix(tok, "--") {
		return consumePlaybookLongFlag(args, idx, out)
	}
	return consumePlaybookShortFlag(args, idx, tok, out)
}

// consumePlaybookShortFlag 解析 playbook 短选项：支持 `-i<path>`/`-o<path>` 紧贴值与分离值，
// 并禁止独立 `-h` 与其他短标志混写（`-hi`/`-ho`/`-hh` 报 KeyCLIShortHelpNoCluster，ADR-022 R-M8）。
func consumePlaybookShortFlag(args []string, idx int, tok string, out *playbookCmdFlags) (int, error) {
	cluster := tok[1:]
	switch cluster[0] {
	case 'i':
		val, skip, err := consumeShortAttachedOrNext(args, idx, "-i", cluster[1:])
		if err == nil {
			out.inputPath = val
			out.hasInputFlag = true
		}
		return skip, err
	case 'o':
		val, skip, err := consumeShortAttachedOrNext(args, idx, "-o", cluster[1:])
		if err == nil {
			out.outputPath = val
		}
		return skip, err
	case 'h':
		return 0, i18n.EF(errCLIUsage, i18n.KeyCLIShortHelpNoCluster, i18n.BoundStr("flag", tok))
	default:
		return 0, i18n.EF(errCLIUsage, i18n.KeyMigrateCLIUnknownFlag, i18n.BoundStr("flag", tok))
	}
}

func consumePlaybookLongFlag(args []string, idx int, out *playbookCmdFlags) (int, error) {
	tok := args[idx]
	name, inlineVal, hasEq := splitLongFlag(tok)
	if handled, skip, err := tryConsumeCommonLongFlag(args, idx, name, inlineVal, hasEq, &out.common); handled {
		return skip, err
	}
	switch name {
	case "input":
		val, skip, err := consumeRequiredFlagValue(args, idx, "--input", inlineVal, hasEq)
		if err == nil {
			out.inputPath = val
			out.hasInputFlag = true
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
