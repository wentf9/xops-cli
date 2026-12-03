package main

import (
	"context"
	"errors"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/migrate/apply"
	"github.com/wentf9/xops-cli/internal/migrate/legacyschema"
	"github.com/wentf9/xops-cli/internal/migrate/transform"
	"github.com/wentf9/xops-cli/internal/migrate/wizard"
)

type resolvedConfigSession struct {
	sourceDir     pathalg.LocalDir
	sourceDisplay string
	targetDir     pathalg.LocalDir
	homeDir       pathalg.LocalDir
	legacyCfg     legacyschema.LegacyConfig
	outcome       wizard.ConfigWizardOutcome
	interaction   ports.InteractionPort
	prompter      wizard.Prompter
	isTTY         bool
	jsonOut       bool
}

// runPlan 执行 `xops-migrate plan`：100% 只读零写盘检查旧 Schema v1 拒载、解码旧 Schema v2 配置、
// 补算本地公钥指纹、运行向导/CI 决策并渲染双语文本或规范 JSON/v2 规划报告。
func (rt *cliRuntime) runPlan(ctx context.Context, args []string) int {
	flags, err := parseConfigCmdFlags(args, false)
	if err != nil {
		return rt.failSubParseError(preScanConfig, args, flags.common, err)
	}
	if flags.showHelp {
		return rt.writeSubcommandHelp(preScanConfig, args, i18n.KeyMigrateCLIHelpPlan)
	}
	rt = rt.withCommonLocale(flags.common.locale)
	sess, resolveErr := rt.loadAndResolveConfig(ctx, flags)
	if resolveErr != nil {
		return rt.handleConfigResolveError(sess, resolveErr)
	}
	if err := rt.renderConfigReport(sess, nil); err != nil {
		return rt.fail(exitGeneral, false, err)
	}
	return exitOK
}

// loadAndResolveConfig 共享承载 plan 与 apply 的只读加载、旧 Schema v1 检测、指纹补算与向导决策管线。
func (rt *cliRuntime) loadAndResolveConfig(
	ctx context.Context,
	flags configCmdFlags,
) (resolvedConfigSession, error) {
	jsonOut := rt.effectiveJSON(flags.common)
	sess := resolvedConfigSession{jsonOut: jsonOut}

	workDir, err := rt.resolveWorkDir()
	if err != nil {
		return sess, err
	}
	homeDir, defaultStateDir, err := rt.resolveHostDirs(workDir)
	if err != nil {
		return sess, err
	}
	sess.homeDir = homeDir

	sourceDir, sourceFile, displayPath, err := rt.resolveLegacySourceLocation(flags, workDir, homeDir, defaultStateDir)
	if err != nil {
		return sess, err
	}
	sess.sourceDir = sourceDir
	sess.sourceDisplay = displayPath

	targetDir, err := resolveTargetDir(flags.targetDir, workDir, homeDir, defaultStateDir)
	if err != nil {
		return sess, err
	}
	sess.targetDir = targetDir

	scopedFS := rt.scopedFS()
	if err := rejectLegacySchemaV1Artifacts(ctx, scopedFS, sourceDir); err != nil {
		return sess, err
	}
	raw, err := readScopedRegularFileBounded(ctx, scopedFS, sourceDir, sourceFile, apply.MaxConfigReadBytes, displayPath)
	if err != nil {
		return sess, err
	}
	legacyCfg, err := legacyschema.DecodeLegacyConfigYAML(raw)
	if err != nil {
		return sess, err
	}
	sess.legacyCfg = legacyCfg

	ui, isTTY, err := rt.buildInteraction()
	if err != nil {
		return sess, err
	}
	sess.interaction = ui
	sess.isTTY = isTTY
	interactive := !flags.nonInteractive && isTTY && !jsonOut
	sess.prompter = rt.buildPrompter(interactive)

	resolveCtx, cancelResolve := context.WithCancelCause(ctx)
	defer cancelResolve(nil)

	passProvider := rt.buildLegacyPassphraseProvider(rt.deps.LegacyPassphraseProvider, ui, interactive)
	baseOpts := transform.ConfigTransformOptions{
		TargetDir:                       targetDir.String(),
		TargetOfflineVaultDir:           apply.DefaultVaultDirName,
		TargetVaultKeyPath:              apply.DefaultVaultKeyFileName,
		AllowLossy:                      flags.allowLossy,
		RehomeLegacyStoresTarget:        flags.rehomeLegacyStores,
		KeepHelpersAsV2:                 flags.keepHelpersAsV2,
		SourcePathResolver:              buildSourcePathResolver(sourceDir, homeDir),
		PubKeyReader:                    buildPubKeyReader(scopedFS, sourceDir, homeDir),
		EncryptedKeyFingerprintResolver: rt.buildEncryptedKeyFingerprintResolver(legacyCfg, scopedFS, sourceDir, homeDir, passProvider, flags.includeExpired, cancelResolve),
	}

	outcome, wErr := wizard.ResolveConfigPlan(resolveCtx, wizard.ConfigWizardRequest{
		Legacy:      legacyCfg,
		BaseOptions: baseOpts,
		Interactive: interactive,
		Prompter:    sess.prompter,
		Out:         rt.stderr,
		Localizer:   rt.loc,
		JSONOutput:  jsonOut,
		Env:         rt.env,
	})
	sess.outcome = outcome
	if wErr != nil && ctx.Err() == nil && errors.Is(wErr, context.Canceled) {
		if cause := context.Cause(resolveCtx); cause != nil && !errors.Is(cause, context.Canceled) {
			return sess, cause
		}
	}
	return sess, wErr
}

func rejectLegacySchemaV1Artifacts(ctx context.Context, scopedFS ports.ScopedRootFS, dir pathalg.LocalDir) error {
	detected, artifact, err := legacyschema.DetectLegacySchemaV1(ctx, scopedFS, dir)
	if err != nil {
		return err
	}
	if detected {
		return i18n.EF(
			legacyschema.ErrLegacySchemaV1Unsupported,
			i18n.KeyMigrateSchemaV1ArtifactDetected,
			i18n.BoundStr("artifact", artifact),
			i18n.BoundStr("dir", dir.String()),
		)
	}
	return nil
}

func (rt *cliRuntime) handleConfigResolveError(sess resolvedConfigSession, resolveErr error) int {
	if errors.Is(resolveErr, wizard.ErrNonInteractiveBlocked) && sess.outcome.Plan.Report.HasBlocking() {
		if rErr := rt.renderConfigReport(sess, nil); rErr != nil {
			return rt.fail(exitGeneral, false, rErr)
		}
		return exitGeneral
	}
	return rt.fail(exitGeneral, sess.jsonOut, resolveErr)
}

func (rt *cliRuntime) renderConfigReport(sess resolvedConfigSession, applyView *wizard.ApplySummaryView) error {
	if sess.jsonOut {
		return wizard.RenderConfigReportJSON(rt.stdout, sess.outcome.Plan, sess.outcome.EnvNotices, applyView)
	}
	return wizard.RenderConfigReportText(rt.stdout, rt.loc, sess.outcome.Plan, sess.outcome.EnvNotices, applyView)
}
