package wizard

import (
	"context"
	"io"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/migrate/legacyschema"
	"github.com/wentf9/xops-cli/internal/migrate/transform"
)

// ResolveConfigPlan 执行旧版配置迁移的 TTY 交互向导与非交互/CI 分层 Fail-Closed 决策循环：
//   - 首轮运行纯转换引擎 transform.TransformConfig；无阻断项直接成功返回；
//   - 非交互/CI/--json 模式下存在任何 Blocking 项立即 Fail-Closed 返回包装 ErrNonInteractiveBlocked 的错误
//     （同时在 ConfigWizardOutcome 中保留完整 Plan 与旧环境变量提示供调用方渲染报告）；
//   - TTY 交互模式下按 ADR-018 §5.3 矩阵逐类确认残余不兼容项，每确认一轮重跑 TransformConfig 直至清零
//     （受 maxWizardRounds 安全轮次上限保护，防止死循环；用户拒绝/中止一律返回 ErrCanceled）。
func ResolveConfigPlan(ctx context.Context, req ConfigWizardRequest) (ConfigWizardOutcome, error) {
	if ctx == nil {
		return ConfigWizardOutcome{}, i18n.E(i18n.KeyMigrateSchemaNilContext)
	}
	if err := ctx.Err(); err != nil {
		return ConfigWizardOutcome{}, err
	}

	envNotices := DetectLegacyEnvVars(req.Env)
	opts := cloneConfigTransformOptions(req.BaseOptions)
	plan, err := transform.TransformConfig(ctx, req.Legacy, opts)
	if err != nil {
		return ConfigWizardOutcome{FinalOptions: opts, EnvNotices: envNotices}, err
	}
	outcome := ConfigWizardOutcome{Plan: plan, FinalOptions: opts, EnvNotices: envNotices}
	if !plan.Report.HasBlocking() {
		return outcome, nil
	}
	if !isInteractiveSession(req.Interactive, req.JSONOutput, req.Prompter) {
		return outcome, wrapBlockedError(plan.Report)
	}
	return runConfigInteractiveLoop(ctx, req, opts, plan, envNotices)
}

// ConfirmApply 在 apply 子命令执行两阶段落盘前向交互终端发起最终确认；
// 若 ctx 无效/已取消、迁移计划仍含阻断项或 prompter 不可交互，均严格 Fail-Closed 返回错误。
func ConfirmApply(
	ctx context.Context,
	prompter Prompter,
	loc *i18n.Localizer,
	plan transform.ConfigMigrationPlan,
) (bool, error) {
	if ctx == nil {
		return false, i18n.E(i18n.KeyMigrateSchemaNilContext)
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if plan.Report.HasBlocking() {
		return false, wrapBlockedError(plan.Report)
	}
	if prompter == nil || !prompter.IsInteractive() {
		return false, ErrNonInteractiveBlocked
	}
	effLoc := ensureLocalizer(loc)
	return prompter.Confirm(ctx, effLoc.T(i18n.KeyMigrateWizardConfirmPrompt), false)
}

func runConfigInteractiveLoop(
	ctx context.Context,
	req ConfigWizardRequest,
	opts transform.ConfigTransformOptions,
	plan transform.ConfigMigrationPlan,
	envNotices []LegacyEnvNotice,
) (ConfigWizardOutcome, error) {
	loc := ensureLocalizer(req.Localizer)
	out := safeWriter(req.Out)

	for range maxWizardRounds {
		if !plan.Report.HasBlocking() {
			return ConfigWizardOutcome{Plan: plan, FinalOptions: opts, EnvNotices: envNotices}, nil
		}
		if err := ctx.Err(); err != nil {
			return ConfigWizardOutcome{Plan: plan, FinalOptions: opts, EnvNotices: envNotices}, err
		}

		progressed, stepErr := resolveNextConfigCategory(ctx, req.Legacy, req.Prompter, out, loc, plan, &opts)
		if stepErr != nil {
			return ConfigWizardOutcome{Plan: plan, FinalOptions: opts, EnvNotices: envNotices}, stepErr
		}
		if !progressed {
			_ = writeBlockingFindings(out, loc, plan.Report)
			return ConfigWizardOutcome{Plan: plan, FinalOptions: opts, EnvNotices: envNotices}, wrapBlockedError(plan.Report)
		}

		nextPlan, err := transform.TransformConfig(ctx, req.Legacy, opts)
		if err != nil {
			return ConfigWizardOutcome{Plan: plan, FinalOptions: opts, EnvNotices: envNotices}, err
		}
		plan = nextPlan
	}

	outcome := ConfigWizardOutcome{Plan: plan, FinalOptions: opts, EnvNotices: envNotices}
	if !plan.Report.HasBlocking() {
		return outcome, nil
	}
	_ = writeBlockingFindings(out, loc, plan.Report)
	return outcome, wrapBlockedError(plan.Report)
}

func resolveNextConfigCategory(
	ctx context.Context,
	legacy legacyschema.LegacyConfig,
	prompter Prompter,
	out io.Writer,
	loc *i18n.Localizer,
	plan transform.ConfigMigrationPlan,
	opts *transform.ConfigTransformOptions,
) (bool, error) {
	if hasGuardrailBlocking(plan.Report) && !opts.AcceptGuardrailTighten {
		return true, promptGuardrailTighten(ctx, prompter, out, loc, plan.Report, opts)
	}
	if plan.Report.HasBlockingCategory(transform.IncompatCanonicalizeOption) && !opts.IgnoreCanonicalize {
		return true, promptCanonicalizeIgnore(ctx, prompter, out, loc, plan.Report, opts)
	}
	if plan.Report.HasBlockingCategory(transform.IncompatLegacyStore) {
		return promptLegacyStoreAction(ctx, legacy, prompter, out, loc, plan, opts)
	}
	if plan.Report.HasBlockingCategory(transform.IncompatMissingFingerprint) {
		return promptMissingFingerprints(ctx, prompter, out, loc, plan.Report, opts)
	}
	if plan.Report.HasBlockingCategory(transform.IncompatIdentifierRemap) && !opts.AcceptIDRemap {
		return true, promptIdentifierRemap(ctx, prompter, out, loc, plan, opts)
	}
	return false, nil
}

func hasGuardrailBlocking(rep transform.MigrationReport) bool {
	return rep.HasBlockingCategory(transform.IncompatGuardrailDisabled) ||
		rep.HasBlockingCategory(transform.IncompatGuardrailFallback)
}

func promptGuardrailTighten(
	ctx context.Context,
	prompter Prompter,
	out io.Writer,
	loc *i18n.Localizer,
	rep transform.MigrationReport,
	opts *transform.ConfigTransformOptions,
) error {
	if err := writeFindingsByCategories(out, loc, rep, transform.SeverityBlocking,
		transform.IncompatGuardrailDisabled, transform.IncompatGuardrailFallback); err != nil {
		return err
	}
	ok, err := prompter.Confirm(ctx, loc.T(i18n.KeyMigrateWizardConfirmLossy), false)
	if err != nil {
		return err
	}
	if !ok {
		return ErrCanceled
	}
	opts.AcceptGuardrailTighten = true
	return nil
}

func promptCanonicalizeIgnore(
	ctx context.Context,
	prompter Prompter,
	out io.Writer,
	loc *i18n.Localizer,
	rep transform.MigrationReport,
	opts *transform.ConfigTransformOptions,
) error {
	if err := writeFindingsByCategories(out, loc, rep, transform.SeverityBlocking,
		transform.IncompatCanonicalizeOption); err != nil {
		return err
	}
	ok, err := prompter.Confirm(ctx, loc.T(i18n.KeyMigrateWizardConfirmLossy), false)
	if err != nil {
		return err
	}
	if !ok {
		return ErrCanceled
	}
	opts.IgnoreCanonicalize = true
	return nil
}

func promptLegacyStoreAction(
	ctx context.Context,
	legacy legacyschema.LegacyConfig,
	prompter Prompter,
	out io.Writer,
	loc *i18n.Localizer,
	plan transform.ConfigMigrationPlan,
	opts *transform.ConfigTransformOptions,
) (bool, error) {
	if err := writeFindingsByCategories(out, loc, plan.Report, transform.SeverityBlocking,
		transform.IncompatLegacyStore); err != nil {
		return false, err
	}
	summary := summarizeBlockedLegacyStores(legacy, plan.Report)
	candidates := collectRehomeTargets(legacy, plan)
	if len(summary.names) == 0 || len(candidates) == 0 {
		return false, nil
	}
	choices := buildLegacyStoreChoices(candidates, summary, opts.KeepHelpersAsV2)
	prompt := loc.T(
		i18n.KeyMigrateWizardPromptStoreAction,
		i18n.BoundStr("store", strings.Join(summary.names, ",")),
		i18n.BoundStr("kind", strings.Join(summary.kinds, "/")),
		i18n.BoundStr("target", candidates[0]),
	)
	idx, err := prompter.Choose(ctx, prompt, legacyStoreOptionLabels(choices))
	if err != nil {
		return false, err
	}
	return applyLegacyStoreChoice(choices, idx, opts)
}

func promptMissingFingerprints(
	ctx context.Context,
	prompter Prompter,
	out io.Writer,
	loc *i18n.Localizer,
	rep transform.MigrationReport,
	opts *transform.ConfigTransformOptions,
) (bool, error) {
	if err := writeFindingsByCategories(out, loc, rep, transform.SeverityBlocking,
		transform.IncompatMissingFingerprint); err != nil {
		return false, err
	}
	identities := collectMissingFingerprintIdentities(rep)
	if len(identities) == 0 {
		return false, nil
	}
	progressed := false
	for _, identID := range identities {
		changed, err := promptSingleFingerprint(ctx, prompter, out, loc, identID, opts)
		if err != nil {
			return false, err
		}
		progressed = progressed || changed
	}
	return progressed, nil
}

func promptSingleFingerprint(
	ctx context.Context,
	prompter Prompter,
	out io.Writer,
	loc *i18n.Localizer,
	identID string,
	opts *transform.ConfigTransformOptions,
) (bool, error) {
	prompt := loc.T(i18n.KeyMigrateWizardPromptFingerprint, i18n.BoundStr("identity", identID))
	var lastVal string
	for range maxPromptAttempts {
		line, err := prompter.InputLine(ctx, prompt)
		if err != nil {
			return false, err
		}
		val := strings.TrimSpace(line)
		done, applyErr := applyFingerprintAnswer(identID, val, opts)
		if applyErr != nil {
			return false, applyErr
		}
		if done {
			return true, nil
		}
		lastVal = val
		invalidMsg := loc.T(i18n.KeyMigrateWizardInvalidChoice,
			i18n.BoundStr("value", val),
			i18n.Str("allowed", "SHA256:...|strip|abort"),
		)
		_, _ = io.WriteString(out, invalidMsg+"\n")
	}
	return false, i18n.EF(ErrCanceled, i18n.KeyMigrateWizardInvalidChoice,
		i18n.BoundStr("value", lastVal),
		i18n.Str("allowed", "SHA256:...|strip|abort"),
	)
}

func applyFingerprintAnswer(identID, val string, opts *transform.ConfigTransformOptions) (bool, error) {
	if strings.EqualFold(val, "abort") {
		return false, ErrCanceled
	}
	if strings.EqualFold(val, "strip") {
		opts.StripUnresolvedPassphraseRef = true
		return true, nil
	}
	if val == "" {
		return false, nil
	}
	fp, err := inventory.ParseKeyFingerprint(val)
	if err != nil {
		return false, nil
	}
	if opts.ManualFingerprints == nil {
		opts.ManualFingerprints = make(map[string]inventory.KeyFingerprint)
	}
	opts.ManualFingerprints[identID] = fp
	return true, nil
}

func promptIdentifierRemap(
	ctx context.Context,
	prompter Prompter,
	out io.Writer,
	loc *i18n.Localizer,
	plan transform.ConfigMigrationPlan,
	opts *transform.ConfigTransformOptions,
) error {
	if err := writeRemapTable(out, loc, plan.Remaps); err != nil {
		return err
	}
	ok, err := prompter.Confirm(ctx, loc.T(i18n.KeyMigrateWizardConfirmRemap), false)
	if err != nil {
		return err
	}
	if !ok {
		return ErrCanceled
	}
	opts.AcceptIDRemap = true
	return nil
}
