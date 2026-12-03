package main

import (
	"context"
	"io"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/migrate/apply"
	"github.com/wentf9/xops-cli/internal/migrate/transform"
	"github.com/wentf9/xops-cli/internal/migrate/wizard"
)

// runApply 执行 `xops-migrate apply`：先跑通与 plan 相同的只读规划与残余不兼容项决策，
// 在交互模式下发起最终确认（除非显式 --yes），再执行两阶段原子落盘与同源引擎级 Dry-Load 自检。
func (rt *cliRuntime) runApply(ctx context.Context, args []string) int {
	flags, err := parseConfigCmdFlags(args, true)
	if err != nil {
		return rt.failSubParseError(preScanApply, args, flags.common, err)
	}
	if flags.showHelp {
		return rt.writeSubcommandHelp(preScanApply, args, i18n.KeyMigrateCLIHelpApply)
	}
	rt = rt.withCommonLocale(flags.common.locale)
	sess, resolveErr := rt.loadAndResolveConfig(ctx, flags)
	if resolveErr != nil {
		return rt.handleConfigResolveError(sess, resolveErr)
	}

	interactive := !flags.nonInteractive && sess.isTTY && !sess.jsonOut
	if flags.overwrite && !sess.jsonOut {
		warn := rt.loc.T(i18n.KeyMigrateWizardOverwriteWarn, i18n.BoundStr("target", sess.targetDir.String()))
		_, _ = io.WriteString(rt.stderr, warn+"\n")
	}
	if interactive && !flags.yes {
		confirmed, cErr := rt.confirmBeforeApply(ctx, sess)
		if cErr != nil {
			return rt.fail(exitGeneral, sess.jsonOut, cErr)
		}
		if !confirmed {
			return rt.fail(exitGeneral, sess.jsonOut, wizard.ErrCanceled)
		}
	}

	applyReq := rt.buildApplyRequest(sess, flags, interactive)
	res, err := apply.Apply(ctx, applyReq)
	if err != nil {
		return rt.fail(exitGeneral, sess.jsonOut, err)
	}

	summaryView := buildApplySummaryView(sess.targetDir, res)
	if err := rt.renderConfigReport(sess, &summaryView); err != nil {
		return rt.fail(exitGeneral, false, err)
	}
	return exitOK
}

func (rt *cliRuntime) confirmBeforeApply(ctx context.Context, sess resolvedConfigSession) (bool, error) {
	banner := rt.loc.T(
		i18n.KeyMigrateWizardBanner,
		i18n.BoundStr("source", sess.sourceDisplay),
		i18n.BoundStr("target", sess.targetDir.String()),
	)
	_, _ = io.WriteString(rt.stderr, banner+"\n")
	return wizard.ConfirmApply(ctx, sess.prompter, rt.loc, sess.outcome.Plan)
}

func (rt *cliRuntime) buildApplyRequest(
	sess resolvedConfigSession,
	flags configCmdFlags,
	interactive bool,
) apply.ApplyRequest {
	legacyPass := rt.buildLegacyPassphraseProvider(rt.deps.LegacyPassphraseProvider, sess.interaction, interactive)
	targetPass := rt.buildTargetPassphraseProvider(rt.deps.TargetPassphraseProvider, sess.interaction, interactive)
	var onProgress func(phase, detail string)
	if !sess.jsonOut {
		onProgress = rt.makeProgressReporter(sess.outcome.Plan)
	}
	return apply.ApplyRequest{
		Plan:                     sess.outcome.Plan,
		LegacyConfig:             sess.legacyCfg,
		SourceDir:                sess.sourceDir,
		TargetDir:                sess.targetDir,
		HomeDir:                  sess.homeDir,
		ScopedFS:                 rt.scopedFS(),
		Entropy:                  rt.entropy(),
		Clock:                    rt.clock(),
		Env:                      rt.env,
		Process:                  rt.process(),
		Overwrite:                flags.overwrite,
		IncludeExpired:           flags.includeExpired,
		CopyKnownHosts:           flags.copyKnownHosts,
		LegacyKeychainReader:     rt.deps.LegacyKeychainReader,
		MacOSProber:              rt.deps.MacOSProber,
		TargetVaultOpener:        rt.deps.TargetVaultOpener,
		LegacyPassphraseProvider: legacyPass,
		TargetPassphraseProvider: targetPass,
		OnProgress:               onProgress,
	}
}

func (rt *cliRuntime) makeProgressReporter(plan transform.ConfigMigrationPlan) func(phase, detail string) {
	storeCount := countDistinctTargetStores(plan.SecretMigrations)
	secretCount := len(plan.SecretMigrations)
	return func(phase, detail string) {
		switch phase {
		case "phase1":
			line := rt.loc.T(i18n.KeyMigrateWizardProgressPhase1, i18n.Int("count", secretCount), i18n.Int("stores", storeCount))
			_, _ = io.WriteString(rt.stderr, line+"\n")
		case "phase2":
			line := rt.loc.T(i18n.KeyMigrateWizardProgressPhase2, i18n.BoundStr("path", detail))
			_, _ = io.WriteString(rt.stderr, line+"\n")
		case "dry_load":
			line := rt.loc.T(i18n.KeyMigrateWizardProgressDryLoad)
			_, _ = io.WriteString(rt.stderr, line+"\n")
		}
	}
}

func countDistinctTargetStores(tasks []transform.SecretMigrationTask) int {
	if len(tasks) == 0 {
		return 0
	}
	seen := make(map[string]struct{}, len(tasks))
	for _, t := range tasks {
		if t.TargetStore != "" {
			seen[t.TargetStore] = struct{}{}
		}
	}
	return len(seen)
}

func buildApplySummaryView(targetDir pathalg.LocalDir, res apply.ApplyResult) wizard.ApplySummaryView {
	view := wizard.ApplySummaryView{
		ConfigPath:          res.ConfigPath,
		VaultKeyPath:        res.VaultKeyPath,
		SecretsMigrated:     res.MigratedSecrets,
		SecretsSkipped:      len(res.SkippedExpired),
		SecretsVerifiedOnly: res.VerifiedSameSlotSecrets,
		DryLoadPassed:       res.DryLoadPassed,
	}
	if res.KnownHostsCopied {
		if dest, err := pathalg.ParseLocalRootedDest(apply.KnownHostsFileName); err == nil {
			view.KnownHostsPath = joinLocalDirDest(targetDir, dest)
		}
	}
	return view
}
