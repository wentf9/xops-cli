package main

import (
	"context"
	"io"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/migrate/apply"
	"github.com/wentf9/xops-cli/internal/migrate/transform"
	"github.com/wentf9/xops-cli/internal/migrate/wizard"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

func (rt *cliRuntime) runApply(ctx context.Context, args []string) int {
	flags, err := parseConfigCmdFlags(args, true)
	if err != nil {
		return rt.failSubParseError(preScanApply, args, flags.common, err)
	}
	if flags.showHelp {
		return rt.writeSubcommandHelp(preScanApply, args, i18n.KeyMigrateCLIHelpApply)
	}
	rt = rt.withCommon(flags.common)
	sess, resolveErr := rt.loadAndResolveConfig(ctx, flags)
	if resolveErr != nil {
		return rt.handleConfigResolveError(sess, resolveErr)
	}

	interactive := !flags.nonInteractive && sess.isTTY && !sess.jsonOut
	allowSecretPrompt := !flags.nonInteractive && !sess.jsonOut
	if flags.overwrite && !sess.jsonOut {
		st := rt.stderrStyle(false)
		cleanTarget := security.StripTerminalEscapes(sess.targetDir.String(), security.TerminalStripOptions{})
		warn := rt.loc.T(i18n.KeyMigrateWizardOverwriteWarn, i18n.BoundStr("target", cleanTarget))
		_, _ = io.WriteString(rt.stderr, st.Warn(warn)+"\n")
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

	applyReq := rt.buildApplyRequest(sess, flags, allowSecretPrompt)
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
	st := rt.stderrStyle(false)
	cleanSrc := security.StripTerminalEscapes(sess.sourceDisplay, security.TerminalStripOptions{})
	cleanDst := security.StripTerminalEscapes(sess.targetDir.String(), security.TerminalStripOptions{})
	banner := rt.loc.T(
		i18n.KeyMigrateWizardBanner,
		i18n.BoundStr("source", cleanSrc),
		i18n.BoundStr("target", cleanDst),
	)
	_, _ = io.WriteString(rt.stderr, st.Heading(banner)+"\n")
	return wizard.ConfirmApply(ctx, sess.prompter, rt.loc, sess.outcome.Plan)
}

func (rt *cliRuntime) buildApplyRequest(
	sess resolvedConfigSession,
	flags configCmdFlags,
	allowSecretPrompt bool,
) apply.ApplyRequest {
	legacyPass := rt.buildLegacyPassphraseProvider(rt.deps.LegacyPassphraseProvider, sess.interaction, allowSecretPrompt)
	targetPass := rt.buildTargetPassphraseProvider(rt.deps.TargetPassphraseProvider, sess.interaction, allowSecretPrompt)
	var onProgress func(phase apply.ApplyPhase, detail string)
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

func (rt *cliRuntime) makeProgressReporter(plan transform.ConfigMigrationPlan) func(phase apply.ApplyPhase, detail string) {
	storeCount := countDistinctTargetStores(plan.SecretMigrations)
	secretCount := len(plan.SecretMigrations)
	st := rt.stderrStyle(false)
	return func(phase apply.ApplyPhase, detail string) {
		switch phase {
		case apply.ApplyPhasePhase1:
			line := rt.loc.T(i18n.KeyMigrateWizardProgressPhase1, i18n.Int("count", secretCount), i18n.Int("stores", storeCount))
			_, _ = io.WriteString(rt.stderr, styleProgressBadge(line, st)+"\n")
		case apply.ApplyPhasePhase2:
			line := rt.loc.T(i18n.KeyMigrateWizardProgressPhase2, i18n.BoundStr("path", paintMigrateParam(st, termstyle.RoleAccent, detail)))
			_, _ = io.WriteString(rt.stderr, styleProgressBadge(line, st)+"\n")
		case apply.ApplyPhaseDryLoad:
			line := rt.loc.T(i18n.KeyMigrateWizardProgressDryLoad)
			_, _ = io.WriteString(rt.stderr, styleProgressBadge(line, st)+"\n")
		}
	}
}

func paintMigrateParam(st termstyle.Styler, role termstyle.Role, raw string) string {
	return termstyle.PaintBoundedParam(st, role, raw)
}

func styleProgressBadge(line string, st termstyle.Styler) string {
	if !st.Enabled() || !strings.HasPrefix(line, "[") {
		return line
	}
	closeIdx := strings.IndexByte(line, ']')
	if closeIdx <= 1 {
		return line
	}
	return st.Info(line[:closeIdx+1]) + line[closeIdx+1:]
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
