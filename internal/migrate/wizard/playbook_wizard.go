package wizard

import (
	"context"
	"maps"
	"slices"

	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/migrate/transform"
)

func ResolvePlaybookPlan(ctx context.Context, req PlaybookWizardRequest) (PlaybookWizardOutcome, error) {
	if ctx == nil {
		return PlaybookWizardOutcome{}, i18n.E(i18n.KeyMigrateSchemaNilContext)
	}
	if err := ctx.Err(); err != nil {
		return PlaybookWizardOutcome{}, err
	}

	opts := clonePlaybookTransformOptions(req.BaseOptions)
	plan, err := transform.TransformPlaybook(req.Legacy, opts)
	if err != nil {
		return PlaybookWizardOutcome{FinalOptions: opts}, err
	}
	outcome := PlaybookWizardOutcome{Plan: plan, FinalOptions: opts}
	if !plan.Report.HasBlocking() {
		return outcome, nil
	}
	if !isInteractiveSession(req.Interactive, req.JSONOutput, req.Prompter) {
		return outcome, wrapBlockedError(plan.Report)
	}
	return resolvePlaybookInteractive(ctx, req, opts, plan)
}

func resolvePlaybookInteractive(
	ctx context.Context,
	req PlaybookWizardRequest,
	opts transform.PlaybookTransformOptions,
	plan transform.PlaybookMigrationPlan,
) (PlaybookWizardOutcome, error) {
	loc := ensureLocalizer(req.Localizer)
	out := safeWriter(req.Out)
	outcome := PlaybookWizardOutcome{Plan: plan, FinalOptions: opts}

	if hasHardPlaybookBlocking(plan.Report) {
		_ = writeBlockingFindings(out, loc, plan.Report)
		return outcome, wrapBlockedError(plan.Report)
	}

	cats := plan.Report.BlockingCategories()
	if len(cats) != 1 || cats[0] != transform.IncompatPlaybookTemplate || opts.ExpandPlaybookVars {
		_ = writeBlockingFindings(out, loc, plan.Report)
		return outcome, wrapBlockedError(plan.Report)
	}

	if err := writeFindingsByCategories(out, loc, plan.Report, transform.SeverityBlocking,
		transform.IncompatPlaybookTemplate); err != nil {
		return outcome, err
	}
	count := countBlockingCategory(plan.Report, transform.IncompatPlaybookTemplate)
	prompt := loc.T(i18n.KeyMigrateWizardPromptPlaybookVars, i18n.Int("count", count))
	ok, err := req.Prompter.Confirm(ctx, prompt, false)
	if err != nil {
		return outcome, err
	}
	if !ok {
		return outcome, ErrCanceled
	}

	opts.ExpandPlaybookVars = true
	nextPlan, err := transform.TransformPlaybook(req.Legacy, opts)
	if err != nil {
		return PlaybookWizardOutcome{FinalOptions: opts}, err
	}
	nextOutcome := PlaybookWizardOutcome{Plan: nextPlan, FinalOptions: opts}
	if !nextPlan.Report.HasBlocking() {
		return nextOutcome, nil
	}
	_ = writeBlockingFindings(out, loc, nextPlan.Report)
	return nextOutcome, wrapBlockedError(nextPlan.Report)
}

func hasHardPlaybookBlocking(rep transform.MigrationReport) bool {
	return rep.HasBlockingCategory(transform.IncompatPlaybookSudoCopy) ||
		rep.HasBlockingCategory(transform.IncompatPlaybookHostsTarget)
}

func countBlockingCategory(rep transform.MigrationReport, cat transform.IncompatCategory) int {
	n := 0
	for _, f := range rep.Findings {
		if f.Severity == transform.SeverityBlocking && f.Category == cat {
			n++
		}
	}
	return n
}

func clonePlaybookTransformOptions(in transform.PlaybookTransformOptions) transform.PlaybookTransformOptions {
	cp := in
	if in.HostToNodeIDs != nil {
		cp.HostToNodeIDs = make(map[string][]string, len(in.HostToNodeIDs))
		for k, v := range in.HostToNodeIDs {
			cp.HostToNodeIDs[k] = slices.Clone(v)
		}
	}
	if in.NodeIDRemaps != nil {
		cp.NodeIDRemaps = maps.Clone(in.NodeIDRemaps)
	}
	if in.TagRemaps != nil {
		cp.TagRemaps = maps.Clone(in.TagRemaps)
	}
	return cp
}
