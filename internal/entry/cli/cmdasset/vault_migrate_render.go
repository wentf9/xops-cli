package cmdasset

import (
	"errors"
	"fmt"
	"io"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

type vaultMigrateResultView struct {
	OK                  bool                              `json:"ok"`
	Action              string                            `json:"action"`
	FromStore           string                            `json:"from_store"`
	ToStore             string                            `json:"to_store"`
	DryRun              bool                              `json:"dry_run"`
	DeleteSource        bool                              `json:"delete_source"`
	SetDefault          bool                              `json:"set_default"`
	SourceRefCount      int                               `json:"source_ref_count"`
	MigratedCount       int                               `json:"migrated_count"`
	RewrittenRefCount   int                               `json:"rewritten_ref_count"`
	SourceDeletedCount  int                               `json:"source_deleted_count"`
	SourceRetained      []engine.RetainedSecret           `json:"source_retained,omitzero"`
	SourceMissing       []secret.Ref                      `json:"source_missing,omitzero"`
	BaseRevision        algebraic.Option[engine.Revision] `json:"base_revision,omitzero"`
	Revision            algebraic.Option[engine.Revision] `json:"revision,omitzero"`
	Committed           bool                              `json:"committed"`
	Compensated         bool                              `json:"compensated,omitzero"`
	UncertainDurability bool                              `json:"uncertain_durability,omitzero"`
	DoNotRetry          bool                              `json:"do_not_retry,omitzero"`
	ConfigSynced        bool                              `json:"config_synced"`
	DefaultStore        string                            `json:"default_store,omitzero"`
	Items               []engine.MigratedSecretItem       `json:"items,omitzero"`
	Error               string                            `json:"error,omitzero"`
	ErrorCode           string                            `json:"error_code,omitzero"`
}

func renderVaultMigrateResult(rt *clikit.Runtime, req engine.MigrateSecretsRequest, res engine.MigrateSecretsResult, runErr error, jsonOut bool) int {
	uncertainDur := res.UncertainDurability() || errors.Is(runErr, engine.ErrUncertainDurability)
	uncertainFail := res.DoNotRetry() || errors.Is(runErr, engine.ErrOutcomeUnknown)
	if runErr != nil && !res.IsValid() && !uncertainDur && !uncertainFail {
		return rt.Fail(clikit.ExitGeneral, jsonOut, runErr)
	}
	doNotRetry := res.DoNotRetry() || uncertainDur || uncertainFail
	ok := runErr == nil && res.IsValid() && !uncertainDur && !doNotRetry
	code := clikit.ExitOK
	if !ok {
		code = clikit.ExitGeneral
	}
	loc := rt.Loc()
	v := buildResultView(loc, req, res, runErr, ok, uncertainDur, doNotRetry)
	if rt.WriteResult(jsonOut, v, func(w io.Writer) {
		writeResultText(rt, loc, w, v, runErr)
	}) != clikit.ExitOK {
		return clikit.ExitGeneral
	}
	return code
}

func buildResultView(
	loc *i18n.Localizer,
	req engine.MigrateSecretsRequest,
	res engine.MigrateSecretsResult,
	runErr error,
	ok, uncertainDur, doNotRetry bool,
) vaultMigrateResultView {
	v := vaultMigrateResultView{
		OK:                  ok,
		Action:              "vault_migrate",
		FromStore:           req.FromStore,
		ToStore:             req.ToStore,
		DryRun:              req.DryRun,
		DeleteSource:        req.DeleteSource,
		SetDefault:          req.SetDefault,
		UncertainDurability: uncertainDur,
		DoNotRetry:          doNotRetry,
	}
	if res.IsValid() {
		v.FromStore = res.FromStore()
		v.ToStore = res.ToStore()
		v.DryRun = res.DryRun()
		v.DeleteSource = res.DeleteSourceRequested()
		v.SetDefault = res.SetDefaultRequested()
		v.SourceRefCount = res.SourceRefCount()
		v.MigratedCount = res.MigratedCount()
		v.RewrittenRefCount = res.RewrittenRefCount()
		v.SourceDeletedCount = res.SourceDeletedCount()
		v.SourceRetained = res.SourceRetained()
		v.SourceMissing = res.SourceMissing()
		v.BaseRevision = res.BaseRevision()
		v.Revision = res.Revision()
		v.Committed = res.Committed()
		v.Compensated = res.Compensated()
		v.ConfigSynced = res.ConfigSynced()
		v.DefaultStore = res.DefaultStore()
		v.Items = res.Items()
	}
	if runErr != nil {
		v.Error = loc.RenderError(runErr)
		v.ErrorCode = clikit.ClassifyErrorCode(runErr)
	}
	return v
}

func writeResultText(rt *clikit.Runtime, loc *i18n.Localizer, w io.Writer, v vaultMigrateResultView, runErr error) {
	st := rt.StdoutStyle(false)
	switch {
	case v.DryRun && runErr == nil:
		writeDryRunText(loc, st, w, v)
	case v.OK:
		writeLiveSuccessText(loc, st, w, v)
	case v.Committed:
		writeCommittedSummaryText(loc, st, w, v, false)
	case v.Compensated:
		msg := loc.T(
			i18n.KeyCLIVaultMigrateRolledBack,
			i18n.BoundStr("from", v.FromStore),
			i18n.BoundStr("to", v.ToStore),
		)
		_, _ = fmt.Fprintln(w, st.PaintUntrusted(termstyle.RoleWarn, msg))
	}
	if v.DoNotRetry {
		rt.WriteErr(loc.T(
			i18n.KeyCLIVaultMigrateUncertain,
			i18n.BoundStr("from", v.FromStore),
			i18n.BoundStr("to", v.ToStore),
		))
	}
	if runErr != nil {
		rt.WriteErr(loc.RenderError(runErr))
	}
}

func writeDryRunText(loc *i18n.Localizer, st termstyle.Styler, w io.Writer, v vaultMigrateResultView) {
	if v.SourceRefCount == 0 && len(v.Items) == 0 {
		msg := loc.T(
			i18n.KeyCLIVaultMigrateNone,
			i18n.BoundStr("from", v.FromStore),
			i18n.BoundStr("to", v.ToStore),
		)
		_, _ = fmt.Fprintln(w, st.PaintUntrusted(termstyle.RoleMuted, msg))
		if v.SetDefault {
			note := loc.T(i18n.KeyCLIVaultMigratePlanDefaultNote, i18n.BoundStr("to", v.ToStore))
			_, _ = fmt.Fprintln(w, st.PaintUntrusted(termstyle.RoleMuted, note))
		}
		return
	}
	summary := loc.T(
		i18n.KeyCLIVaultMigratePlanSummary,
		i18n.BoundStr("from", v.FromStore),
		i18n.BoundStr("to", v.ToStore),
		i18n.Int("secrets", v.SourceRefCount),
		i18n.Int("refs", v.RewrittenRefCount),
	)
	_, _ = fmt.Fprintln(w, st.PaintUntrusted(termstyle.RoleHeading, summary))
	for _, it := range v.Items {
		itemLine := loc.T(
			i18n.KeyCLIVaultMigratePlanItem,
			i18n.BoundStr("ref", it.SourceRef.String()),
			i18n.Int("refs", it.RefCount),
		)
		_, _ = fmt.Fprintln(w, termkit.SanitizeDisplay(itemLine))
	}
	if v.DeleteSource {
		_, _ = fmt.Fprintln(w, st.PaintUntrusted(termstyle.RoleMuted, loc.T(i18n.KeyCLIVaultMigratePlanDeleteNote)))
	}
	if v.SetDefault {
		note := loc.T(i18n.KeyCLIVaultMigratePlanDefaultNote, i18n.BoundStr("to", v.ToStore))
		_, _ = fmt.Fprintln(w, st.PaintUntrusted(termstyle.RoleMuted, note))
	}
}

func writeLiveSuccessText(loc *i18n.Localizer, st termstyle.Styler, w io.Writer, v vaultMigrateResultView) {
	if v.SourceRefCount == 0 && !v.Committed {
		msg := loc.T(
			i18n.KeyCLIVaultMigrateNone,
			i18n.BoundStr("from", v.FromStore),
			i18n.BoundStr("to", v.ToStore),
		)
		_, _ = fmt.Fprintln(w, st.PaintUntrusted(termstyle.RoleMuted, msg))
		if v.ConfigSynced {
			target := v.DefaultStore
			if target == "" {
				target = v.ToStore
			}
			synced := loc.T(i18n.KeyCLIVaultMigrateDefaultSynced, i18n.BoundStr("store", target))
			_, _ = fmt.Fprintln(w, st.PaintUntrusted(termstyle.RoleSuccess, synced))
		}
		return
	}
	writeCommittedSummaryText(loc, st, w, v, true)
}

func writeCommittedSummaryText(loc *i18n.Localizer, st termstyle.Styler, w io.Writer, v vaultMigrateResultView, allOK bool) {
	role := termstyle.RoleWarn
	if allOK {
		role = termstyle.RoleSuccess
	}
	summary := loc.T(
		i18n.KeyCLIVaultMigrateOK,
		i18n.Int("migrated", v.MigratedCount),
		i18n.Int("refs", v.RewrittenRefCount),
		i18n.BoundStr("from", v.FromStore),
		i18n.BoundStr("to", v.ToStore),
		i18n.BoundStr("rev", formatShortRev(v.Revision)),
		i18n.Int("deleted", v.SourceDeletedCount),
		i18n.BoundStr("synced", localizeYesNo(loc, v.ConfigSynced)),
	)
	_, _ = fmt.Fprintln(w, st.PaintUntrusted(role, summary))
	for _, it := range v.Items {
		if tr, ok := it.TargetRef.Get(); ok && tr.IsValid() {
			_, _ = fmt.Fprintf(w, "  %s -> %s\n", termkit.SanitizeDisplay(it.SourceRef.String()), termkit.SanitizeDisplay(tr.String()))
		}
	}
	if len(v.SourceRetained) > 0 {
		retained := loc.T(i18n.KeyCLIVaultMigrateSourceRetained, i18n.Int("count", len(v.SourceRetained)))
		_, _ = fmt.Fprintln(w, st.PaintUntrusted(termstyle.RoleWarn, retained))
	}
}

func formatShortRev(revOpt algebraic.Option[engine.Revision]) string {
	if rev, ok := revOpt.Get(); ok && rev.IsValid() {
		return termkit.ShortRevision(rev.String())
	}
	return "-"
}

func localizeYesNo(loc *i18n.Localizer, val bool) string {
	if val {
		return loc.T(i18n.KeyCLIHostsValYes)
	}
	return loc.T(i18n.KeyCLIHostsValNo)
}
