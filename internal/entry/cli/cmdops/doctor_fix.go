package cmdops

import (
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/cliflag"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdops/internal/opsfmt"
	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

type doctorFixView struct {
	OK     bool                   `json:"ok"`
	Action string                 `json:"action"`
	DryRun bool                   `json:"dry_run"`
	Yes    bool                   `json:"yes,omitzero"`
	Store  string                 `json:"store,omitzero"`
	Report engine.DoctorFixReport `json:"report"`
}

func applyDoctorFixOccurrence(occ cliflag.Occurrence, out *doctorArgs) error {
	switch occ.ID {
	case "fix":
		out.fix = occ.BoolVal
		return nil
	case "dry-run":
		out.dryRun = occ.BoolVal
		return nil
	case "yes":
		out.yes = occ.BoolVal
		return nil
	case "store":
		out.store = strings.TrimSpace(occ.Value)
		return nil
	case "class":
		return appendDoctorFixClasses(occ.Value, &out.classes)
	case "expected-revision":
		out.expRevRaw = strings.TrimSpace(occ.Value)
		return nil
	default:
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", clikit.OccFlagLabel(occ)))
	}
}

func appendDoctorFixClasses(raw string, dst *[]engine.DoctorFixClass) error {
	items, err := clikit.ParseNonEmptyCSV("--class", raw)
	if err != nil {
		return err
	}
	for _, item := range items {
		cls, pErr := engine.ParseDoctorFixClass(item)
		if pErr != nil {
			return i18n.WrapS(clikit.ErrUsage, pErr, i18n.KeyCLIInvalidFlagValueEnum,
				i18n.Str("flag", "--class"), i18n.Str("allowed", "permissions|audit_reconcile|vault_prune|key_fingerprint|orphan_prune"), i18n.BoundStr("value", item))
		}
		*dst = append(*dst, cls)
	}
	return nil
}

func validateDoctorFixFlags(out doctorArgs) error {
	if out.fix {
		if !out.dryRun && !out.yes {
			return i18n.EF(clikit.ErrUsage, i18n.KeyCLIDoctorFixRequiresConfirm)
		}
		return nil
	}
	for _, check := range []struct {
		active bool
		flag   string
	}{
		{out.dryRun, "--dry-run"},
		{out.yes, "--yes"},
		{out.store != "", "--store"},
		{len(out.classes) > 0, "--class"},
		{out.expRevRaw != "", "--expected-revision"},
	} {
		if check.active {
			return i18n.EF(clikit.ErrUsage, i18n.KeyCLIDoctorFixFlagRequiresFix, i18n.Str("flag", check.flag))
		}
	}
	return nil
}

type doctorFixClient interface {
	DoctorFix(ctx context.Context, req engine.DoctorFixRequest) (engine.DoctorFixReport, error)
}

var _ doctorFixClient = (*engine.VaultFacade)(nil)

func executeDoctorFix(ctx context.Context, rt *clikit.Runtime, clients clikit.EngineClients, parsed doctorArgs, jsonOut bool) int {
	client, err := clikit.RequireCap[doctorFixClient](clients.Vault, "VaultDoctorClient")
	if err != nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, err)
	}
	var expRev algebraic.Option[engine.Revision]
	if parsed.expRevRaw != "" {
		rev, err := engine.ParseRevision(parsed.expRevRaw)
		if err != nil {
			return rt.Fail(clikit.ExitUsage, jsonOut, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--expected-revision"), i18n.BoundStr("value", parsed.expRevRaw)))
		}
		expRev = algebraic.Some(rev)
	}
	rep, err := client.DoctorFix(ctx, engine.DoctorFixRequest{
		DryRun:           parsed.dryRun,
		Store:            parsed.store,
		Classes:          parsed.classes,
		ExpectedRevision: expRev,
	})
	if err != nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, err)
	}
	view := doctorFixView{
		OK:     rep.FailedCount == 0,
		Action: "doctor_fix",
		DryRun: rep.DryRun,
		Yes:    parsed.yes,
		Store:  parsed.store,
		Report: rep,
	}
	code := clikit.ExitOK
	if rep.FailedCount > 0 {
		code = clikit.ExitGeneral
	}
	loc := rt.Loc()
	st := rt.StdoutStyle(false)
	if rt.WriteResult(jsonOut, view, func(w io.Writer) { renderDoctorFixText(loc, st, w, rep) }) != clikit.ExitOK {
		return clikit.ExitGeneral
	}
	return code
}

func renderDoctorFixText(loc *i18n.Localizer, st termstyle.Styler, w io.Writer, rep engine.DoctorFixReport) {
	eff := clikit.EnsureLocalizer(loc)
	modeLabel := st.Accent(eff.T(i18n.KeyCLIDoctorFixModeApply))
	if rep.DryRun {
		modeLabel = st.Info(eff.T(i18n.KeyCLIDoctorFixModeDryRun))
	}
	_, _ = fmt.Fprintln(w, eff.T(
		i18n.KeyCLIDoctorFixSummary,
		i18n.BoundStr("dry_run", modeLabel),
		i18n.Int("planned", rep.PlannedCount),
		i18n.Int("applied", rep.AppliedCount),
		i18n.Int("noop", rep.NoOpCount),
		i18n.Int("skipped", rep.SkippedCount),
		i18n.Int("failed", rep.FailedCount),
	))
	for _, act := range rep.Actions {
		statusLabel := st.Paint(opsfmt.DoctorFixStatusRole(act.Status), opsfmt.LocalizedDoctorFixStatus(eff, act.Status))
		subject, msg := formatDoctorFixAction(eff, act)
		styledMsg := styleDoctorFixMessage(st, act.Status, msg)
		if subject != "" {
			_, _ = fmt.Fprintln(w, eff.T(
				i18n.KeyCLIDoctorFixActionLine,
				i18n.BoundStr("status", statusLabel),
				i18n.Str("class", act.Class.String()),
				i18n.BoundStr("subject", opsfmt.PaintParam(st, termstyle.RoleAccent, subject)),
				i18n.BoundStr("message", styledMsg),
			))
			continue
		}
		_, _ = fmt.Fprintln(w, eff.T(
			i18n.KeyCLIDoctorFixActionLineNoSub,
			i18n.BoundStr("status", statusLabel),
			i18n.Str("class", act.Class.String()),
			i18n.BoundStr("message", styledMsg),
		))
	}
}

func styleDoctorFixMessage(st termstyle.Styler, status engine.DoctorFixStatus, msg string) string {
	switch status {
	case engine.DoctorFixStatusFailed:
		return opsfmt.PaintParam(st, termstyle.RoleError, msg)
	case engine.DoctorFixStatusNoOp:
		return opsfmt.PaintParam(st, termstyle.RoleMuted, msg)
	case engine.DoctorFixStatusPlanned, engine.DoctorFixStatusApplied, engine.DoctorFixStatusSkipped, engine.DoctorFixStatusInvalid:
		return termkit.SanitizeDisplay(msg)
	default:
		return termkit.SanitizeDisplay(msg)
	}
}

func formatDoctorFixAction(eff *i18n.Localizer, act engine.DoctorFixAction) (string, string) {
	subj := strings.TrimSpace(act.Subject)
	if act.Class == engine.DoctorFixClassKeyFingerprint {
		if act.Status == engine.DoctorFixStatusNoOp || strings.EqualFold(subj, "none") {
			return "", eff.T(i18n.KeyCLIDoctorFixFingerprintNoOp)
		}
		if (act.Status == engine.DoctorFixStatusPlanned || act.Status == engine.DoctorFixStatusApplied) && subj != "" && subj != "key_fingerprint" {
			return subj, eff.T(i18n.KeyCLIDoctorFixFingerprintBackfill, i18n.BoundStr("identity", termkit.SanitizeDisplay(subj)))
		}
	}
	if act.Class == engine.DoctorFixClassPermissions && act.Status == engine.DoctorFixStatusNoOp {
		if subj == "" || subj == "permissions" || strings.EqualFold(subj, "none") {
			return "", eff.T(i18n.KeyCLIDoctorFixPermissionsNone)
		}
		return subj, eff.T(i18n.KeyCLIDoctorFixPermissionsNoOp, i18n.BoundStr("path", termkit.SanitizeDisplay(subj)))
	}
	if subj == act.Class.String() {
		subj = ""
	}
	return subj, renderDoctorFixActionMessage(eff, act)
}

func renderDoctorFixActionMessage(eff *i18n.Localizer, act engine.DoctorFixAction) string {
	if msg, ok := act.Localized.Get(); ok && msg.IsValid() {
		head := eff.Render(msg)
		if act.Cause != nil {
			if tail := eff.RenderError(act.Cause); tail != "" {
				head = eff.T(domi18n.KeyCommonErrorJoin,
					i18n.BoundStr("head", head),
					i18n.BoundStr("tail", tail),
				)
			}
		}
		return termkit.SanitizeDisplay(head)
	}
	return termkit.SanitizeDisplay(act.Message)
}
