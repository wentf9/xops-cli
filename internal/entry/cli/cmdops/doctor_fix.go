package cmdops

import (
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type doctorFixView struct {
	OK     bool                   `json:"ok"`
	Action string                 `json:"action"`
	DryRun bool                   `json:"dry_run"`
	Yes    bool                   `json:"yes,omitzero"`
	Store  string                 `json:"store,omitzero"`
	Report engine.DoctorFixReport `json:"report"`
}

func applyDoctorFixLongFlag(cur *clikit.FlagCursor, name, inlineVal string, hasEq bool, rawTok string, out *doctorArgs) error {
	switch name {
	case "fix":
		v, err := clikit.ParseOptionalBool(name, inlineVal, hasEq)
		out.fix = v
		return err
	case "dry-run":
		v, err := clikit.ParseOptionalBool(name, inlineVal, hasEq)
		out.dryRun = v
		return err
	case "yes":
		v, err := clikit.ParseOptionalBool(name, inlineVal, hasEq)
		out.yes = v
		return err
	case "store":
		val, err := cur.ConsumeLongValue(name, inlineVal, hasEq)
		out.store = strings.TrimSpace(val)
		return err
	case "class":
		return consumeDoctorFixClasses(cur, name, inlineVal, hasEq, &out.classes)
	case "expected-revision":
		val, err := cur.ConsumeLongValue(name, inlineVal, hasEq)
		out.expRevRaw = strings.TrimSpace(val)
		return err
	default:
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", rawTok))
	}
}

func consumeDoctorFixClasses(cur *clikit.FlagCursor, name, inlineVal string, hasEq bool, dst *[]engine.DoctorFixClass) error {
	raw, err := cur.ConsumeLongValue(name, inlineVal, hasEq)
	if err != nil {
		return err
	}
	items := clikit.SplitCSV(raw)
	if len(items) == 0 {
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIInvalidFlagValueEnum,
			i18n.Str("flag", "--class"), i18n.Str("allowed", "permissions|audit_reconcile|vault_prune|key_fingerprint"), i18n.BoundStr("value", raw))
	}
	for _, item := range items {
		cls, pErr := engine.ParseDoctorFixClass(item)
		if pErr != nil {
			return i18n.WrapS(clikit.ErrUsage, pErr, i18n.KeyCLIInvalidFlagValueEnum,
				i18n.Str("flag", "--class"), i18n.Str("allowed", "permissions|audit_reconcile|vault_prune|key_fingerprint"), i18n.BoundStr("value", item))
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

// executeDoctorFix 经具名可选 DoctorFixClient 执行严格 4 类确定性安全白名单修复（DryRun 零写盘，原 doctor 保持 100% 只读）。
func executeDoctorFix(ctx context.Context, rt *clikit.Runtime, runner clikit.SessionRunner, parsed doctorArgs, jsonOut bool) int {
	client, ok := runner.(clikit.DoctorFixClient)
	if !ok {
		return rt.Fail(clikit.ExitGeneral, jsonOut, i18n.EF(clikit.ErrUnsupportedRunner, i18n.KeyCLICapabilityRequired, i18n.Str("capability", "DoctorFixClient")))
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
	if rt.WriteResult(jsonOut, view, func(w io.Writer) { renderDoctorFixText(loc, w, rep) }) != clikit.ExitOK {
		return clikit.ExitGeneral
	}
	return code
}

func renderDoctorFixText(loc *i18n.Localizer, w io.Writer, rep engine.DoctorFixReport) {
	eff := clikit.EnsureLocalizer(loc)
	_, _ = fmt.Fprintln(w, eff.T(
		i18n.KeyCLIDoctorFixSummary,
		i18n.Bool("dry_run", rep.DryRun),
		i18n.Int("planned", rep.PlannedCount),
		i18n.Int("applied", rep.AppliedCount),
		i18n.Int("noop", rep.NoOpCount),
		i18n.Int("skipped", rep.SkippedCount),
		i18n.Int("failed", rep.FailedCount),
	))
	for _, act := range rep.Actions {
		msg := renderDoctorFixActionMessage(eff, act)
		if act.Subject != "" {
			_, _ = fmt.Fprintln(w, eff.T(
				i18n.KeyCLIDoctorFixActionLine,
				i18n.Str("status", act.Status.String()),
				i18n.Str("class", act.Class.String()),
				i18n.BoundStr("subject", security.SanitizePromptText(act.Subject)),
				i18n.BoundStr("message", msg),
			))
			continue
		}
		_, _ = fmt.Fprintln(w, eff.T(
			i18n.KeyCLIDoctorFixActionLineNoSub,
			i18n.Str("status", act.Status.String()),
			i18n.Str("class", act.Class.String()),
			i18n.BoundStr("message", msg),
		))
	}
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
		return security.SanitizePromptText(head)
	}
	return security.SanitizePromptText(act.Message)
}
