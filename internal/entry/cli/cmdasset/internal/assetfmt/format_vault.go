package assetfmt

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

type SagaResultView struct {
	OK                  bool                              `json:"ok"`
	Action              string                            `json:"action"`
	State               string                            `json:"state,omitzero"`
	NewRef              string                            `json:"new_ref,omitzero"`
	OldRef              string                            `json:"old_ref,omitzero"`
	Revision            algebraic.Option[engine.Revision] `json:"revision,omitzero"`
	OldDeleted          bool                              `json:"old_deleted,omitzero"`
	Compensated         bool                              `json:"compensated,omitzero"`
	UncertainDurability bool                              `json:"uncertain_durability,omitzero"`
	DoNotRetry          bool                              `json:"do_not_retry,omitzero"`
	Error               string                            `json:"error,omitzero"`
	ErrorCode           string                            `json:"error_code,omitzero"`
}

func RenderVaultStatus(rt *clikit.Runtime, store string, st engine.VaultStatus, jsonOut bool) int {
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, st, func(w io.Writer) {
		styler := rt.StdoutStyle(false)
		stores := termkit.SanitizeDisplay(strings.Join(st.KnownStores(), ","))
		stateText, modeSuffix := formatVaultStateAndMode(loc, st)
		styledState := styler.Paint(vaultStateRole(st), stateText)
		styledMode := styler.Muted(modeSuffix)
		detail := termkit.SanitizeDisplay(st.Detail())
		if store != "" {
			writeScopedVaultStatus(loc, w, termkit.SanitizeDisplay(store), styledState, detail, stores, styledMode)
			return
		}
		if detail != "" {
			_, _ = fmt.Fprintln(w, loc.T(
				i18n.KeyCLIVaultStatusDetail,
				i18n.BoundStr("state", styledState),
				i18n.BoundStr("stores", stores),
				i18n.BoundStr("detail", detail),
			)+styledMode)
			return
		}
		_, _ = fmt.Fprintln(w, loc.T(i18n.KeyCLIVaultStatus, i18n.BoundStr("state", styledState), i18n.BoundStr("stores", stores))+styledMode)
	})
}

func writeScopedVaultStatus(loc *i18n.Localizer, w io.Writer, store, stateText, detail, stores, modeSuffix string) {
	if detail != "" {
		_, _ = fmt.Fprintln(w, loc.T(
			i18n.KeyCLIVaultStoreStatusDetail,
			i18n.BoundStr("store", store),
			i18n.BoundStr("state", stateText),
			i18n.BoundStr("stores", stores),
			i18n.BoundStr("detail", detail),
		)+modeSuffix)
		return
	}
	_, _ = fmt.Fprintln(w, loc.T(
		i18n.KeyCLIVaultStoreStatus,
		i18n.BoundStr("store", store),
		i18n.BoundStr("state", stateText),
		i18n.BoundStr("stores", stores),
	)+modeSuffix)
}

func formatVaultStateAndMode(loc *i18n.Localizer, st engine.VaultStatus) (string, string) {
	mode, hasMode := st.UnlockMode().Get()
	if st.State() == engine.VaultStateLocked && hasMode && mode == engine.VaultUnlockModeKeyFile {
		return loc.T(i18n.KeyCLIVaultStateReadyKeyFile), ""
	}
	stateText := localizeVaultState(loc, st.State())
	modeSuffix := ""
	if hasMode && mode.IsValid() {
		modeSuffix = loc.T(i18n.KeyCLIVaultModeSuffix, i18n.Str("mode", mode.String()))
	}
	return stateText, modeSuffix
}

func localizeVaultState(loc *i18n.Localizer, state engine.VaultState) string {
	switch state {
	case engine.VaultStateLocked:
		return loc.T(i18n.KeyCLIVaultStateLocked)
	case engine.VaultStateUnlocked:
		return loc.T(i18n.KeyCLIVaultStateUnlocked)
	case engine.VaultStateUninitialized:
		return loc.T(i18n.KeyCLIVaultStateUninitialized)
	default:
		return state.String()
	}
}

type vaultActionView struct {
	OK     bool   `json:"ok"`
	Action string `json:"action"`
	Store  string `json:"store,omitzero"`
}

func vaultStateRole(st engine.VaultStatus) termstyle.Role {
	if isAutoUnlockKeyFileStandby(st) {
		return termstyle.RoleInfo
	}
	switch st.State() {
	case engine.VaultStateUnlocked:
		return termstyle.RoleSuccess
	case engine.VaultStateLocked, engine.VaultStateUninitialized:
		return termstyle.RoleWarn
	case engine.VaultStateInvalid:
		return termstyle.RoleError
	default:
		return termstyle.RoleError
	}
}

func doctorSeverityRole(sev engine.DoctorSeverity) termstyle.Role {
	switch sev {
	case engine.DoctorSeverityInfo:
		return termstyle.RoleInfo
	case engine.DoctorSeverityWarn:
		return termstyle.RoleWarn
	case engine.DoctorSeverityError:
		return termstyle.RoleErrorStrong
	case engine.DoctorSeverityInvalid:
		return termstyle.RoleNone
	default:
		return termstyle.RoleNone
	}
}

func RenderVaultActionOK(rt *clikit.Runtime, sub, store string, showSessionHint, jsonOut bool) int {
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, vaultActionView{OK: true, Action: "vault_" + sub, Store: store}, func(w io.Writer) {
		styler := rt.StdoutStyle(false)
		_, _ = fmt.Fprintln(w, styler.PaintUntrusted(termstyle.RoleSuccess, formatVaultActionOKText(loc, sub, store)))
		if sub == "unlock" && showSessionHint {
			_, _ = fmt.Fprintln(w, styler.Hint(loc.T(i18n.KeyCLIVaultUnlockSessionHint)))
		}
	})
}

func formatVaultActionOKText(loc *i18n.Localizer, sub, store string) string {
	switch sub {
	case "init":
		if store != "" {
			return loc.T(i18n.KeyCLIVaultInitStoreOK, i18n.BoundStr("store", store))
		}
		return loc.T(i18n.KeyCLIVaultInitOK)
	case "unlock":
		if store != "" {
			return loc.T(i18n.KeyCLIVaultUnlockStoreOK, i18n.BoundStr("store", store))
		}
		return loc.T(i18n.KeyCLIVaultUnlockOK)
	default:
		if store != "" {
			return loc.T(i18n.KeyCLIVaultActionStoreOK, i18n.Str("action", sub), i18n.BoundStr("store", store))
		}
		return loc.T(i18n.KeyCLIVaultActionOK, i18n.Str("action", sub))
	}
}

func RenderVaultLocked(rt *clikit.Runtime, store string, jsonOut bool) int {
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, vaultActionView{OK: true, Action: "vault_lock", Store: store}, func(w io.Writer) {
		styler := rt.StdoutStyle(false)
		if store != "" {
			_, _ = fmt.Fprintln(w, styler.PaintUntrusted(termstyle.RoleSuccess, loc.T(i18n.KeyCLIVaultLockedStore, i18n.BoundStr("store", store))))
			return
		}
		_, _ = fmt.Fprintln(w, styler.PaintUntrusted(termstyle.RoleSuccess, loc.T(i18n.KeyCLIVaultLocked)))
	})
}

func RenderVaultDoctor(rt *clikit.Runtime, rep engine.CredentialDoctorRep, jsonOut bool) int {
	code := clikit.ExitOK
	if !rep.Healthy {
		code = clikit.ExitGeneral
	}
	loc := rt.Loc()
	if rt.WriteResult(jsonOut, rep, func(w io.Writer) {
		styler := rt.StdoutStyle(false)
		healthText := styler.ErrorStrong(loc.T(i18n.KeyCLIVaultHealthBad))
		if rep.Healthy {
			healthText = styler.Success(loc.T(i18n.KeyCLIVaultHealthOK))
		}
		visible := filterStandbyKeyFileFindings(rep.Findings, rep.VaultStatus, rep.StoreStatuses)
		_, _ = fmt.Fprintln(w, loc.T(
			i18n.KeyCLIVaultDoctorSummary,
			i18n.BoundStr("healthy", healthText),
			i18n.Int("refs", rep.ReferencedCount),
			i18n.Int("findings", len(visible)),
		))
		writeStoreStatuses(loc, styler, w, rep.StoreStatuses)
		for _, f := range visible {
			writeVaultDoctorFinding(loc, styler, w, f)
		}
	}) != clikit.ExitOK {
		return clikit.ExitGeneral
	}
	return code
}

func isAutoUnlockKeyFileStandby(st engine.VaultStatus) bool {
	mode, ok := st.UnlockMode().Get()
	return ok && mode.IsValid() && st.State() == engine.VaultStateLocked && mode == engine.VaultUnlockModeKeyFile
}

func filterStandbyKeyFileFindings(findings []engine.DoctorFinding, primary algebraic.Option[engine.VaultStatus], stores map[string]engine.VaultStatus) []engine.DoctorFinding {
	visible := make([]engine.DoctorFinding, 0, len(findings))
	for _, f := range findings {
		if isStandbyKeyFileVaultLocked(f, primary, stores) {
			continue
		}
		visible = append(visible, f)
	}
	return visible
}

func isStandbyKeyFileVaultLocked(f engine.DoctorFinding, primary algebraic.Option[engine.VaultStatus], stores map[string]engine.VaultStatus) bool {
	if f.Code != "vault_locked" {
		return false
	}
	if subj := strings.TrimSpace(f.Subject); subj != "" {
		st, ok := stores[subj]
		return ok && isAutoUnlockKeyFileStandby(st)
	}
	if st, ok := primary.Get(); ok && isAutoUnlockKeyFileStandby(st) {
		return true
	}
	if len(stores) == 1 {
		for _, st := range stores {
			return isAutoUnlockKeyFileStandby(st)
		}
	}
	return false
}

func writeStoreStatuses(loc *i18n.Localizer, styler termstyle.Styler, w io.Writer, statuses map[string]engine.VaultStatus) {
	for _, name := range slices.Sorted(maps.Keys(statuses)) {
		st := statuses[name]
		stateText, modeSuffix := formatVaultStateAndMode(loc, st)
		styledState := styler.Paint(vaultStateRole(st), stateText)
		styledMode := styler.Muted(modeSuffix)
		cleanName := termkit.SanitizeDisplay(name)
		if detail := strings.TrimSpace(st.Detail()); detail != "" {
			_, _ = fmt.Fprintln(w, loc.T(
				i18n.KeyCLIDoctorStoreLineDetail,
				i18n.BoundStr("store", cleanName),
				i18n.BoundStr("state", styledState),
				i18n.BoundStr("detail", security.SanitizePromptText(detail)),
			)+styledMode)
			continue
		}
		_, _ = fmt.Fprintln(w, loc.T(
			i18n.KeyCLIDoctorStoreLine,
			i18n.BoundStr("store", cleanName),
			i18n.BoundStr("state", styledState),
		)+styledMode)
	}
}

func writeVaultDoctorFinding(loc *i18n.Localizer, styler termstyle.Styler, w io.Writer, f engine.DoctorFinding) {
	msgText := security.SanitizePromptText(f.Message)
	if msg, ok := f.Localized.Get(); ok && msg.IsValid() {
		head := loc.Render(msg)
		if f.Cause != nil {
			if tail := loc.RenderError(f.Cause); tail != "" {
				head = loc.T(domi18n.KeyCommonErrorJoin, i18n.BoundStr("head", head), i18n.BoundStr("tail", tail))
			}
		}
		msgText = security.SanitizePromptText(head)
	}
	sevLabel := styler.Paint(doctorSeverityRole(f.Severity), vaultDoctorSeverityLabel(loc, f.Severity))
	cleanCode := termkit.SanitizeDisplay(f.Code)
	if f.Subject != "" {
		_, _ = fmt.Fprintln(w, loc.T(
			i18n.KeyCLIDoctorFindingLineSubj,
			i18n.BoundStr("severity", sevLabel),
			i18n.BoundStr("code", cleanCode),
			i18n.BoundStr("subject", termkit.SanitizeDisplay(f.Subject)),
			i18n.BoundStr("message", msgText),
		))
		return
	}
	_, _ = fmt.Fprintln(w, loc.T(
		i18n.KeyCLIDoctorFindingLine,
		i18n.BoundStr("severity", sevLabel),
		i18n.BoundStr("code", cleanCode),
		i18n.BoundStr("message", msgText),
	))
}

func vaultDoctorSeverityLabel(loc *i18n.Localizer, sev engine.DoctorSeverity) string {
	switch sev {
	case engine.DoctorSeverityInfo:
		return loc.T(i18n.KeyCLIDoctorSevInfo)
	case engine.DoctorSeverityWarn:
		return loc.T(i18n.KeyCLIDoctorSevWarn)
	case engine.DoctorSeverityError:
		return loc.T(i18n.KeyCLIDoctorSevError)
	default:
		return sev.String()
	}
}

func RenderVaultRefs(rt *clikit.Runtime, ref secret.Ref, refs []inventory.SecretReference, jsonOut bool) int {
	type view struct {
		OK         bool                        `json:"ok"`
		Ref        secret.Ref                  `json:"ref"`
		References []inventory.SecretReference `json:"references"`
	}
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, view{OK: true, Ref: ref, References: refs}, func(w io.Writer) {
		summary := loc.T(i18n.KeyCLIVaultRefsSummary, i18n.BoundStr("ref", ref.String()), i18n.Int("count", len(refs)))
		_, _ = fmt.Fprintln(w, rt.StdoutStyle(false).PaintUntrusted(termstyle.RoleHeading, summary))
		for _, r := range refs {
			_, _ = fmt.Fprintf(w, "  %s owner=%s\n", termkit.SanitizeDisplay(string(r.Location)), termkit.SanitizeDisplay(r.OwnerID))
		}
	})
}

func RenderVaultDeleted(rt *clikit.Runtime, ref secret.Ref, jsonOut bool) int {
	type view struct {
		OK      bool       `json:"ok"`
		Deleted secret.Ref `json:"deleted"`
	}
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, view{OK: true, Deleted: ref}, func(w io.Writer) {
		_, _ = fmt.Fprintln(w, rt.StdoutStyle(false).PaintUntrusted(termstyle.RoleSuccess, loc.T(i18n.KeyCLIVaultDeleted, i18n.BoundStr("ref", ref.String()))))
	})
}

func RenderVaultGC(rt *clikit.Runtime, res engine.GCUnreferencedResult, jsonOut bool) int {
	type view struct {
		OK       bool                    `json:"ok"`
		Deleted  []secret.Ref            `json:"deleted,omitzero"`
		Retained []engine.RetainedSecret `json:"retained,omitzero"`
		Missing  []secret.Ref            `json:"missing,omitzero"`
	}
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, view{OK: true, Deleted: res.Deleted, Retained: res.Retained, Missing: res.Missing}, func(w io.Writer) {
		msg := loc.T(
			i18n.KeyCLIVaultGCComplete,
			i18n.Int("deleted", len(res.Deleted)),
			i18n.Int("retained", len(res.Retained)),
			i18n.Int("missing", len(res.Missing)),
		)
		_, _ = fmt.Fprintln(w, rt.StdoutStyle(false).PaintUntrusted(termstyle.RoleSuccess, msg))
	})
}

func RenderVaultEnrolled(rt *clikit.Runtime, res engine.EnrollEncryptedPrivateKeyResult, jsonOut bool) int {
	type view struct {
		OK            bool                     `json:"ok"`
		IdentityID    inventory.IdentityID     `json:"identity_id"`
		Fingerprint   inventory.KeyFingerprint `json:"fingerprint"`
		PassphraseRef secret.Ref               `json:"passphrase_ref"`
		Revision      engine.Revision          `json:"revision"`
	}
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, view{
		OK: true, IdentityID: res.Identity().ID(), Fingerprint: res.Fingerprint(),
		PassphraseRef: res.PassphraseRef(), Revision: res.Revision(),
	}, func(w io.Writer) {
		msg := loc.T(
			i18n.KeyCLIVaultEnrolled,
			i18n.BoundStr("identity", res.Identity().ID().String()),
			i18n.BoundStr("fingerprint", res.Fingerprint().String()),
			i18n.BoundStr("ref", res.PassphraseRef().String()),
			i18n.BoundStr("revision", termkit.ShortRevision(res.Revision().String())),
		)
		_, _ = fmt.Fprintln(w, rt.StdoutStyle(false).PaintUntrusted(termstyle.RoleSuccess, msg))
	})
}

func RenderSagaResult(rt *clikit.Runtime, action string, res engine.SagaResult, runErr error, jsonOut bool) int {
	uncertainDur := res.IsUncertainDurability() || errors.Is(runErr, engine.ErrUncertainDurability)
	uncertainFail := res.IsFailedUncertain() || errors.Is(runErr, engine.ErrOutcomeUnknown)
	if runErr != nil && !res.IsValid() && !uncertainDur && !uncertainFail {
		return rt.Fail(clikit.ExitGeneral, jsonOut, runErr)
	}
	completed := !res.IsValid() || res.StateKind() == fsm.VaultSagaKindCompleted
	ok := runErr == nil && completed && !uncertainDur && !uncertainFail
	code := clikit.ExitOK
	if !ok {
		code = clikit.ExitGeneral
	}
	loc := rt.Loc()
	v := buildSagaResultView(loc, action, res, runErr, ok, uncertainDur, uncertainFail)
	if rt.WriteResult(jsonOut, v, func(w io.Writer) {
		writeSagaResultText(rt, loc, w, v, runErr)
	}) != clikit.ExitOK {
		return clikit.ExitGeneral
	}
	return code
}

func buildSagaResultView(loc *i18n.Localizer, action string, res engine.SagaResult, runErr error, ok, uncertainDur, uncertainFail bool) SagaResultView {
	v := SagaResultView{
		OK:                  ok,
		Action:              action,
		Revision:            res.Revision(),
		OldDeleted:          res.OldDeleted(),
		Compensated:         res.Compensated(),
		UncertainDurability: uncertainDur,
		DoNotRetry:          uncertainDur || uncertainFail,
	}
	if res.IsValid() {
		v.State = res.StateKind().String()
	}
	if res.NewRef().IsValid() {
		v.NewRef = res.NewRef().String()
	}
	if oldRef, hasOld := res.OldRef().Get(); hasOld && oldRef.IsValid() {
		v.OldRef = oldRef.String()
	}
	if runErr != nil {
		v.Error = loc.RenderError(runErr)
		v.ErrorCode = clikit.ClassifyErrorCode(runErr)
	}
	return v
}

func writeSagaResultText(rt *clikit.Runtime, loc *i18n.Localizer, w io.Writer, v SagaResultView, runErr error) {
	actionLabel := localizeSagaAction(loc, v.Action)
	role := termstyle.RoleSuccess
	if !v.OK {
		role = termstyle.RoleError
		if v.DoNotRetry {
			role = termstyle.RoleWarn
		}
	}
	line := loc.T(
		i18n.KeyCLIVaultSagaResult,
		i18n.BoundStr("action", actionLabel),
		i18n.Str("state", v.State),
		i18n.BoundStr("new_ref", v.NewRef),
		i18n.BoundStr("old_deleted", localizeYesNo(loc, v.OldDeleted)),
		i18n.BoundStr("compensated", localizeYesNo(loc, v.Compensated)),
	)
	_, _ = fmt.Fprintln(w, rt.StdoutStyle(false).PaintUntrusted(role, line))
	if v.DoNotRetry {
		rt.WriteErr(loc.T(i18n.KeyCLIVaultSagaUncertain, i18n.BoundStr("action", actionLabel)))
	}
	if runErr != nil {
		rt.WriteErr(loc.RenderError(runErr))
		rt.WriteErrorHints(runErr)
	}
}

func localizeSagaAction(loc *i18n.Localizer, action string) string {
	switch action {
	case "enroll_password":
		return loc.T(i18n.KeyCLIVaultActEnrollPassword)
	case "set_node_privilege":
		return loc.T(i18n.KeyCLIVaultActSetNodePrivilege)
	case "rotate_secret":
		return loc.T(i18n.KeyCLIVaultActRotateSecret)
	default:
		return action
	}
}

func localizeYesNo(loc *i18n.Localizer, v bool) string {
	if v {
		return loc.T(i18n.KeyCLIHostsValYes)
	}
	return loc.T(i18n.KeyCLIHostsValNo)
}
