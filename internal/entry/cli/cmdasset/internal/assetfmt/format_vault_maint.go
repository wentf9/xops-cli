package assetfmt

import (
	"fmt"
	"io"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

type vaultReportView[T any] struct {
	OK     bool   `json:"ok"`
	Action string `json:"action"`
	Store  string `json:"store,omitzero"`
	Report T      `json:"report"`
}

func RenderVaultInspect(rt *clikit.Runtime, store string, rep engine.VaultInspectReport, jsonOut bool) int {
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, vaultReportView[engine.VaultInspectReport]{OK: true, Action: "vault_inspect", Store: store, Report: rep}, func(w io.Writer) {
		st := rt.StdoutStyle(false)
		role := termstyle.RoleHeading
		if rep.CorruptItems() > 0 {
			role = termstyle.RoleError
		} else if rep.OrphanTempFiles() > 0 || rep.StaleReencryptDirs() > 0 {
			role = termstyle.RoleWarn
		}
		summary := loc.T(
			i18n.KeyCLIVaultInspectSummary,
			i18n.Uint64("version", uint64(rep.FormatVersion())),
			i18n.Str("mode", rep.UnlockMode().String()),
			i18n.Uint64("generation", rep.Generation()),
			i18n.Uint64("items", rep.ItemCount()),
			i18n.Uint64("corrupt", rep.CorruptItems()),
			i18n.Uint64("orphans", rep.OrphanTempFiles()),
			i18n.Uint64("stale_dirs", rep.StaleReencryptDirs()),
		)
		_, _ = fmt.Fprintln(w, st.PaintUntrusted(role, summary))
		if rep.KDF() != "" || rep.KDFIsolation() != "" {
			iso := rep.KDFIsolation()
			if iso == "" {
				iso = "in_process"
			}
			kdfName := rep.KDF()
			if kdfName == "" {
				kdfName = "-"
			}
			kdfLine := loc.T(
				i18n.KeyCLIVaultInspectKDF,
				i18n.Str("kdf", kdfName),
				i18n.Uint64("time", uint64(rep.KDFTime())),
				i18n.Uint64("memory", uint64(rep.KDFMemoryKiB())),
				i18n.Uint64("threads", uint64(rep.KDFThreads())),
				i18n.Str("isolation", iso),
			)
			_, _ = fmt.Fprintln(w, st.PaintUntrusted(termstyle.RoleMuted, kdfLine))
		}
	})
}

func RenderVaultRewrap(rt *clikit.Runtime, res engine.VaultRewrapCallResult, jsonOut bool) int {
	type view struct {
		OK           bool                     `json:"ok"`
		Action       string                   `json:"action"`
		Store        string                   `json:"store,omitzero"`
		ConfigSynced bool                     `json:"config_synced"`
		Report       engine.VaultRewrapReport `json:"report"`
	}
	loc := rt.Loc()
	rep := res.Report
	return rt.WriteResult(jsonOut, view{
		OK: true, Action: "vault_rewrap", Store: res.Store, ConfigSynced: res.ConfigSynced, Report: rep,
	}, func(w io.Writer) {
		msg := loc.T(
			i18n.KeyCLIVaultRewrapOK,
			i18n.Str("from", rep.PreviousUnlockMode().String()),
			i18n.Str("to", rep.UnlockMode().String()),
			i18n.Uint64("generation", rep.Generation()),
			i18n.BoundStr("config_synced", localizeYesNo(loc, res.ConfigSynced)),
		)
		_, _ = fmt.Fprintln(w, rt.StdoutStyle(false).PaintUntrusted(termstyle.RoleSuccess, msg))
	})
}

func RenderVaultReencrypt(rt *clikit.Runtime, store string, rep engine.VaultReencryptReport, jsonOut bool) int {
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, vaultReportView[engine.VaultReencryptReport]{OK: true, Action: "vault_reencrypt", Store: store, Report: rep}, func(w io.Writer) {
		role := termstyle.RoleSuccess
		if rep.DryRun() {
			role = termstyle.RoleMuted
		}
		msg := loc.T(
			i18n.KeyCLIVaultReencryptOK,
			i18n.Uint64("from", rep.PreviousGeneration()),
			i18n.Uint64("to", rep.NewGeneration()),
			i18n.Uint64("items", rep.ReencryptedItems()),
			i18n.BoundStr("dry_run", localizeYesNo(loc, rep.DryRun())),
		)
		_, _ = fmt.Fprintln(w, rt.StdoutStyle(false).PaintUntrusted(role, msg))
	})
}

func RenderVaultClone(rt *clikit.Runtime, store string, rep engine.VaultCloneReport, jsonOut bool) int {
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, vaultReportView[engine.VaultCloneReport]{OK: true, Action: "vault_clone", Store: store, Report: rep}, func(w io.Writer) {
		msg := loc.T(
			i18n.KeyCLIVaultCloneOK,
			i18n.BoundStr("dest", rep.DestDir().String()),
			i18n.Uint64("generation", rep.Generation()),
			i18n.Uint64("items", rep.CopiedItems()),
			i18n.Uint64("verified", rep.VerifiedFiles()),
		)
		_, _ = fmt.Fprintln(w, rt.StdoutStyle(false).PaintUntrusted(termstyle.RoleSuccess, msg))
	})
}

func RenderVaultRestore(rt *clikit.Runtime, store string, rep engine.VaultRestoreReport, jsonOut bool) int {
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, vaultReportView[engine.VaultRestoreReport]{OK: true, Action: "vault_restore", Store: store, Report: rep}, func(w io.Writer) {
		msg := loc.T(
			i18n.KeyCLIVaultRestoreOK,
			i18n.BoundStr("src", rep.SourceDir().String()),
			i18n.Uint64("generation", rep.Generation()),
			i18n.Uint64("items", rep.RestoredItems()),
			i18n.Uint64("verified", rep.VerifiedFiles()),
		)
		_, _ = fmt.Fprintln(w, rt.StdoutStyle(false).PaintUntrusted(termstyle.RoleSuccess, msg))
	})
}

func RenderVaultPrune(rt *clikit.Runtime, store string, rep engine.VaultPruneReport, jsonOut bool) int {
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, vaultReportView[engine.VaultPruneReport]{OK: true, Action: "vault_prune", Store: store, Report: rep}, func(w io.Writer) {
		role := termstyle.RoleSuccess
		if rep.DryRun() {
			role = termstyle.RoleMuted
		}
		msg := loc.T(
			i18n.KeyCLIVaultPruneOK,
			i18n.BoundStr("dry_run", localizeYesNo(loc, rep.DryRun())),
			i18n.Uint64("temp_files", rep.RemovedTempFiles()),
			i18n.Uint64("reencrypt_dirs", rep.RemovedReencryptDirs()),
			i18n.Uint64("active_locks", rep.SkippedActiveLocks()),
			i18n.Str("bytes", termkit.FormatIECUint64(rep.ReclaimedBytes())),
		)
		_, _ = fmt.Fprintln(w, rt.StdoutStyle(false).PaintUntrusted(role, msg))
	})
}

func optionalRevDisplay(rev engine.Revision) (algebraic.Option[engine.Revision], string) {
	if !rev.IsValid() {
		return algebraic.None[engine.Revision](), ""
	}
	return algebraic.Some(rev), termkit.ShortRevision(rev.String())
}

func RenderEnrollTOTP(rt *clikit.Runtime, res engine.EnrollTOTPResult, jsonOut bool) int {
	type view struct {
		OK            bool                              `json:"ok"`
		Action        string                            `json:"action"`
		IdentityID    string                            `json:"identity_id"`
		SecretRef     string                            `json:"secret_ref"`
		RuleName      string                            `json:"rule_name,omitzero"`
		PromptPattern string                            `json:"prompt_pattern,omitzero"`
		Revision      algebraic.Option[engine.Revision] `json:"revision,omitzero"`
	}
	ruleName, pattern := "", ""
	if r := res.Rule(); r != nil {
		ruleName, pattern = r.Name(), r.PromptPattern()
	}
	revOpt, revStr := optionalRevDisplay(res.Revision())
	v := view{
		OK: true, Action: "enroll_totp", IdentityID: res.Identity().ID().String(), SecretRef: res.SecretRef().String(),
		RuleName: ruleName, PromptPattern: pattern, Revision: revOpt,
	}
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, v, func(w io.Writer) {
		msg := loc.T(
			i18n.KeyCLIVaultEnrollTOTPOK,
			i18n.BoundStr("identity", v.IdentityID),
			i18n.BoundStr("ref", v.SecretRef),
			i18n.BoundStr("rev", revStr),
		)
		_, _ = fmt.Fprintln(w, rt.StdoutStyle(false).PaintUntrusted(termstyle.RoleSuccess, msg))
	})
}

func RenderEnrollChallenge(rt *clikit.Runtime, res engine.EnrollChallengeResult, jsonOut bool) int {
	type view struct {
		OK            bool                              `json:"ok"`
		Action        string                            `json:"action"`
		IdentityID    string                            `json:"identity_id"`
		RuleKind      string                            `json:"rule_kind"`
		RuleName      string                            `json:"rule_name,omitzero"`
		PromptPattern string                            `json:"prompt_pattern,omitzero"`
		Revision      algebraic.Option[engine.Revision] `json:"revision,omitzero"`
	}
	ruleKind, ruleName, pattern := "", "", ""
	if r := res.Rule(); r != nil {
		ruleKind, ruleName, pattern = r.Kind().String(), r.Name(), r.PromptPattern()
	}
	revOpt, revStr := optionalRevDisplay(res.Mutation().Revision())
	v := view{
		OK: true, Action: "enroll_challenge", IdentityID: res.Identity().ID().String(), RuleKind: ruleKind,
		RuleName: ruleName, PromptPattern: pattern, Revision: revOpt,
	}
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, v, func(w io.Writer) {
		msg := loc.T(
			i18n.KeyCLIVaultEnrollChallengeOK,
			i18n.BoundStr("identity", v.IdentityID),
			i18n.Str("kind", v.RuleKind),
			i18n.BoundStr("rev", revStr),
		)
		_, _ = fmt.Fprintln(w, rt.StdoutStyle(false).PaintUntrusted(termstyle.RoleSuccess, msg))
	})
}
