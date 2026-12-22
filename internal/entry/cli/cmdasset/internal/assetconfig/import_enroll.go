package assetconfig

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetfmt"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type configImportEnrollClient interface {
	ImportWithPasswordEnroll(ctx context.Context, req engine.ImportEnrollRequest) (engine.ImportEnrollResult, error)
}

var _ configImportEnrollClient = (*engine.InventoryFacade)(nil)

func validateImportEnrollArgs(out importArgs) error {
	if out.targetStoreSet && !out.enrollPasswords {
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIConfigImportStoreRequiresEnroll)
	}
	if !out.enrollPasswords {
		return nil
	}
	if out.targetStoreSet && strings.TrimSpace(out.targetStore) == "" {
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--store"), i18n.BoundStr("value", out.targetStore))
	}
	if out.followIncludes {
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIMutuallyExclusiveFlags, i18n.Str("flag_a", "--enroll-passwords"), i18n.Str("flag_b", "--follow-includes"))
	}
	if out.format != "" && out.format != "csv" && out.format != "xlsx" {
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIInvalidFlagValueEnum,
			i18n.Str("flag", "--format"), i18n.Str("allowed", "csv|xlsx"), i18n.BoundStr("value", out.format))
	}
	return nil
}

func runConfigImportEnroll(ctx context.Context, rt *clikit.Runtime, parsed importArgs, req engine.ImportRequest, jsonOut bool) int {
	if req.Format != "csv" && req.Format != "xlsx" {
		return rt.Fail(clikit.ExitUsage, jsonOut, i18n.EF(clikit.ErrUsage, i18n.KeyCLIInvalidFlagValueEnum,
			i18n.Str("flag", "--format"), i18n.Str("allowed", "csv|xlsx"), i18n.BoundStr("value", req.Format)))
	}
	initOpts := rt.EffectiveInitOptionsFromCommon(parsed.common)
	if initOpts.PolicyProfile == engine.PolicyProfileStrictAgent {
		return rt.Fail(clikit.ExitSSHError, jsonOut, engine.ErrAuthorizationDenied)
	}
	enrollReq := engine.ImportEnrollRequest{
		Format:               req.Format,
		SourceName:           req.SourceName,
		FilePath:             req.FilePath,
		Reader:               req.Reader,
		SymlinkPolicy:        req.SymlinkPolicy,
		SyncMode:             req.SyncMode,
		SyncScope:            req.SyncScope,
		MergePolicy:          req.MergePolicy,
		IgnoreUnknownColumns: req.IgnoreUnknownColumns,
		ColumnMap:            req.ColumnMap,
		DefaultProfiles:      req.DefaultProfiles,
		DefaultIdentity:      req.DefaultIdentity,
		DefaultAuthKind:      req.DefaultAuthKind,
		DefaultUser:          req.DefaultUser,
		Sheet:                req.Sheet,
		TargetStore:          strings.TrimSpace(parsed.targetStore),
		PlanOnly:             parsed.planOnly,
		DryRun:               parsed.dryRun,
		ExpectedRevision:     req.ExpectedRevision,
		ScopeSummary:         req.ScopeSummary,
	}
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(clients clikit.EngineClients) int {
		client, err := clikit.RequireCap[configImportEnrollClient](clients.Inventory, "ConfigImportEnrollClient")
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		res, runErr := client.ImportWithPasswordEnroll(ctx, enrollReq)
		return renderImportEnrollResult(rt, enrollReq, res, runErr, jsonOut)
	})
}

type importEnrollResultView struct {
	OK                  bool                                       `json:"ok"`
	PlanOnly            bool                                       `json:"plan_only,omitzero"`
	DryRun              bool                                       `json:"dry_run,omitzero"`
	Applied             bool                                       `json:"applied"`
	TargetStore         string                                     `json:"target_store"`
	BaseRevision        algebraic.Option[engine.Revision]          `json:"base_revision,omitzero"`
	Revision            algebraic.Option[engine.Revision]          `json:"revision,omitzero"`
	Durability          algebraic.Option[engine.DurabilityOutcome] `json:"durability,omitzero"`
	PasswordsToEnroll   int                                        `json:"passwords_to_enroll"`
	EnrolledPasswords   int                                        `json:"enrolled_passwords"`
	ReusedPasswords     int                                        `json:"reused_passwords"`
	OldSecretsDeleted   int                                        `json:"old_secrets_deleted,omitzero"`
	Compensated         bool                                       `json:"compensated,omitzero"`
	UncertainDurability bool                                       `json:"uncertain_durability,omitzero"`
	DoNotRetry          bool                                       `json:"do_not_retry,omitzero"`
	Error               string                                     `json:"error,omitzero"`
	Report              inventory.ImportReport                     `json:"report"`
}

func renderImportEnrollResult(rt *clikit.Runtime, req engine.ImportEnrollRequest, res engine.ImportEnrollResult, runErr error, jsonOut bool) int {
	uncertainDur := res.UncertainDurability() || errors.Is(runErr, engine.ErrUncertainDurability)
	doNotRetry := res.DoNotRetry() || uncertainDur || errors.Is(runErr, engine.ErrOutcomeUnknown)
	if runErr != nil && !res.IsValid() && !uncertainDur && !doNotRetry {
		code := clikit.ExitGeneral
		if errors.Is(runErr, engine.ErrAuthorizationDenied) {
			code = clikit.ExitSSHError
		}
		return rt.Fail(code, jsonOut, runErr)
	}
	ok := runErr == nil && res.IsValid() && !uncertainDur && !doNotRetry
	exitCode := clikit.ExitOK
	if !ok {
		exitCode = clikit.ExitGeneral
		if errors.Is(runErr, engine.ErrAuthorizationDenied) {
			exitCode = clikit.ExitSSHError
		}
	}
	loc := rt.Loc()
	view := importEnrollResultView{
		OK:                  ok,
		PlanOnly:            req.PlanOnly,
		DryRun:              req.DryRun,
		TargetStore:         req.TargetStore,
		UncertainDurability: uncertainDur,
		DoNotRetry:          doNotRetry,
	}
	if res.IsValid() {
		view.PlanOnly = res.PlanOnly()
		view.DryRun = res.DryRun()
		view.Applied = res.Applied()
		view.TargetStore = res.TargetStore()
		view.BaseRevision = res.BaseRevision()
		view.Revision = res.Revision()
		view.Durability = res.Durability()
		view.PasswordsToEnroll = res.PasswordsToEnroll()
		view.EnrolledPasswords = res.EnrolledPasswords()
		view.ReusedPasswords = res.ReusedPasswords()
		view.OldSecretsDeleted = res.OldSecretsDeleted()
		view.Compensated = res.Compensated()
		view.Report = res.Report()
	}
	if runErr != nil {
		view.Error = loc.RenderError(runErr)
	}
	isSync := req.SyncMode != inventory.ImportSyncAddOnly
	if rt.WriteResult(jsonOut, view, func(w io.Writer) {
		writeImportEnrollText(loc, w, view, isSync, runErr)
	}) != clikit.ExitOK {
		return clikit.ExitGeneral
	}
	if view.Applied && view.EnrolledPasswords > 0 && req.FilePath.IsSome() && rt.Stderr != nil {
		_, _ = fmt.Fprintln(rt.Stderr, loc.T(i18n.KeyCLIConfigImportEnrollCleanupHint))
	}
	return exitCode
}

func writeImportEnrollText(loc *i18n.Localizer, w io.Writer, view importEnrollResultView, isSync bool, runErr error) {
	rev := algebraic.Zero[engine.Revision]()
	if r, ok := view.Revision.Get(); ok {
		rev = r
	} else if br, ok := view.BaseRevision.Get(); ok {
		rev = br
	}
	labelKey := i18n.KeyCLIConfigImportLabelImport
	switch {
	case view.PlanOnly:
		labelKey = i18n.KeyCLIConfigImportLabelPlan
	case isSync:
		labelKey = i18n.KeyCLIConfigImportLabelSync
	}
	mode := assetfmt.ImportRenderNoChanges
	switch {
	case view.PlanOnly:
		mode = assetfmt.ImportRenderPlan
	case view.DryRun:
		mode = assetfmt.ImportRenderDryRun
	case runErr != nil && !view.Applied:
		mode = assetfmt.ImportRenderFailed
	case view.Applied:
		mode = assetfmt.ImportRenderApplied
	}
	assetfmt.RenderImportReportTextWithMode(loc, w, labelKey, mode, rev, view.Report)
	if view.PlanOnly || view.DryRun {
		_, _ = fmt.Fprintln(w, loc.T(i18n.KeyCLIConfigImportEnrollPlanLine,
			i18n.Int("count", view.PasswordsToEnroll), i18n.BoundStr("store", view.TargetStore)))
	} else if view.Applied || view.ReusedPasswords > 0 {
		_, _ = fmt.Fprintln(w, loc.T(i18n.KeyCLIConfigImportEnrollDoneLine,
			i18n.Int("enrolled", view.EnrolledPasswords),
			i18n.Int("reused", view.ReusedPasswords),
			i18n.Int("deleted", view.OldSecretsDeleted),
			i18n.BoundStr("store", view.TargetStore)))
	}
	if view.Compensated {
		_, _ = fmt.Fprintln(w, loc.T(i18n.KeyCLIConfigImportEnrollCompensated))
	}
	if view.UncertainDurability || view.DoNotRetry {
		_, _ = fmt.Fprintln(w, loc.T(i18n.KeyCLIConfigImportEnrollUncertain))
	}
	if runErr != nil {
		_, _ = fmt.Fprintln(w, view.Error)
	}
}
