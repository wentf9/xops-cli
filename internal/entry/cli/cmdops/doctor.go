package cmdops

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/cliflag"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/clispec"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdops/internal/opsfmt"
	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

type inventoryDoctorClient interface {
	InventoryDoctor(ctx context.Context, req engine.InventoryDoctorRequest) (engine.InventoryDoctorRep, error)
}

type vaultDoctorClient interface {
	VaultDoctor(ctx context.Context, req engine.VaultDoctorRequest) (engine.CredentialDoctorRep, error)
}

var (
	_ inventoryDoctorClient = (*engine.InventoryFacade)(nil)
	_ vaultDoctorClient     = (*engine.VaultFacade)(nil)
)

type doctorArgs struct {
	common         clikit.CommonFlags
	scope          string
	checkVault     bool
	checkKeys      bool
	skipVaultProbe bool
	fix            bool
	dryRun         bool
	yes            bool
	store          string
	classes        []engine.DoctorFixClass
	expRevRaw      string
}

type doctorAggregateView struct {
	OK           bool                        `json:"ok"`
	Healthy      bool                        `json:"healthy"`
	Scope        string                      `json:"scope"`
	Inventory    *engine.InventoryDoctorRep  `json:"inventory,omitzero"`
	Vault        *engine.CredentialDoctorRep `json:"vault,omitzero"`
	VaultNote    string                      `json:"vault_note,omitzero"`
	vaultNoteKey domi18n.MessageID
}

func RunDoctor(ctx context.Context, rt *clikit.Runtime, args []string) int {
	parsed, err := parseDoctorArgs(args)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSONForSpec(clispec.Doctor(), args), err)
	}
	rt = rt.WithCommon(parsed.common)
	if parsed.common.ShowHelp {
		_, _ = io.WriteString(rt.Stdout, DoctorHelpText(rt.Loc()))
		return clikit.ExitOK
	}
	jsonOut := rt.EffectiveJSONFromCommon(parsed.common)
	initOpts := rt.EffectiveInitOptionsFromCommon(parsed.common)
	docRT := *rt
	docRT.SuppressLegacyHint = true
	return docRT.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(clients clikit.EngineClients) int {
		if parsed.fix {
			return executeDoctorFix(ctx, &docRT, clients, parsed, jsonOut)
		}
		return executeDoctor(ctx, &docRT, clients, parsed, jsonOut)
	})
}

func executeDoctor(ctx context.Context, rt *clikit.Runtime, clients clikit.EngineClients, parsed doctorArgs, jsonOut bool) int {
	view := doctorAggregateView{OK: true, Healthy: true, Scope: parsed.scope}
	if parsed.scope == "all" || parsed.scope == "inventory" {
		invClient, err := clikit.RequireCap[inventoryDoctorClient](clients.Inventory, "InventoryDoctorClient")
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		rep, err := invClient.InventoryDoctor(ctx, engine.InventoryDoctorRequest{
			CheckVaultSecrets:        parsed.checkVault,
			CheckPrivateKeys:         parsed.checkKeys,
			LegacyConfigDetectedPath: strings.TrimSpace(rt.LegacyConfigHintPath),
		})
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		view.Inventory = &rep
		if !rep.Healthy {
			view.Healthy = false
		}
	}
	if parsed.scope == "all" || parsed.scope == "vault" {
		if code := runVaultDoctorSection(ctx, rt, clients, parsed, &view, jsonOut); code != clikit.ExitOK {
			return code
		}
	}
	code := clikit.ExitOK
	if !view.Healthy {
		code = clikit.ExitGeneral
	}
	loc := rt.Loc()
	st := rt.StdoutStyle(false)
	if rt.WriteResult(jsonOut, view, func(w io.Writer) { renderDoctorText(loc, st, w, view) }) != clikit.ExitOK {
		return clikit.ExitGeneral
	}
	return code
}

func runVaultDoctorSection(ctx context.Context, rt *clikit.Runtime, clients clikit.EngineClients, parsed doctorArgs, view *doctorAggregateView, jsonOut bool) int {
	vClient, err := clikit.RequireCap[vaultDoctorClient](clients.Vault, "VaultDoctorClient")
	if err != nil {
		if parsed.scope == "vault" {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		setDoctorVaultNote(rt, view, i18n.KeyCLIDoctorVaultNoCap)
		return clikit.ExitOK
	}
	rep, err := vClient.VaultDoctor(ctx, engine.VaultDoctorRequest{SkipSecretProbe: parsed.skipVaultProbe})
	if err != nil {
		if parsed.scope == "all" && errors.Is(err, engine.ErrVaultUnavailable) {
			setDoctorVaultNote(rt, view, i18n.KeyCLIDoctorVaultNotConfigured)
			return clikit.ExitOK
		}
		return rt.Fail(clikit.ExitGeneral, jsonOut, err)
	}
	view.Vault = &rep
	if !rep.Healthy {
		view.Healthy = false
	}
	return clikit.ExitOK
}

func setDoctorVaultNote(rt *clikit.Runtime, view *doctorAggregateView, key domi18n.MessageID) {
	view.vaultNoteKey = key
	enLoc := clikit.EnsureLocalizer(rt.Loc()).WithLocale(domi18n.LocaleEn)
	view.VaultNote = enLoc.T(key)
}

func renderDoctorText(loc *i18n.Localizer, st termstyle.Styler, w io.Writer, view doctorAggregateView) {
	eff := clikit.EnsureLocalizer(loc)
	_, _ = fmt.Fprintln(w, eff.T(i18n.KeyCLIDoctorSummary,
		i18n.BoundStr("scope", opsfmt.LocalizedDoctorScope(eff, view.Scope)),
		i18n.BoundStr("healthy", opsfmt.StyledDoctorHealth(eff, st, view.Healthy)),
	))
	vaultHasUninit := view.Vault != nil && opsfmt.HasDoctorFindingCode(view.Vault.Findings, "vault_uninitialized")
	sawVaultUninit := false
	renderDoctorInventorySection(eff, st, w, view, vaultHasUninit, &sawVaultUninit)
	renderDoctorVaultSection(eff, st, w, view, &sawVaultUninit)
	if sawVaultUninit {
		_, _ = fmt.Fprintln(w, st.Hint(eff.T(i18n.KeyCLIDoctorHintVaultInit)))
	}
}

func renderDoctorInventorySection(eff *i18n.Localizer, st termstyle.Styler, w io.Writer, view doctorAggregateView, vaultHasUninit bool, sawVaultUninit *bool) {
	if view.Inventory == nil {
		return
	}
	inv := view.Inventory
	visible, suppressedWarns := filterDoctorInventoryFindings(inv, vaultHasUninit, sawVaultUninit)
	warnCount := max(0, inv.WarnCount-suppressedWarns)
	line := eff.T(i18n.KeyCLIDoctorInventory,
		i18n.BoundStr("healthy", opsfmt.StyledDoctorHealth(eff, st, inv.Healthy)),
		i18n.Int("hosts", inv.HostCount),
		i18n.Int("identities", inv.IdentityCount),
		i18n.Int("profiles", inv.ProfileCount),
		i18n.Int("nodes", inv.NodeCount),
		i18n.Int("dag_depth", inv.DAGMaxDepth),
		i18n.Int("errors", inv.ErrorCount),
		i18n.Int("warns", warnCount),
	)
	_, _ = fmt.Fprintln(w, opsfmt.StyleLeadingPrefix(line, st, termstyle.RoleHeading))
	if view.Vault == nil {
		renderDoctorStoreStatuses(eff, st, w, inv.StoreStatuses)
	}
	for _, f := range visible {
		renderDoctorFindingLine(eff, st, w, f)
	}
}

func filterDoctorInventoryFindings(inv *engine.InventoryDoctorRep, vaultHasUninit bool, sawVaultUninit *bool) ([]engine.DoctorFinding, int) {
	visible := make([]engine.DoctorFinding, 0, len(inv.Findings))
	suppressedWarns := 0
	emittedUninit := false
	for _, f := range inv.Findings {
		if opsfmt.IsStandbyKeyFileVaultLocked(f, inv.VaultStatus, inv.StoreStatuses) {
			if f.Severity == engine.DoctorSeverityWarn {
				suppressedWarns++
			}
			continue
		}
		if f.Code == "vault_uninitialized" {
			*sawVaultUninit = true
			if vaultHasUninit || emittedUninit {
				continue
			}
			emittedUninit = true
		}
		visible = append(visible, f)
	}
	return visible, suppressedWarns
}

func renderDoctorVaultSection(eff *i18n.Localizer, st termstyle.Styler, w io.Writer, view doctorAggregateView, sawVaultUninit *bool) {
	if view.Vault == nil {
		if view.vaultNoteKey.IsValid() {
			line := eff.T(i18n.KeyCLIDoctorVaultNote, i18n.BoundStr("note", st.Muted(eff.T(view.vaultNoteKey))))
			_, _ = fmt.Fprintln(w, opsfmt.StyleLeadingPrefix(line, st, termstyle.RoleHeading))
		} else if view.VaultNote != "" {
			line := eff.T(i18n.KeyCLIDoctorVaultNote, i18n.BoundStr("note", opsfmt.PaintParam(st, termstyle.RoleMuted, view.VaultNote)))
			_, _ = fmt.Fprintln(w, opsfmt.StyleLeadingPrefix(line, st, termstyle.RoleHeading))
		}
		return
	}
	v := view.Vault
	visible := filterDoctorVaultFindings(v, sawVaultUninit)
	line := eff.T(i18n.KeyCLIDoctorVault,
		i18n.BoundStr("healthy", opsfmt.StyledDoctorHealth(eff, st, v.Healthy)),
		i18n.Int("refs", v.ReferencedCount),
		i18n.Int("distinct", v.DistinctRefCount),
		i18n.Int("findings", len(visible)),
	)
	_, _ = fmt.Fprintln(w, opsfmt.StyleLeadingPrefix(line, st, termstyle.RoleHeading))
	renderDoctorStoreStatuses(eff, st, w, v.StoreStatuses)
	for _, f := range visible {
		renderDoctorFindingLine(eff, st, w, f)
	}
}

func filterDoctorVaultFindings(v *engine.CredentialDoctorRep, sawVaultUninit *bool) []engine.DoctorFinding {
	visible := make([]engine.DoctorFinding, 0, len(v.Findings))
	seenUninit := make(map[string]bool)
	emittedUninit := false
	for _, f := range v.Findings {
		if opsfmt.IsStandbyKeyFileVaultLocked(f, v.VaultStatus, v.StoreStatuses) {
			continue
		}
		if f.Code == "vault_uninitialized" {
			*sawVaultUninit = true
			subj := strings.ToLower(strings.TrimSpace(f.Subject))
			if seenUninit[subj] || (subj == "" && emittedUninit) {
				continue
			}
			seenUninit[subj] = true
			emittedUninit = true
		}
		visible = append(visible, f)
	}
	return visible
}

func renderDoctorStoreStatuses(eff *i18n.Localizer, st termstyle.Styler, w io.Writer, statuses map[string]engine.VaultStatus) {
	for _, name := range slices.Sorted(maps.Keys(statuses)) {
		vs := statuses[name]
		modeSuffix := ""
		if !opsfmt.IsAutoUnlockKeyFileStandby(vs) {
			if mode, ok := vs.UnlockMode().Get(); ok && mode.IsValid() {
				modeSuffix = st.Muted(eff.T(i18n.KeyCLIDoctorUnlockModeSuffix, i18n.BoundStr("mode", mode.String())))
			}
		}
		stateLabel := st.Paint(opsfmt.DoctorVaultStateRole(vs), opsfmt.LocalizedVaultStoreState(eff, vs))
		storeLabel := opsfmt.PaintParam(st, termstyle.RoleAccent, name)
		if detail := strings.TrimSpace(vs.Detail()); detail != "" {
			_, _ = fmt.Fprintln(w, eff.T(i18n.KeyCLIDoctorStoreLineDetail,
				i18n.BoundStr("store", storeLabel),
				i18n.BoundStr("state", stateLabel),
				i18n.BoundStr("detail", termkit.SanitizeDisplay(detail)),
			)+modeSuffix)
			continue
		}
		_, _ = fmt.Fprintln(w, eff.T(i18n.KeyCLIDoctorStoreLine,
			i18n.BoundStr("store", storeLabel),
			i18n.BoundStr("state", stateLabel),
		)+modeSuffix)
	}
}

func renderDoctorFindingLine(eff *i18n.Localizer, st termstyle.Styler, w io.Writer, f engine.DoctorFinding) {
	sev := st.Paint(opsfmt.DoctorSeverityRole(f.Severity), opsfmt.DoctorSeverityLabel(eff, f.Severity))
	code := termkit.SanitizeDisplay(f.Code)
	msg := renderDoctorFindingMessage(eff, f)
	if f.Subject != "" {
		_, _ = fmt.Fprintln(w, eff.T(i18n.KeyCLIDoctorFindingLineSubj,
			i18n.BoundStr("severity", sev),
			i18n.BoundStr("code", code),
			i18n.BoundStr("subject", opsfmt.PaintParam(st, termstyle.RoleAccent, f.Subject)),
			i18n.BoundStr("message", msg),
		))
		return
	}
	_, _ = fmt.Fprintln(w, eff.T(i18n.KeyCLIDoctorFindingLine,
		i18n.BoundStr("severity", sev),
		i18n.BoundStr("code", code),
		i18n.BoundStr("message", msg),
	))
}

func renderDoctorFindingMessage(eff *i18n.Localizer, f engine.DoctorFinding) string {
	if f.Code == "legacy_config_detected" {
		return eff.T(i18n.KeyCLIDoctorLegacyStandalone)
	}
	if msg, ok := f.Localized.Get(); ok && msg.IsValid() {
		head := eff.Render(msg)
		if f.Cause != nil {
			if tail := eff.RenderError(f.Cause); tail != "" {
				head = eff.T(domi18n.KeyCommonErrorJoin,
					i18n.BoundStr("head", head),
					i18n.BoundStr("tail", tail),
				)
			}
		}
		return termkit.SanitizeDisplay(head)
	}
	return termkit.SanitizeDisplay(f.Message)
}

func parseDoctorArgs(args []string) (doctorArgs, error) {
	spec := clispec.Doctor()
	parsed, err := cliflag.Parse(spec, args)
	if err != nil {
		return doctorArgs{}, err
	}
	if parsed.ShowHelp {
		helpCommon, hErr := clikit.ResolveHelpCommon(spec, args, clikit.CommonFlags{})
		if hErr != nil {
			return doctorArgs{}, hErr
		}
		return doctorArgs{common: helpCommon}, nil
	}
	out := doctorArgs{scope: "all"}
	for _, occ := range parsed.Occurrences {
		if err := applyDoctorOccurrence(occ, &out); err != nil {
			return doctorArgs{}, err
		}
	}
	if len(parsed.Positionals) > 0 {
		return doctorArgs{}, i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnexpectedArg, i18n.BoundStr("arg", parsed.Positionals[0]))
	}
	if err := validateDoctorFixFlags(out); err != nil {
		return doctorArgs{}, err
	}
	return out, nil
}

func applyDoctorOccurrence(occ cliflag.Occurrence, out *doctorArgs) error {
	if handled, err := clikit.ApplyCommonOccurrence(occ, &out.common); handled || err != nil {
		return err
	}
	switch occ.ID {
	case "scope":
		s := strings.ToLower(strings.TrimSpace(occ.Value))
		if s != "all" && s != "inventory" && s != "vault" {
			return i18n.EF(clikit.ErrUsage, i18n.KeyCLIInvalidFlagValueEnum, i18n.Str("flag", "--scope"), i18n.Str("allowed", "all|inventory|vault"), i18n.BoundStr("value", occ.Value))
		}
		out.scope = s
		return nil
	case "check-vault":
		out.checkVault = occ.BoolVal
		return nil
	case "check-keys":
		out.checkKeys = occ.BoolVal
		return nil
	case "skip-vault-probe":
		out.skipVaultProbe = occ.BoolVal
		return nil
	default:
		return applyDoctorFixOccurrence(occ, out)
	}
}
