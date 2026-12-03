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
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/cliflag"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/clispec"
	"github.com/wentf9/xops-cli/internal/i18n"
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

// RunDoctor 执行 `xops doctor` 只读零泄露系统健康诊断（整合 InventoryDoctor 与 VaultDoctor）。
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
	return docRT.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(runner clikit.SessionRunner) int {
		if parsed.fix {
			return executeDoctorFix(ctx, &docRT, runner, parsed, jsonOut)
		}
		return executeDoctor(ctx, &docRT, runner, parsed, jsonOut)
	})
}

func executeDoctor(ctx context.Context, rt *clikit.Runtime, runner clikit.SessionRunner, parsed doctorArgs, jsonOut bool) int {
	view := doctorAggregateView{OK: true, Healthy: true, Scope: parsed.scope}
	if parsed.scope == "all" || parsed.scope == "inventory" {
		invClient, err := requireInventoryClient(runner)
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
		if code := runVaultDoctorSection(ctx, rt, runner, parsed, &view, jsonOut); code != clikit.ExitOK {
			return code
		}
	}
	code := clikit.ExitOK
	if !view.Healthy {
		code = clikit.ExitGeneral
	}
	loc := rt.Loc()
	if rt.WriteResult(jsonOut, view, func(w io.Writer) { renderDoctorText(loc, w, view) }) != clikit.ExitOK {
		return clikit.ExitGeneral
	}
	return code
}

func runVaultDoctorSection(ctx context.Context, rt *clikit.Runtime, runner clikit.SessionRunner, parsed doctorArgs, view *doctorAggregateView, jsonOut bool) int {
	vClient, err := requireVaultClient(runner)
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

// setDoctorVaultNote 记录 Vault 附加说明键，并向 JSON 字段写入恒定规范英文文本，
// 保证 --lang zh --json 输出严格纯英文而文本模式可按目标语种渲染。
func setDoctorVaultNote(rt *clikit.Runtime, view *doctorAggregateView, key domi18n.MessageID) {
	view.vaultNoteKey = key
	enLoc := clikit.EnsureLocalizer(rt.Loc()).WithLocale(domi18n.LocaleEn)
	view.VaultNote = enLoc.T(key)
}

func renderDoctorText(loc *i18n.Localizer, w io.Writer, view doctorAggregateView) {
	eff := clikit.EnsureLocalizer(loc)
	_, _ = fmt.Fprintln(w, eff.T(i18n.KeyCLIDoctorSummary,
		i18n.Str("scope", view.Scope),
		i18n.Bool("healthy", view.Healthy),
	))
	if view.Inventory != nil {
		inv := view.Inventory
		_, _ = fmt.Fprintln(w, eff.T(i18n.KeyCLIDoctorInventory,
			i18n.Bool("healthy", inv.Healthy),
			i18n.Int("hosts", inv.HostCount),
			i18n.Int("identities", inv.IdentityCount),
			i18n.Int("profiles", inv.ProfileCount),
			i18n.Int("nodes", inv.NodeCount),
			i18n.Int("dag_depth", inv.DAGMaxDepth),
			i18n.Int("errors", inv.ErrorCount),
			i18n.Int("warns", inv.WarnCount),
		))
		if view.Vault == nil {
			renderDoctorStoreStatuses(eff, w, inv.StoreStatuses)
		}
		for _, f := range inv.Findings {
			renderDoctorFindingLine(eff, w, f)
		}
	}
	if view.Vault != nil {
		v := view.Vault
		_, _ = fmt.Fprintln(w, eff.T(i18n.KeyCLIDoctorVault,
			i18n.Bool("healthy", v.Healthy),
			i18n.Int("refs", v.ReferencedCount),
			i18n.Int("distinct", v.DistinctRefCount),
			i18n.Int("findings", len(v.Findings)),
		))
		renderDoctorStoreStatuses(eff, w, v.StoreStatuses)
		for _, f := range v.Findings {
			renderDoctorFindingLine(eff, w, f)
		}
	} else if view.vaultNoteKey.IsValid() {
		_, _ = fmt.Fprintln(w, eff.T(i18n.KeyCLIDoctorVaultNote, i18n.BoundStr("note", eff.T(view.vaultNoteKey))))
	} else if view.VaultNote != "" {
		_, _ = fmt.Fprintln(w, eff.T(i18n.KeyCLIDoctorVaultNote, i18n.BoundStr("note", view.VaultNote)))
	}
}

func renderDoctorStoreStatuses(eff *i18n.Localizer, w io.Writer, statuses map[string]engine.VaultStatus) {
	for _, name := range slices.Sorted(maps.Keys(statuses)) {
		st := statuses[name]
		modeSuffix := ""
		if mode, ok := st.UnlockMode().Get(); ok && mode.IsValid() {
			modeSuffix = " unlock_mode=" + mode.String()
		}
		if detail := strings.TrimSpace(st.Detail()); detail != "" {
			_, _ = fmt.Fprintln(w, eff.T(i18n.KeyCLIDoctorStoreLineDetail,
				i18n.BoundStr("store", name),
				i18n.Str("state", st.State().String()),
				i18n.BoundStr("detail", security.SanitizePromptText(detail)),
			)+modeSuffix)
			continue
		}
		_, _ = fmt.Fprintln(w, eff.T(i18n.KeyCLIDoctorStoreLine,
			i18n.BoundStr("store", name),
			i18n.Str("state", st.State().String()),
		)+modeSuffix)
	}
}

func renderDoctorFindingLine(eff *i18n.Localizer, w io.Writer, f engine.DoctorFinding) {
	sev := doctorSeverityLabel(eff, f.Severity)
	msg := renderDoctorFindingMessage(eff, f)
	if f.Subject != "" {
		_, _ = fmt.Fprintln(w, eff.T(i18n.KeyCLIDoctorFindingLineSubj,
			i18n.BoundStr("severity", sev),
			i18n.BoundStr("code", f.Code),
			i18n.BoundStr("subject", f.Subject),
			i18n.BoundStr("message", msg),
		))
		return
	}
	_, _ = fmt.Fprintln(w, eff.T(i18n.KeyCLIDoctorFindingLine,
		i18n.BoundStr("severity", sev),
		i18n.BoundStr("code", f.Code),
		i18n.BoundStr("message", msg),
	))
}

func doctorSeverityLabel(eff *i18n.Localizer, sev engine.DoctorSeverity) string {
	switch sev {
	case engine.DoctorSeverityInfo:
		return eff.T(i18n.KeyCLIDoctorSevInfo)
	case engine.DoctorSeverityWarn:
		return eff.T(i18n.KeyCLIDoctorSevWarn)
	case engine.DoctorSeverityError:
		return eff.T(i18n.KeyCLIDoctorSevError)
	default:
		return sev.String()
	}
}

func renderDoctorFindingMessage(eff *i18n.Localizer, f engine.DoctorFinding) string {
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
		return security.SanitizePromptText(head)
	}
	return security.SanitizePromptText(f.Message)
}

// parseDoctorArgs 委托 clispec.Doctor() 与 cliflag.Parse 解析 `xops doctor` 参数（含 `-y`/`--yes` 与修复参数）；
// 命中独立 `-h`/`--help` 时先于业务标志回放调用 clikit.ResolveHelpCommon 收口 `--lang`/`--json`（R-N7）。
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
