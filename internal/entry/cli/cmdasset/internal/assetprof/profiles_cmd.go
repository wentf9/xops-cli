package assetprof

import (
	"context"
	"errors"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/cliflag"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/clispec"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetfmt"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func ParseProfileIDsCSV(flagName, raw string, dst *[]inventory.ProfileID) error {
	items, err := clikit.ParseNonEmptyCSV(flagName, raw)
	if err != nil {
		return err
	}
	for _, item := range items {
		pid, pErr := inventory.ParseProfileID(item)
		if pErr != nil {
			return i18n.WrapS(clikit.ErrUsage, pErr, i18n.KeyCLIInvalidField, i18n.Msg("field", i18n.NewMessage(i18n.KeyCLIFieldProfileID)), i18n.BoundStr("value", item))
		}
		*dst = append(*dst, pid)
	}
	return nil
}

func RunHostsProfiles(ctx context.Context, rt *clikit.Runtime, args []string, helpText func(*i18n.Localizer) string) int {
	d := rt.PrepareSubcommand("hosts:profile", args, helpText)
	if d.Handled {
		return d.ExitCode
	}
	rt, sub, rest := d.RT, d.Sub, d.Rest
	switch sub {
	case "list", "ls":
		return runProfilesList(ctx, rt, rest, helpText)
	case "get", "show":
		return runProfilesGet(ctx, rt, rest, helpText)
	case "add", "create":
		return runProfileUpsert(ctx, rt, false, rest, helpText)
	case "update":
		return runProfileUpsert(ctx, rt, true, rest, helpText)
	case "delete", "rm":
		return runProfileDelete(ctx, rt, rest, helpText)
	case "attach":
		return runProfileBatch(ctx, rt, false, rest, helpText)
	case "detach":
		return runProfileBatch(ctx, rt, true, rest, helpText)
	default:
		return rt.Fail(
			clikit.ExitUsage,
			rt.EffectiveJSONForSpec(clispec.HostsProfile(), rest),
			i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownSubcommand, i18n.Str("cmd", "hosts profile"), i18n.BoundStr("sub", sub)),
		)
	}
}

func runProfilesList(ctx context.Context, rt *clikit.Runtime, args []string, helpText func(*i18n.Localizer) string) int {
	spec := assetfmt.HostsProfileLeafSpec("list")
	var common clikit.CommonFlags
	var filterTag string
	var wide bool
	_, err := assetfmt.ParseSpecFlags(spec, args, false, &common, func(occ cliflag.Occurrence) error {
		switch occ.ID {
		case "tag":
			filterTag = strings.TrimSpace(occ.Value)
			return nil
		case "wide":
			wide = occ.BoolVal
			return nil
		default:
			return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", clikit.OccFlagLabel(occ)))
		}
	})
	lr := assetfmt.FinishLeafParse(rt, spec, args, common, err, helpText)
	if lr.Handled {
		return lr.ExitCode
	}
	rt, jsonOut := lr.RT, lr.JSONOut
	initOpts := rt.EffectiveInitOptionsFromCommon(common)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(clients clikit.EngineClients) int {
		return ExecuteListProfiles(ctx, rt, clients, filterTag, wide, jsonOut)
	})
}

func runProfilesGet(ctx context.Context, rt *clikit.Runtime, args []string, helpText func(*i18n.Localizer) string) int {
	spec := assetfmt.HostsProfileLeafSpec("get")
	var common clikit.CommonFlags
	pos, err := assetfmt.ParseSpecFlags(spec, args, true, &common, nil)
	lr := assetfmt.FinishLeafParse(rt, spec, args, common, err, helpText)
	if lr.Handled {
		return lr.ExitCode
	}
	rt, jsonOut := lr.RT, lr.JSONOut
	if len(pos) != 1 || strings.TrimSpace(pos[0]) == "" {
		return rt.Fail(clikit.ExitUsage, jsonOut, i18n.EF(clikit.ErrUsage, i18n.KeyCLIArgCountExact, i18n.Str("cmd", "hosts profile get"), i18n.Int("count", 1), i18n.Str("usage", "<id>")))
	}
	initOpts := rt.EffectiveInitOptionsFromCommon(common)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(clients clikit.EngineClients) int {
		return ExecuteGetProfile(ctx, rt, clients, pos[0], jsonOut)
	})
}

type profileUpsertFlags struct {
	common                  clikit.CommonFlags
	idRaw                   string
	identRaw                string
	explicitIdent           bool
	jumpRaw                 string
	proxyCmdRaw             string
	explicitProxy           bool
	dialectRaw              string
	interpRaw               string
	loginRaw                string
	explicitExec            bool
	privMethodRaw           string
	explicitPrivMethod      bool
	privNonInteract         bool
	explicitPrivNonInteract bool
	privPromptPatRaw        string
	explicitPrivPromptPat   bool
	privRefRaw              string
	explicitPrivRef         bool
	tags                    []inventory.Tag
	explicitTags            bool
	desc                    string
	explicitDesc            bool
	expRevRaw               string
	gcOld                   bool
}

func runProfileUpsert(ctx context.Context, rt *clikit.Runtime, isUpdate bool, args []string, helpText func(*i18n.Localizer) string) int {
	subName := "add"
	if isUpdate {
		subName = "update"
	}
	spec := assetfmt.HostsProfileLeafSpec(subName)
	f, err := parseProfileUpsertFlags(spec, isUpdate, args)
	lr := assetfmt.FinishLeafParse(rt, spec, args, f.common, err, helpText)
	if lr.Handled {
		return lr.ExitCode
	}
	rt, jsonOut := lr.RT, lr.JSONOut
	specObj, expRev, err := buildProfileSpec(f, isUpdate)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	var profile inventory.Profile
	if !isUpdate {
		profile, err = inventory.NewProfile(specObj)
		if err != nil {
			return rt.Fail(clikit.ExitUsage, jsonOut, domi18n.WrapSentinel(clikit.ErrUsage, err))
		}
	}
	initOpts := rt.EffectiveInitOptionsFromCommon(f.common)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(clients clikit.EngineClients) int {
		return executeProfileUpsert(ctx, rt, clients, f, specObj, profile, expRev, isUpdate, jsonOut)
	})
}

type profileUpsertClient interface {
	GetProfile(ctx context.Context, id inventory.ProfileID, req engine.InventoryQueryRequest) (inventory.Profile, engine.Revision, error)
	CreateProfile(ctx context.Context, req engine.ProfileMutationRequest) (engine.MutationResult, error)
	UpdateProfile(ctx context.Context, req engine.ProfileMutationRequest) (engine.MutationResult, error)
}

var _ profileUpsertClient = (*engine.InventoryFacade)(nil)

func executeProfileUpsert(
	ctx context.Context,
	rt *clikit.Runtime,
	clients clikit.EngineClients,
	f profileUpsertFlags,
	spec inventory.ProfileSpec,
	profile inventory.Profile,
	expRev algebraic.Option[engine.Revision],
	isUpdate bool,
	jsonOut bool,
) int {
	client, err := clikit.RequireCap[profileUpsertClient](clients.Inventory, "ProfileClient")
	if err != nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, err)
	}
	if isUpdate {
		var uCode int
		if profile, uCode, err = buildUpdatedProfile(ctx, client, f, spec); err != nil {
			return rt.Fail(uCode, jsonOut, err)
		}
	}
	req := engine.ProfileMutationRequest{Profile: profile, ExpectedRevision: expRev, GCUnreferencedOldSecrets: f.gcOld}
	action, msgKey := "create_profile", i18n.KeyCLIHostsProfileCreated
	var res engine.MutationResult
	if isUpdate {
		action, msgKey = "update_profile", i18n.KeyCLIHostsProfileUpdated
		res, err = client.UpdateProfile(ctx, req)
	} else {
		res, err = client.CreateProfile(ctx, req)
	}
	if err != nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, err)
	}
	return RenderProfileMutation(rt, action, msgKey, profile.ID(), res, jsonOut)
}

func buildUpdatedProfile(
	ctx context.Context,
	client profileUpsertClient,
	f profileUpsertFlags,
	parsed inventory.ProfileSpec,
) (zero inventory.Profile, exitCode int, err error) {
	orig, _, gErr := client.GetProfile(ctx, parsed.ID, engine.InventoryQueryRequest{})
	if gErr != nil && !errors.Is(gErr, engine.ErrNotFound) {
		return zero, clikit.ExitGeneral, gErr
	}
	merged, mErr := mergeProfileSpecForUpdate(f, parsed, orig)
	if mErr != nil {
		return zero, clikit.ExitUsage, mErr
	}
	rebuilt, pErr := inventory.NewProfile(merged)
	if pErr != nil {
		return zero, clikit.ExitUsage, domi18n.WrapSentinel(clikit.ErrUsage, pErr)
	}
	return rebuilt, clikit.ExitOK, nil
}

func mergeProfileSpecForUpdate(f profileUpsertFlags, parsed inventory.ProfileSpec, orig inventory.Profile) (inventory.ProfileSpec, error) {
	if !orig.IsValid() {
		if !f.explicitPrivMethod && (f.explicitPrivNonInteract || f.explicitPrivPromptPat) {
			return inventory.ProfileSpec{}, i18n.EF(clikit.ErrUsage, i18n.KeyCLIMissingRequiredFlag, i18n.Str("cmd", "privilege"), i18n.Str("flag", "--privilege"))
		}
		return parsed, nil
	}
	privOpt, err := mergeProfilePrivilegeForUpdate(f, parsed.Privilege, orig.Privilege())
	if err != nil {
		return inventory.ProfileSpec{}, err
	}
	out := inventory.ProfileSpec{
		ID:                   parsed.ID,
		IdentityRef:          orig.IdentityRef(),
		Proxy:                orig.Proxy(),
		Options:              orig.Options(),
		Execution:            orig.Execution(),
		Privilege:            privOpt,
		PrivilegePasswordRef: orig.PrivilegePasswordRef(),
		Tags:                 orig.Tags(),
		Description:          orig.Description(),
	}
	if f.explicitIdent {
		out.IdentityRef = parsed.IdentityRef
	}
	if f.explicitProxy {
		out.Proxy = parsed.Proxy
	}
	if f.explicitExec {
		out.Execution = parsed.Execution
	}
	if f.explicitPrivRef {
		out.PrivilegePasswordRef = parsed.PrivilegePasswordRef
	}
	if f.explicitTags {
		out.Tags = parsed.Tags
	}
	if f.explicitDesc {
		out.Description = parsed.Description
	}
	return out, nil
}

func mergeProfilePrivilegeForUpdate(
	f profileUpsertFlags,
	parsedPriv algebraic.Option[inventory.PrivilegePolicy],
	origPriv algebraic.Option[inventory.PrivilegePolicy],
) (algebraic.Option[inventory.PrivilegePolicy], error) {
	if f.explicitPrivMethod {
		return parsedPriv, nil
	}
	if !f.explicitPrivNonInteract && !f.explicitPrivPromptPat {
		return origPriv, nil
	}
	cur, ok := origPriv.Get()
	if !ok || !cur.IsValid() {
		return algebraic.None[inventory.PrivilegePolicy](), i18n.EF(clikit.ErrUsage, i18n.KeyCLIMissingRequiredFlag, i18n.Str("cmd", "privilege"), i18n.Str("flag", "--privilege"))
	}
	nonInteract := cur.NonInteractive()
	if f.explicitPrivNonInteract {
		nonInteract = f.privNonInteract
	}
	pat := cur.PromptPattern()
	if f.explicitPrivPromptPat {
		if f.privPromptPatRaw == "" {
			pat = algebraic.None[string]()
		} else {
			pat = algebraic.Some(f.privPromptPatRaw)
		}
	}
	pol, err := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{
		Method:         cur.Method(),
		NonInteractive: nonInteract,
		PromptPattern:  pat,
	})
	if err != nil {
		return algebraic.None[inventory.PrivilegePolicy](), domi18n.WrapSentinel(clikit.ErrUsage, err)
	}
	return algebraic.Some(pol), nil
}

func parseProfileUpsertFlags(spec cliflag.CommandSpec, isUpdate bool, args []string) (profileUpsertFlags, error) {
	var f profileUpsertFlags
	pos, err := assetfmt.ParseSpecFlags(spec, args, true, &f.common, func(occ cliflag.Occurrence) error {
		return applyProfileOccurrence(isUpdate, occ, &f)
	})
	if err != nil || f.common.ShowHelp {
		return f, err
	}
	cmd := "hosts profile add"
	if isUpdate {
		cmd = "hosts profile update"
	}
	resolvedID, idErr := assetfmt.ResolvePositionalOrFlagID(cmd, pos, f.idRaw)
	if idErr != nil {
		return f, idErr
	}
	f.idRaw = resolvedID
	return f, nil
}

func applyProfileOccurrence(isUpdate bool, occ cliflag.Occurrence, f *profileUpsertFlags) error {
	switch occ.ID {
	case "gc-old-secrets":
		f.gcOld = occ.BoolVal
	case "privilege-non-interactive":
		f.privNonInteract = occ.BoolVal
		f.explicitPrivNonInteract = true
	case "id":
		f.idRaw = occ.Value
	case "identity":
		f.identRaw = occ.Value
		f.explicitIdent = true
	case "jump":
		f.jumpRaw = occ.Value
		f.explicitProxy = true
	case "proxy-command":
		f.proxyCmdRaw = occ.Value
		f.explicitProxy = true
	case "dialect":
		f.dialectRaw = occ.Value
		f.explicitExec = true
	case "interpreter":
		f.interpRaw = occ.Value
		f.explicitExec = true
	case "login":
		f.loginRaw = occ.Value
		f.explicitExec = true
	case "privilege":
		f.privMethodRaw = occ.Value
		f.explicitPrivMethod = true
	case "privilege-prompt-pattern":
		f.privPromptPatRaw = occ.Value
		f.explicitPrivPromptPat = true
	case "priv-password-ref":
		f.privRefRaw = occ.Value
		f.explicitPrivRef = true
	case "tag":
		f.explicitTags = true
		if isUpdate && strings.TrimSpace(occ.Value) == "" {
			f.tags = nil
			return nil
		}
		return assetfmt.ParseTagsCSV(clikit.OccFlagLabel(occ), occ.Value, &f.tags)
	case "desc":
		f.desc = occ.Value
		f.explicitDesc = true
	case "expected-revision":
		f.expRevRaw = occ.Value
	default:
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", clikit.OccFlagLabel(occ)))
	}
	return nil
}

func buildProfileSpec(f profileUpsertFlags, isUpdate bool) (inventory.ProfileSpec, algebraic.Option[engine.Revision], error) {
	id, err := inventory.ParseProfileID(f.idRaw)
	if err != nil {
		return inventory.ProfileSpec{}, algebraic.None[engine.Revision](), i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--id"), i18n.BoundStr("value", f.idRaw))
	}
	identOpt, err := parseOptionalProfileIdent(f.identRaw)
	if err != nil {
		return inventory.ProfileSpec{}, algebraic.None[engine.Revision](), err
	}
	proxy, err := assetfmt.BuildNodeProxyRoute(f.jumpRaw, f.proxyCmdRaw)
	if err != nil {
		return inventory.ProfileSpec{}, algebraic.None[engine.Revision](), err
	}
	execOpt, err := assetfmt.BuildOptionalNodeProfile(f.dialectRaw, f.interpRaw, f.loginRaw)
	if err != nil {
		return inventory.ProfileSpec{}, algebraic.None[engine.Revision](), err
	}
	var privOpt algebraic.Option[inventory.PrivilegePolicy]
	if !isUpdate || f.explicitPrivMethod {
		if privOpt, err = clikit.BuildOptionalPrivilegePolicy(f.privMethodRaw, f.privNonInteract, f.privPromptPatRaw); err != nil {
			return inventory.ProfileSpec{}, algebraic.None[engine.Revision](), err
		}
	}
	privRefOpt, err := parseOptionalProfilePrivRef(f.privRefRaw)
	if err != nil {
		return inventory.ProfileSpec{}, algebraic.None[engine.Revision](), err
	}
	expRev, err := assetfmt.ParseOptionalRevision(f.expRevRaw)
	if err != nil {
		return inventory.ProfileSpec{}, algebraic.None[engine.Revision](), err
	}
	return inventory.ProfileSpec{
		ID:                   id,
		IdentityRef:          identOpt,
		Proxy:                proxy,
		Execution:            execOpt,
		Privilege:            privOpt,
		PrivilegePasswordRef: privRefOpt,
		Tags:                 f.tags,
		Description:          f.desc,
	}, expRev, nil
}

func parseOptionalProfileIdent(raw string) (algebraic.Option[inventory.IdentityID], error) {
	if strings.TrimSpace(raw) == "" {
		return algebraic.None[inventory.IdentityID](), nil
	}
	identID, err := inventory.ParseIdentityID(raw)
	if err != nil {
		return algebraic.None[inventory.IdentityID](), i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--identity"), i18n.BoundStr("value", raw))
	}
	return algebraic.Some(identID), nil
}

func parseOptionalProfilePrivRef(raw string) (algebraic.Option[secret.Ref], error) {
	if strings.TrimSpace(raw) == "" {
		return algebraic.None[secret.Ref](), nil
	}
	ref, err := secret.ParseRef(raw)
	if err != nil {
		return algebraic.None[secret.Ref](), i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--priv-password-ref"), i18n.BoundStr("value", raw))
	}
	return algebraic.Some(ref), nil
}
