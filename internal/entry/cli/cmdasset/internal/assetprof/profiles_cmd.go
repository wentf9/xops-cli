package assetprof

import (
	"context"
	"errors"
	"io"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetfmt"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// ParseProfileIDsCSV 严格解析逗号分隔的非空复用模板 ID 列表并追加至 dst。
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

// RequireInventoryProfileClient 将 SessionRunner 断言为复用模板与默认身份能力接口，缺失时失败关闭。
func RequireInventoryProfileClient(runner clikit.SessionRunner) (clikit.InventoryProfileClient, error) {
	c, ok := runner.(clikit.InventoryProfileClient)
	if !ok {
		return nil, i18n.EF(clikit.ErrUnsupportedRunner, i18n.KeyCLICapabilityRequired, i18n.Str("capability", "InventoryProfileClient"))
	}
	return c, nil
}

// RunHostsProfiles 执行 `xops hosts profiles {list|get|add|create|update|delete}` 子命令族。
func RunHostsProfiles(ctx context.Context, rt *clikit.Runtime, args []string, helpText func(*i18n.Localizer) string) int {
	d := rt.PrepareSubcommand("hosts", args, helpText)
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
	default:
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSON(clikit.HasJSONFlagForCommand("hosts", rest)), i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownSubcommand, i18n.Str("cmd", "hosts profiles"), i18n.BoundStr("sub", sub)))
	}
}

func runProfilesList(ctx context.Context, rt *clikit.Runtime, args []string, helpText func(*i18n.Localizer) string) int {
	var common clikit.CommonFlags
	var filterTag string
	err := assetfmt.ParseValueLongFlags(args, &common, func(name, val, rawTok string) error {
		if name == "tag" {
			filterTag = strings.TrimSpace(val)
			return nil
		}
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", rawTok))
	})
	if err != nil {
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSON(clikit.HasJSONFlagForCommand("hosts", args)), err)
	}
	if common.ShowHelp {
		_, _ = io.WriteString(rt.Stdout, helpText(rt.Loc()))
		return clikit.ExitOK
	}
	jsonOut := rt.EffectiveJSON(common.JSON)
	initOpts := rt.EffectiveInitOptionsFromCommon(common)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(runner clikit.SessionRunner) int {
		return ExecuteListProfiles(ctx, rt, runner, filterTag, jsonOut)
	})
}

func runProfilesGet(ctx context.Context, rt *clikit.Runtime, args []string, helpText func(*i18n.Localizer) string) int {
	common, pos, err := assetfmt.ParsePositionalArgs(args)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSON(clikit.HasJSONFlagForCommand("hosts", args)), err)
	}
	if common.ShowHelp {
		_, _ = io.WriteString(rt.Stdout, helpText(rt.Loc()))
		return clikit.ExitOK
	}
	jsonOut := rt.EffectiveJSON(common.JSON)
	if len(pos) != 1 {
		return rt.Fail(clikit.ExitUsage, jsonOut, i18n.EF(clikit.ErrUsage, i18n.KeyCLIArgCountExact, i18n.Str("cmd", "hosts profiles get"), i18n.Int("count", 1), i18n.Str("usage", "<id>")))
	}
	initOpts := rt.EffectiveInitOptionsFromCommon(common)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(runner clikit.SessionRunner) int {
		return ExecuteGetProfile(ctx, rt, runner, pos[0], jsonOut)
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
	f, err := parseProfileUpsertFlags(isUpdate, args)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSON(clikit.HasJSONFlagForCommand("hosts", args)), err)
	}
	if f.common.ShowHelp {
		_, _ = io.WriteString(rt.Stdout, helpText(rt.Loc()))
		return clikit.ExitOK
	}
	jsonOut := rt.EffectiveJSON(f.common.JSON)
	spec, expRev, err := buildProfileSpec(f, isUpdate)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	var profile inventory.Profile
	if !isUpdate {
		profile, err = inventory.NewProfile(spec)
		if err != nil {
			return rt.Fail(clikit.ExitUsage, jsonOut, domi18n.WrapSentinel(clikit.ErrUsage, err))
		}
	}
	initOpts := rt.EffectiveInitOptionsFromCommon(f.common)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(runner clikit.SessionRunner) int {
		return executeProfileUpsert(ctx, rt, runner, f, spec, profile, expRev, isUpdate, jsonOut)
	})
}

func executeProfileUpsert(
	ctx context.Context,
	rt *clikit.Runtime,
	runner clikit.SessionRunner,
	f profileUpsertFlags,
	spec inventory.ProfileSpec,
	profile inventory.Profile,
	expRev algebraic.Option[engine.Revision],
	isUpdate bool,
	jsonOut bool,
) int {
	client, err := RequireInventoryProfileClient(runner)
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

// buildUpdatedProfile 在更新复用模板时按全部 8 个持久化字段的显式标记与既有 orig 无损合并，
// 任何领域校验失败均严格向上传播（零吞错、零静默清空未触及字段与 PrivilegePasswordRef）。
func buildUpdatedProfile(
	ctx context.Context,
	client clikit.InventoryProfileClient,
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

func parseProfileUpsertFlags(isUpdate bool, args []string) (profileUpsertFlags, error) {
	var f profileUpsertFlags
	err := assetfmt.ParseLongFlags(args, &f.common, func(cur *clikit.FlagCursor, tok string) error {
		return applyProfileLongFlag(isUpdate, cur, tok, &f)
	})
	return f, err
}

func applyProfileLongFlag(isUpdate bool, cur *clikit.FlagCursor, tok string, f *profileUpsertFlags) error {
	name, inlineVal, hasEq, isLong := clikit.ParseLongFlagName(tok)
	if !isLong {
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", tok))
	}
	switch name {
	case "gc-old-secrets":
		v, err := clikit.ParseOptionalBool(name, inlineVal, hasEq)
		f.gcOld = v
		return err
	case "privilege-non-interactive":
		v, err := clikit.ParseOptionalBool(name, inlineVal, hasEq)
		f.privNonInteract = v
		f.explicitPrivNonInteract = true
		return err
	}
	val, err := cur.ConsumeLongValue(name, inlineVal, hasEq)
	if err != nil {
		return err
	}
	return applyProfileFlagValue(isUpdate, name, val, tok, f)
}

func applyProfileFlagValue(isUpdate bool, name, val, rawTok string, f *profileUpsertFlags) error {
	switch name {
	case "id":
		f.idRaw = val
	case "identity":
		f.identRaw = val
		f.explicitIdent = true
	case "jump", "proxy-jump":
		f.jumpRaw = val
		f.explicitProxy = true
	case "proxy-command":
		f.proxyCmdRaw = val
		f.explicitProxy = true
	case "dialect":
		f.dialectRaw = val
		f.explicitExec = true
	case "interpreter":
		f.interpRaw = val
		f.explicitExec = true
	case "login":
		f.loginRaw = val
		f.explicitExec = true
	case "privilege":
		f.privMethodRaw = val
		f.explicitPrivMethod = true
	case "privilege-prompt-pattern":
		f.privPromptPatRaw = val
		f.explicitPrivPromptPat = true
	case "priv-password-ref":
		f.privRefRaw = val
		f.explicitPrivRef = true
	case "tag", "tags":
		f.explicitTags = true
		if isUpdate && strings.TrimSpace(val) == "" {
			f.tags = nil
			return nil
		}
		return assetfmt.ParseTagsCSV("--"+name, val, &f.tags)
	case "desc", "description":
		f.desc = val
		f.explicitDesc = true
	case "expected-revision":
		f.expRevRaw = val
	default:
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", rawTok))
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
