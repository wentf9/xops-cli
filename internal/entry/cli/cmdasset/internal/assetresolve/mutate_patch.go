package assetresolve

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func updateNodeFields(d NodeUpsertDraft, orig inventory.Node, canonTargetID string, resolvedFromAlias bool) (resolvedNodeFields, error) {
	if !orig.IsValid() {
		return fallbackCreateNodeFields(d, canonTargetID, resolvedFromAlias)
	}
	execOpt, err := mergeNodeExecutionForUpdate(d, orig.Execution())
	if err != nil {
		return resolvedNodeFields{}, err
	}
	privOpt, err := mergeNodePrivilegeForUpdate(d, orig.Privilege())
	if err != nil {
		return resolvedNodeFields{}, err
	}
	out := resolvedNodeFields{
		identID: orig.IdentityRef(), profiles: orig.Profiles(), aliases: orig.Aliases(),
		tags: orig.Tags(), proxy: orig.Proxy(), execution: execOpt, privilege: privOpt,
		privilegePasswordRef: orig.PrivilegePasswordRef(), description: orig.Description(),
		origin: pickNodeOrigin(orig), syncSource: orig.SyncSource(), options: orig.Options(),
	}
	applyExplicitNodeOverrides(&out, d, orig, canonTargetID, resolvedFromAlias)
	return out, nil
}

func fallbackCreateNodeFields(d NodeUpsertDraft, canonTargetID string, resolvedFromAlias bool) (resolvedNodeFields, error) {
	if !d.ExplicitPrivMethod && (d.ExplicitPrivNonInteract || d.ExplicitPrivPromptPat) {
		return resolvedNodeFields{}, i18n.EF(clikit.ErrUsage, i18n.KeyCLIMissingRequiredFlag, i18n.Str("cmd", "privilege"), i18n.Str("flag", "--privilege"))
	}
	execOpt, err := mergeNodeExecutionForUpdate(d, algebraic.None[execution.LaunchProfile]())
	if err != nil {
		return resolvedNodeFields{}, err
	}
	out := createNodeFields(d)
	if d.ExplicitExec {
		out.execution = execOpt
	}
	out.aliases = FilterCanonicalAlias(d.Aliases, canonTargetID, resolvedFromAlias)
	return out, nil
}

func applyExplicitNodeOverrides(out *resolvedNodeFields, d NodeUpsertDraft, orig inventory.Node, canonTargetID string, resolvedFromAlias bool) {
	if d.ExplicitIdent {
		out.identID = d.IdentID
	}
	if d.ExplicitProfiles {
		out.profiles = d.Profiles
	}
	if d.ExplicitAliases {
		out.aliases = FilterCanonicalAlias(d.Aliases, canonTargetID, resolvedFromAlias)
	} else if d.NewID.IsSome() {
		out.aliases = FilterCanonicalAlias(orig.Aliases(), canonTargetID, true)
	}
	if d.ExplicitTags {
		out.tags = d.Tags
	}
	if d.ExplicitProxy {
		out.proxy = d.Proxy
	}
	if d.ExplicitPrivRef {
		out.privilegePasswordRef = d.PrivilegePasswordRef
	}
	if d.ExplicitDesc {
		out.description = d.Description
	}
	if d.SyncSource.IsSome() {
		out.syncSource = d.SyncSource
	}
}

func mergeNodeExecutionForUpdate(
	d NodeUpsertDraft,
	origExec algebraic.Option[execution.LaunchProfile],
) (algebraic.Option[execution.LaunchProfile], error) {
	if !d.ExplicitExec {
		return origExec, nil
	}
	var dialectOpt algebraic.Option[execution.LaunchDialect]
	var interp execution.Interpreter
	var login execution.LoginMode
	if cur, ok := origExec.Get(); ok && cur.IsValid() {
		dialectOpt, interp, login = algebraic.Some(cur.Dialect()), cur.Interpreter(), cur.LoginMode()
	}
	var err error
	if dialectOpt, err = patchExecDialect(d.ExplicitDialect, d.DialectRaw, dialectOpt); err != nil {
		return algebraic.None[execution.LaunchProfile](), err
	}
	if interp, err = patchExecInterpreter(d.ExplicitInterp, d.InterpRaw, interp); err != nil {
		return algebraic.None[execution.LaunchProfile](), err
	}
	if login, err = patchExecLogin(d.ExplicitLogin, d.LoginRaw, login); err != nil {
		return algebraic.None[execution.LaunchProfile](), err
	}
	return clikit.BuildOptionalLaunchProfile(dialectOpt, interp, login)
}

func patchExecDialect(explicit bool, raw string, cur algebraic.Option[execution.LaunchDialect]) (algebraic.Option[execution.LaunchDialect], error) {
	if !explicit {
		return cur, nil
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return algebraic.None[execution.LaunchDialect](), nil
	}
	parsed, err := execution.ParseLaunchDialect(trimmed)
	if err != nil {
		return algebraic.None[execution.LaunchDialect](), i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--dialect"), i18n.BoundStr("value", raw))
	}
	return algebraic.Some(parsed), nil
}

func patchExecInterpreter(explicit bool, raw string, cur execution.Interpreter) (execution.Interpreter, error) {
	if !explicit {
		return cur, nil
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return execution.InterpreterInvalid, nil
	}
	parsed, err := execution.ParseInterpreter(trimmed)
	if err != nil {
		return execution.InterpreterInvalid, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--interpreter"), i18n.BoundStr("value", raw))
	}
	return parsed, nil
}

func patchExecLogin(explicit bool, raw string, cur execution.LoginMode) (execution.LoginMode, error) {
	if !explicit {
		return cur, nil
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return execution.LoginModeUnset, nil
	}
	parsed, err := execution.ParseLoginMode(trimmed)
	if err != nil {
		return execution.LoginModeUnset, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--login"), i18n.BoundStr("value", raw))
	}
	return parsed, nil
}

func mergeNodePrivilegeForUpdate(
	d NodeUpsertDraft,
	origPriv algebraic.Option[inventory.PrivilegePolicy],
) (algebraic.Option[inventory.PrivilegePolicy], error) {
	if d.ExplicitPrivMethod {
		return d.Privilege, nil
	}
	if !d.ExplicitPrivNonInteract && !d.ExplicitPrivPromptPat {
		return origPriv, nil
	}
	cur, ok := origPriv.Get()
	if !ok || !cur.IsValid() {
		return algebraic.None[inventory.PrivilegePolicy](), i18n.EF(clikit.ErrUsage, i18n.KeyCLIMissingRequiredFlag, i18n.Str("cmd", "privilege"), i18n.Str("flag", "--privilege"))
	}
	nonInteract := cur.NonInteractive()
	if d.ExplicitPrivNonInteract {
		nonInteract = d.PrivNonInteract
	}
	pat := cur.PromptPattern()
	if d.ExplicitPrivPromptPat {
		if d.PrivPromptPatRaw == "" {
			pat = algebraic.None[string]()
		} else {
			pat = algebraic.Some(d.PrivPromptPatRaw)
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
