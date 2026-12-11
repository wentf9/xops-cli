package assetprof

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetfmt"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetresolve"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func BuildNodeOrBundleDraft(f NodeUpsertFlags, isUpdate bool) (assetresolve.NodeUpsertDraft, error) {
	hasAddr := strings.TrimSpace(f.AddrRaw) != ""
	hasUser := strings.TrimSpace(f.UserRaw) != ""
	hasAuth := hasQuickAddInlineAuth(f.Auth)
	explicitHost := f.ExplicitHost || strings.TrimSpace(f.HostRaw) != ""
	explicitIdent := f.ExplicitIdent || strings.TrimSpace(f.IdentRaw) != ""
	if err := validateNodeInlineMode(isUpdate, hasAddr, hasUser, hasAuth, explicitIdent, len(f.Profiles) > 0); err != nil {
		return assetresolve.NodeUpsertDraft{}, err
	}
	var newIDOpt algebraic.Option[inventory.NodeID]
	if strings.TrimSpace(f.NewIDRaw) != "" {
		nid, err := inventory.ParseNodeID(f.NewIDRaw)
		if err != nil {
			return assetresolve.NodeUpsertDraft{}, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--new-id"), i18n.BoundStr("value", f.NewIDRaw))
		}
		newIDOpt = algebraic.Some(nid)
	}
	if hasAddr {
		fillDefaultInlineRefs(&f, newIDOpt, explicitHost, explicitIdent, hasUser)
	}
	draft, err := buildNodeBaseDraft(f, isUpdate)
	if err != nil {
		return assetresolve.NodeUpsertDraft{}, err
	}
	draft.NewID = newIDOpt
	draft.ExplicitHost = explicitHost
	draft.ExplicitIdent = explicitIdent
	if hasAddr {
		if err := populateInlineBundleDraft(f, hasUser, &draft); err != nil {
			return assetresolve.NodeUpsertDraft{}, err
		}
	}
	if !isUpdate {
		if err := assetresolve.ValidateCreateDraft(draft); err != nil {
			return assetresolve.NodeUpsertDraft{}, err
		}
	}
	return draft, nil
}

func validateNodeInlineMode(isUpdate, hasAddr, hasUser, hasAuth, explicitIdent, hasProfiles bool) error {
	if !hasUser && hasAuth {
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIHostsBundleIncomplete)
	}
	if hasUser && !hasAddr {
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIHostsBundleIncomplete)
	}
	if hasAddr && !hasUser && !isUpdate && !hasProfiles && !explicitIdent {
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIHostsBundleIncomplete)
	}
	return nil
}

func buildNodeBaseDraft(f NodeUpsertFlags, isUpdate bool) (assetresolve.NodeUpsertDraft, error) {
	id, hostID, identOpt, err := parseNodeIdentityRefs(f, isUpdate)
	if err != nil {
		return assetresolve.NodeUpsertDraft{}, err
	}
	proxy, profOpt, privPolicyOpt, privOpt, err := parseNodeBehaviorFields(f, isUpdate)
	if err != nil {
		return assetresolve.NodeUpsertDraft{}, err
	}
	expRev, err := assetfmt.ParseOptionalRevision(f.ExpRevRaw)
	if err != nil {
		return assetresolve.NodeUpsertDraft{}, err
	}
	return assetresolve.NodeUpsertDraft{
		RawTargetID: id, RawHostID: hostID, IdentID: identOpt,
		Profiles: f.Profiles, ExplicitProfiles: f.ExplicitProfiles,
		Aliases: f.Aliases, ExplicitAliases: f.ExplicitAliases,
		Tags: f.Tags, ExplicitTags: f.ExplicitTags,
		Proxy: proxy, ExplicitProxy: f.ExplicitProxy,
		Execution: profOpt, ExplicitExec: f.ExplicitExec,
		ExplicitDialect: f.ExplicitDialect, DialectRaw: f.DialectRaw,
		ExplicitInterp: f.ExplicitInterp, InterpRaw: f.InterpRaw,
		ExplicitLogin: f.ExplicitLogin, LoginRaw: f.LoginRaw,
		Privilege: privPolicyOpt, ExplicitPrivMethod: f.ExplicitPrivMethod,
		ExplicitPrivNonInteract: f.ExplicitPrivNonInteract, PrivNonInteract: f.PrivNonInteract,
		ExplicitPrivPromptPat: f.ExplicitPrivPromptPat, PrivPromptPatRaw: f.PrivPromptPatRaw,
		PrivilegePasswordRef: privOpt, ExplicitPrivRef: f.ExplicitPrivRef,
		Description: f.Desc, ExplicitDesc: f.ExplicitDesc,
		ExpectedRevision: expRev, GCUnreferencedOldSecrets: f.GCOld,
		SyncDerivedID: f.SyncID, KeepOldIDAsAlias: f.KeepAlias,
		CascadeReferences: f.CascadeRefs, StrictPolicyDrift: f.StrictDrift,
	}, nil
}

func parseNodeIdentityRefs(f NodeUpsertFlags, isUpdate bool) (id inventory.NodeID, hostID inventory.HostID, identOpt algebraic.Option[inventory.IdentityID], err error) {
	id, err = inventory.ParseNodeID(f.IDRaw)
	if err != nil {
		return id, hostID, identOpt, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--id"), i18n.BoundStr("value", f.IDRaw))
	}
	if !isUpdate || strings.TrimSpace(f.HostRaw) != "" || f.ExplicitHost {
		hostID, err = inventory.ParseHostID(f.HostRaw)
		if err != nil {
			return id, hostID, identOpt, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--host"), i18n.BoundStr("value", f.HostRaw))
		}
	}
	if strings.TrimSpace(f.IdentRaw) != "" {
		identID, iErr := inventory.ParseIdentityID(f.IdentRaw)
		if iErr != nil {
			return id, hostID, identOpt, i18n.WrapS(clikit.ErrUsage, iErr, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--identity"), i18n.BoundStr("value", f.IdentRaw))
		}
		identOpt = algebraic.Some(identID)
	}
	return id, hostID, identOpt, nil
}

func parseNodeBehaviorFields(f NodeUpsertFlags, isUpdate bool) (
	proxy option.ProxyRoute,
	profOpt algebraic.Option[execution.LaunchProfile],
	privPolicyOpt algebraic.Option[inventory.PrivilegePolicy],
	privOpt algebraic.Option[secret.Ref],
	err error,
) {
	if proxy, err = assetfmt.BuildNodeProxyRoute(f.JumpRaw, f.ProxyCmdRaw); err != nil {
		return nil, profOpt, privPolicyOpt, privOpt, err
	}
	if !isUpdate {
		if profOpt, err = assetfmt.BuildOptionalNodeProfile(f.DialectRaw, f.InterpRaw, f.LoginRaw); err != nil {
			return nil, profOpt, privPolicyOpt, privOpt, err
		}
	}
	if !isUpdate || f.ExplicitPrivMethod {
		if privPolicyOpt, err = clikit.BuildOptionalPrivilegePolicy(f.PrivMethodRaw, f.PrivNonInteract, f.PrivPromptPatRaw); err != nil {
			return nil, profOpt, privPolicyOpt, privOpt, err
		}
	}
	if strings.TrimSpace(f.PrivRefRaw) != "" {
		ref, pErr := secret.ParseRef(f.PrivRefRaw)
		if pErr != nil {
			return nil, profOpt, privPolicyOpt, privOpt, i18n.WrapS(clikit.ErrUsage, pErr, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--priv-password-ref"), i18n.BoundStr("value", f.PrivRefRaw))
		}
		privOpt = algebraic.Some(ref)
	}
	return proxy, profOpt, privPolicyOpt, privOpt, nil
}

func fillDefaultInlineRefs(f *NodeUpsertFlags, newIDOpt algebraic.Option[inventory.NodeID], explicitHost, explicitIdent, hasUser bool) {
	effID := strings.TrimSpace(f.IDRaw)
	if nid, ok := newIDOpt.Get(); ok {
		effID = nid.String()
	}
	if effID == "" {
		return
	}
	if !explicitHost {
		f.HostRaw = inventory.FormatBoundedDerivedID("host-", effID)
	}
	if hasUser && !explicitIdent {
		f.IdentRaw = inventory.FormatBoundedDerivedID("id-", effID)
	}
}

func populateInlineBundleDraft(f NodeUpsertFlags, hasUser bool, draft *assetresolve.NodeUpsertDraft) error {
	ep, err := netaddr.ParseEndpoint(f.AddrRaw)
	if err != nil {
		return i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--address"), i18n.BoundStr("value", f.AddrRaw))
	}
	draft.HasBundle = true
	draft.InlineEndpoint = ep
	if !hasUser {
		return nil
	}
	user, err := option.ParseUsername(f.UserRaw)
	if err != nil {
		return i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--user"), i18n.BoundStr("value", f.UserRaw))
	}
	authFlags := f.Auth
	authFlags.AuthKind = strings.ToLower(strings.TrimSpace(authFlags.AuthKind))
	if authFlags.AuthKind == "" {
		authFlags.AuthKind = "agent"
	}
	auth, err := BuildAuthMethod(authFlags)
	if err != nil {
		return err
	}
	draft.HasInlineIdentity = true
	draft.InlineUser = user
	draft.InlineAuth = auth
	return nil
}
