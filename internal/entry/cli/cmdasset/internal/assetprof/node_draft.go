package assetprof

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetfmt"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetresolve"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// BuildNodeOrBundleDraft 校验节点及可选三实体内联参数，推导默认内联引用并构造 assetresolve.NodeUpsertDraft。
func BuildNodeOrBundleDraft(f NodeUpsertFlags, isUpdate bool) (assetresolve.NodeUpsertDraft, error) {
	hasAddr := strings.TrimSpace(f.AddrRaw) != ""
	hasUser := strings.TrimSpace(f.UserRaw) != ""
	if hasAddr != hasUser {
		return assetresolve.NodeUpsertDraft{}, i18n.EF(clikit.ErrUsage, i18n.KeyCLIHostsBundleIncomplete)
	}
	var newIDOpt algebraic.Option[inventory.NodeID]
	if strings.TrimSpace(f.NewIDRaw) != "" {
		nid, err := inventory.ParseNodeID(f.NewIDRaw)
		if err != nil {
			return assetresolve.NodeUpsertDraft{}, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--new-id"), i18n.BoundStr("value", f.NewIDRaw))
		}
		newIDOpt = algebraic.Some(nid)
	}
	explicitHost := strings.TrimSpace(f.HostRaw) != ""
	explicitIdent := strings.TrimSpace(f.IdentRaw) != ""
	if hasAddr {
		fillDefaultInlineRefs(&f, newIDOpt, explicitHost, explicitIdent)
	}
	draft, err := buildNodeBaseDraft(f)
	if err != nil {
		return assetresolve.NodeUpsertDraft{}, err
	}
	draft.NewID = newIDOpt
	draft.ExplicitHost = explicitHost
	draft.ExplicitIdent = explicitIdent
	if hasAddr {
		if err := populateInlineBundleDraft(f, &draft); err != nil {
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

func buildNodeBaseDraft(f NodeUpsertFlags) (assetresolve.NodeUpsertDraft, error) {
	id, err := inventory.ParseNodeID(f.IDRaw)
	if err != nil {
		return assetresolve.NodeUpsertDraft{}, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--id"), i18n.BoundStr("value", f.IDRaw))
	}
	hostID, err := inventory.ParseHostID(f.HostRaw)
	if err != nil {
		return assetresolve.NodeUpsertDraft{}, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--host"), i18n.BoundStr("value", f.HostRaw))
	}
	identID, err := inventory.ParseIdentityID(f.IdentRaw)
	if err != nil {
		return assetresolve.NodeUpsertDraft{}, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--identity"), i18n.BoundStr("value", f.IdentRaw))
	}
	proxy, err := assetfmt.BuildNodeProxyRoute(f.JumpRaw, f.ProxyCmdRaw)
	if err != nil {
		return assetresolve.NodeUpsertDraft{}, err
	}
	profOpt, err := assetfmt.BuildOptionalNodeProfile(f.DialectRaw, f.InterpRaw, f.LoginRaw)
	if err != nil {
		return assetresolve.NodeUpsertDraft{}, err
	}
	privPolicyOpt, err := clikit.BuildOptionalPrivilegePolicy(f.PrivMethodRaw, f.PrivNonInteract, f.PrivPromptPatRaw)
	if err != nil {
		return assetresolve.NodeUpsertDraft{}, err
	}
	var privOpt algebraic.Option[secret.Ref]
	if strings.TrimSpace(f.PrivRefRaw) != "" {
		ref, err := secret.ParseRef(f.PrivRefRaw)
		if err != nil {
			return assetresolve.NodeUpsertDraft{}, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--priv-password-ref"), i18n.BoundStr("value", f.PrivRefRaw))
		}
		privOpt = algebraic.Some(ref)
	}
	expRev, err := assetfmt.ParseOptionalRevision(f.ExpRevRaw)
	if err != nil {
		return assetresolve.NodeUpsertDraft{}, err
	}
	return assetresolve.NodeUpsertDraft{
		RawTargetID: id, RawHostID: hostID, IdentID: identID, Aliases: f.Aliases, Tags: f.Tags,
		Proxy: proxy, Execution: profOpt, Privilege: privPolicyOpt, PrivilegePasswordRef: privOpt,
		Description: f.Desc, ExpectedRevision: expRev, GCUnreferencedOldSecrets: f.GCOld,
		SyncDerivedID: f.SyncID, KeepOldIDAsAlias: f.KeepAlias,
		CascadeReferences: f.CascadeRefs, StrictPolicyDrift: f.StrictDrift,
	}, nil
}

func fillDefaultInlineRefs(f *NodeUpsertFlags, newIDOpt algebraic.Option[inventory.NodeID], explicitHost, explicitIdent bool) {
	effID := strings.TrimSpace(f.IDRaw)
	if nid, ok := newIDOpt.Get(); ok {
		effID = nid.String()
	}
	if effID == "" {
		return
	}
	if !explicitHost {
		f.HostRaw = "host-" + effID
	}
	if !explicitIdent {
		f.IdentRaw = "id-" + effID
	}
}

func populateInlineBundleDraft(f NodeUpsertFlags, draft *assetresolve.NodeUpsertDraft) error {
	ep, err := netaddr.ParseEndpoint(f.AddrRaw)
	if err != nil {
		return i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--address"), i18n.BoundStr("value", f.AddrRaw))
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
	draft.HasBundle = true
	draft.InlineEndpoint = ep
	draft.InlineUser = user
	draft.InlineAuth = auth
	return nil
}
