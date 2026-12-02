package cmdasset

import (
	"context"
	"io"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetfmt"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetresolve"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type nodeUpsertFlags struct {
	common           clikit.CommonFlags
	idRaw            string
	newIDRaw         string
	hostRaw          string
	identRaw         string
	aliases          []inventory.Alias
	tags             []inventory.Tag
	jumpRaw          string
	proxyCmdRaw      string
	dialectRaw       string
	interpRaw        string
	loginRaw         string
	privMethodRaw    string
	privNonInteract  bool
	privPromptPatRaw string
	privRefRaw       string
	desc             string
	expRevRaw        string
	gcOld            bool
	verify           bool
	syncID           bool
	keepAlias        bool
	cascadeRefs      bool
	strictDrift      bool
	addrRaw          string
	userRaw          string
	authKind         string
	passRefRaw       string
	keyPaths         []string
	certPaths        []string
	passphrase       string
	keyFP            string
	agentSpec        string
}

func runNodeUpsert(ctx context.Context, rt *clikit.Runtime, isUpdate bool, args []string) int {
	f, err := parseNodeUpsertFlags(args)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSON(clikit.HasJSONFlagForCommand("hosts", args)), err)
	}
	if f.common.ShowHelp {
		_, _ = io.WriteString(rt.Stdout, HostsHelpText(rt.Loc()))
		return clikit.ExitOK
	}
	jsonOut := rt.EffectiveJSON(f.common.JSON)
	if err := validateNodeUpsertFlagMode(isUpdate, f); err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	draft, err := buildNodeOrBundleDraft(f, isUpdate)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	initOpts := rt.EffectiveInitOptionsFromCommon(f.common)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(runner clikit.SessionRunner) int {
		if f.verify || draft.HasBundle || (isUpdate && (draft.NewID.IsSome() || draft.SyncDerivedID)) {
			return executeNodeBundleOrVerify(ctx, rt, runner, draft, isUpdate, f.verify, jsonOut)
		}
		return executeDirectNodeMutation(ctx, rt, runner, draft, isUpdate, jsonOut)
	})
}

func executeDirectNodeMutation(ctx context.Context, rt *clikit.Runtime, runner clikit.SessionRunner, draft assetresolve.NodeUpsertDraft, isUpdate, jsonOut bool) int {
	client, err := assetfmt.RequireInventoryClient(runner)
	if err != nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, err)
	}
	req, err := assetresolve.BuildDirectNodeMutationRequest(ctx, runner, draft, isUpdate)
	if err != nil {
		return failAssetMutationErr(rt, jsonOut, err)
	}
	action := "create_node"
	var res engine.MutationResult
	if isUpdate {
		action = "update_node"
		res, err = client.UpdateNode(ctx, req)
	} else {
		res, err = client.CreateNode(ctx, req)
	}
	if err != nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, err)
	}
	return assetfmt.RenderMutationResult(rt, action, res, jsonOut)
}

func validateNodeUpsertFlagMode(isUpdate bool, f nodeUpsertFlags) error {
	if isUpdate && f.verify {
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIHostsVerifyUpdateConflict)
	}
	if strings.TrimSpace(f.newIDRaw) != "" && f.syncID {
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIHostsNewIDSyncConflict)
	}
	if !isUpdate {
		for _, pair := range []struct {
			set  bool
			flag string
		}{
			{strings.TrimSpace(f.newIDRaw) != "", "--new-id"},
			{f.syncID, "--sync-id"},
			{f.keepAlias, "--keep-alias"},
			{f.cascadeRefs, "--cascade-refs"},
			{f.strictDrift, "--strict-policy-drift"},
		} {
			if pair.set {
				return i18n.EF(clikit.ErrUsage, i18n.KeyCLIHostsRenameFlagUpdateOnly, i18n.BoundStr("flag", pair.flag))
			}
		}
	}
	return nil
}

func parseNodeUpsertFlags(args []string) (nodeUpsertFlags, error) {
	var f nodeUpsertFlags
	err := assetfmt.ParseLongFlags(args, &f.common, func(cur *clikit.FlagCursor, tok string) error {
		return applyNodeLongFlag(cur, tok, &f)
	})
	return f, err
}

func applyNodeLongFlag(cur *clikit.FlagCursor, tok string, f *nodeUpsertFlags) error {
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
		return err
	case "verify":
		v, err := clikit.ParseOptionalBool(name, inlineVal, hasEq)
		f.verify = v
		return err
	case "sync-id":
		v, err := clikit.ParseOptionalBool(name, inlineVal, hasEq)
		f.syncID = v
		return err
	case "keep-alias":
		v, err := clikit.ParseOptionalBool(name, inlineVal, hasEq)
		f.keepAlias = v
		return err
	case "cascade-refs":
		v, err := clikit.ParseOptionalBool(name, inlineVal, hasEq)
		f.cascadeRefs = v
		return err
	case "strict-policy-drift":
		v, err := clikit.ParseOptionalBool(name, inlineVal, hasEq)
		f.strictDrift = v
		return err
	}
	val, err := cur.ConsumeLongValue(name, inlineVal, hasEq)
	if err != nil {
		return err
	}
	return applyNodeFlagValue(name, val, tok, f)
}

func applyNodeFlagValue(name, val, rawTok string, f *nodeUpsertFlags) error {
	switch name {
	case "id":
		f.idRaw = val
	case "new-id":
		f.newIDRaw = val
	case "host":
		f.hostRaw = val
	case "identity":
		f.identRaw = val
	case "alias", "aliases":
		return assetfmt.ParseAliasesCSV("--"+name, val, &f.aliases)
	case "tag", "tags":
		return assetfmt.ParseTagsCSV("--"+name, val, &f.tags)
	case "jump", "proxy-jump":
		f.jumpRaw = val
	case "proxy-command":
		f.proxyCmdRaw = val
	case "dialect":
		f.dialectRaw = val
	case "interpreter":
		f.interpRaw = val
	case "login":
		f.loginRaw = val
	case "privilege":
		f.privMethodRaw = val
	case "privilege-prompt-pattern":
		f.privPromptPatRaw = val
	case "priv-password-ref":
		f.privRefRaw = val
	case "desc", "description":
		f.desc = val
	case "expected-revision":
		f.expRevRaw = val
	default:
		return applyNodeInlineBundleFlag(name, val, rawTok, f)
	}
	return nil
}

func applyNodeInlineBundleFlag(name, val, rawTok string, f *nodeUpsertFlags) error {
	switch name {
	case "address", "endpoint":
		f.addrRaw = val
	case "user":
		f.userRaw = val
	case "auth-kind":
		f.authKind = val
	case "password-ref":
		f.passRefRaw = val
	case "key-path":
		f.keyPaths = append(f.keyPaths, val)
	case "cert-path":
		f.certPaths = append(f.certPaths, val)
	case "passphrase-ref":
		f.passphrase = val
	case "key-fingerprint":
		f.keyFP = val
	case "agent-spec":
		f.agentSpec = val
	default:
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", rawTok))
	}
	return nil
}

func buildNodeBaseDraft(f nodeUpsertFlags) (assetresolve.NodeUpsertDraft, error) {
	id, err := inventory.ParseNodeID(f.idRaw)
	if err != nil {
		return assetresolve.NodeUpsertDraft{}, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--id"), i18n.BoundStr("value", f.idRaw))
	}
	hostID, err := inventory.ParseHostID(f.hostRaw)
	if err != nil {
		return assetresolve.NodeUpsertDraft{}, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--host"), i18n.BoundStr("value", f.hostRaw))
	}
	identID, err := inventory.ParseIdentityID(f.identRaw)
	if err != nil {
		return assetresolve.NodeUpsertDraft{}, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--identity"), i18n.BoundStr("value", f.identRaw))
	}
	proxy, err := assetfmt.BuildNodeProxyRoute(f.jumpRaw, f.proxyCmdRaw)
	if err != nil {
		return assetresolve.NodeUpsertDraft{}, err
	}
	profOpt, err := assetfmt.BuildOptionalNodeProfile(f.dialectRaw, f.interpRaw, f.loginRaw)
	if err != nil {
		return assetresolve.NodeUpsertDraft{}, err
	}
	privPolicyOpt, err := clikit.BuildOptionalPrivilegePolicy(f.privMethodRaw, f.privNonInteract, f.privPromptPatRaw)
	if err != nil {
		return assetresolve.NodeUpsertDraft{}, err
	}
	var privOpt algebraic.Option[secret.Ref]
	if strings.TrimSpace(f.privRefRaw) != "" {
		ref, err := secret.ParseRef(f.privRefRaw)
		if err != nil {
			return assetresolve.NodeUpsertDraft{}, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--priv-password-ref"), i18n.BoundStr("value", f.privRefRaw))
		}
		privOpt = algebraic.Some(ref)
	}
	expRev, err := assetfmt.ParseOptionalRevision(f.expRevRaw)
	if err != nil {
		return assetresolve.NodeUpsertDraft{}, err
	}
	return assetresolve.NodeUpsertDraft{
		RawTargetID: id, RawHostID: hostID, IdentID: identID, Aliases: f.aliases, Tags: f.tags,
		Proxy: proxy, Execution: profOpt, Privilege: privPolicyOpt, PrivilegePasswordRef: privOpt,
		Description: f.desc, ExpectedRevision: expRev, GCUnreferencedOldSecrets: f.gcOld,
		SyncDerivedID: f.syncID, KeepOldIDAsAlias: f.keepAlias,
		CascadeReferences: f.cascadeRefs, StrictPolicyDrift: f.strictDrift,
	}, nil
}

type assetDeleteFlags struct {
	common    clikit.CommonFlags
	expRevRaw string
	delUnused bool
	reqUnref  bool
	pos       []string
}

func runAssetDelete(ctx context.Context, rt *clikit.Runtime, kind string, args []string) int {
	f, err := parseAssetDeleteFlags(args)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSON(clikit.HasJSONFlagForCommand("hosts", args)), err)
	}
	if f.common.ShowHelp {
		_, _ = io.WriteString(rt.Stdout, HostsHelpText(rt.Loc()))
		return clikit.ExitOK
	}
	jsonOut := rt.EffectiveJSON(f.common.JSON)
	if len(f.pos) != 1 {
		return rt.Fail(clikit.ExitUsage, jsonOut, i18n.EF(clikit.ErrUsage, i18n.KeyCLIArgCountExact, i18n.Str("cmd", "delete-"+kind), i18n.Int("count", 1), i18n.Str("usage", "<id>")))
	}
	expRev, err := assetfmt.ParseOptionalRevision(f.expRevRaw)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	req := engine.DeleteAssetRequest{
		ID: f.pos[0], ExpectedRevision: expRev,
		DeleteUnusedSecrets: f.delUnused, RequireSecretsUnreferenced: f.reqUnref,
	}
	initOpts := rt.EffectiveInitOptionsFromCommon(f.common)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(runner clikit.SessionRunner) int {
		client, err := assetfmt.RequireInventoryClient(runner)
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		if req, err = assetfmt.ResolveCLIDeleteAssetID(ctx, runner, kind, req); err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		res, err := dispatchDeleteAsset(ctx, client, kind, req)
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		return assetfmt.RenderMutationResult(rt, "delete_"+kind, res, jsonOut)
	})
}

func parseAssetDeleteFlags(args []string) (assetDeleteFlags, error) {
	var f assetDeleteFlags
	err := assetfmt.ParseLongFlags(args, &f.common, func(cur *clikit.FlagCursor, tok string) error {
		if strings.HasPrefix(tok, "--") {
			return applyAssetDeleteLongFlag(cur, tok, &f)
		}
		if strings.HasPrefix(tok, "-") && tok != "-" {
			return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", tok))
		}
		f.pos = append(f.pos, tok)
		return nil
	})
	return f, err
}

func applyAssetDeleteLongFlag(cur *clikit.FlagCursor, tok string, f *assetDeleteFlags) error {
	name, inlineVal, hasEq := clikit.SplitLongFlag(tok)
	switch name {
	case "expected-revision":
		val, err := cur.ConsumeLongValue(name, inlineVal, hasEq)
		f.expRevRaw = val
		return err
	case "delete-unused-secrets":
		v, err := clikit.ParseOptionalBool(name, inlineVal, hasEq)
		f.delUnused = v
		return err
	case "require-unreferenced":
		v, err := clikit.ParseOptionalBool(name, inlineVal, hasEq)
		f.reqUnref = v
		return err
	default:
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", tok))
	}
}

func dispatchDeleteAsset(ctx context.Context, client clikit.InventoryClient, kind string, req engine.DeleteAssetRequest) (engine.MutationResult, error) {
	switch kind {
	case "host":
		return client.DeleteHost(ctx, req)
	case "identity":
		return client.DeleteIdentity(ctx, req)
	default:
		return client.DeleteNode(ctx, req)
	}
}
