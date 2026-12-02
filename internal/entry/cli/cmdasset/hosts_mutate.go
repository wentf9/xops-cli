package cmdasset

import (
	"context"
	"errors"
	"io"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetfmt"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetresolve"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type hostUpsertFlags struct {
	common      clikit.CommonFlags
	idRaw       string
	addrRaw     string
	aliases     []inventory.Alias
	desc        string
	tags        []inventory.Tag
	expRevRaw   string
	syncNodeIDs bool
}

func runHostUpsert(ctx context.Context, rt *clikit.Runtime, isUpdate bool, args []string) int {
	f, err := parseHostUpsertFlags(args)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSON(clikit.HasJSONFlagForCommand("hosts", args)), err)
	}
	if f.common.ShowHelp {
		_, _ = io.WriteString(rt.Stdout, HostsHelpText(rt.Loc()))
		return clikit.ExitOK
	}
	jsonOut := rt.EffectiveJSON(f.common.JSON)
	draft, err := buildHostUpsertDraft(f)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	var createReq engine.HostMutationRequest
	if !isUpdate {
		if createReq, err = assetresolve.BuildCreateHostRequest(draft); err != nil {
			return rt.Fail(clikit.ExitUsage, jsonOut, err)
		}
	}
	initOpts := rt.EffectiveInitOptionsFromCommon(f.common)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(runner clikit.SessionRunner) int {
		return executeHostUpsert(ctx, rt, runner, draft, createReq, isUpdate, jsonOut)
	})
}

func executeHostUpsert(
	ctx context.Context,
	rt *clikit.Runtime,
	runner clikit.SessionRunner,
	draft assetresolve.HostUpsertDraft,
	createReq engine.HostMutationRequest,
	isUpdate bool,
	jsonOut bool,
) int {
	client, err := assetfmt.RequireInventoryClient(runner)
	if err != nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, err)
	}
	var res engine.MutationResult
	action := "create_host"
	if isUpdate {
		action = "update_host"
		req, rErr := assetresolve.BuildUpdateHostRequest(ctx, runner, draft)
		if rErr != nil {
			return failAssetMutationErr(rt, jsonOut, rErr)
		}
		res, err = client.UpdateHost(ctx, req)
	} else {
		res, err = client.CreateHost(ctx, createReq)
	}
	if err != nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, err)
	}
	return assetfmt.RenderMutationResult(rt, action, res, jsonOut)
}

func failAssetMutationErr(rt *clikit.Runtime, jsonOut bool, err error) int {
	if errors.Is(err, clikit.ErrUsage) {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	return rt.Fail(clikit.ExitGeneral, jsonOut, err)
}

func parseHostUpsertFlags(args []string) (hostUpsertFlags, error) {
	var f hostUpsertFlags
	err := assetfmt.ParseLongFlagsWithBool(args, &f.common, "sync-node-ids", &f.syncNodeIDs, func(name, val, rawTok string) error {
		return applyHostFlagValue(name, val, rawTok, &f)
	})
	return f, err
}

func applyHostFlagValue(name, val, rawTok string, f *hostUpsertFlags) error {
	switch name {
	case "id":
		f.idRaw = val
	case "address", "endpoint":
		f.addrRaw = val
	case "alias", "aliases":
		return assetfmt.ParseAliasesCSV("--"+name, val, &f.aliases)
	case "desc", "description":
		f.desc = val
	case "tag", "tags":
		return assetfmt.ParseTagsCSV("--"+name, val, &f.tags)
	case "expected-revision":
		f.expRevRaw = val
	default:
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", rawTok))
	}
	return nil
}

func buildHostUpsertDraft(f hostUpsertFlags) (assetresolve.HostUpsertDraft, error) {
	id, err := inventory.ParseHostID(f.idRaw)
	if err != nil {
		return assetresolve.HostUpsertDraft{}, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--id"), i18n.BoundStr("value", f.idRaw))
	}
	ep, err := netaddr.ParseEndpoint(f.addrRaw)
	if err != nil {
		return assetresolve.HostUpsertDraft{}, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--address"), i18n.BoundStr("value", f.addrRaw))
	}
	expRev, err := assetfmt.ParseOptionalRevision(f.expRevRaw)
	if err != nil {
		return assetresolve.HostUpsertDraft{}, err
	}
	return assetresolve.HostUpsertDraft{
		RawID: id, Endpoint: ep, Aliases: f.aliases, Description: f.desc,
		Tags: f.tags, SyncNodeIDs: f.syncNodeIDs, ExpectedRev: expRev,
	}, nil
}

type identityUpsertFlags struct {
	common      clikit.CommonFlags
	idRaw       string
	userRaw     string
	authKind    string
	passRefRaw  string
	keyPaths    []string
	certPaths   []string
	passphrase  string
	keyFP       string
	agentSpec   string
	desc        string
	tags        []inventory.Tag
	expRevRaw   string
	gcOld       bool
	syncNodeIDs bool
}

func runIdentityUpsert(ctx context.Context, rt *clikit.Runtime, isUpdate bool, args []string) int {
	f, err := parseIdentityUpsertFlags(args)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSON(clikit.HasJSONFlagForCommand("hosts", args)), err)
	}
	if f.common.ShowHelp {
		_, _ = io.WriteString(rt.Stdout, HostsHelpText(rt.Loc()))
		return clikit.ExitOK
	}
	jsonOut := rt.EffectiveJSON(f.common.JSON)
	req, err := buildIdentityMutationReq(f)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	initOpts := rt.EffectiveInitOptionsFromCommon(f.common)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(runner clikit.SessionRunner) int {
		client, err := assetfmt.RequireInventoryClient(runner)
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		var res engine.MutationResult
		action := "create_identity"
		if isUpdate {
			action = "update_identity"
			res, err = client.UpdateIdentity(ctx, req)
		} else {
			res, err = client.CreateIdentity(ctx, req)
		}
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		return assetfmt.RenderMutationResult(rt, action, res, jsonOut)
	})
}

func parseIdentityUpsertFlags(args []string) (identityUpsertFlags, error) {
	f := identityUpsertFlags{authKind: "agent"}
	err := assetfmt.ParseLongFlags(args, &f.common, func(cur *clikit.FlagCursor, tok string) error {
		name, inlineVal, hasEq, isLong := clikit.ParseLongFlagName(tok)
		if !isLong {
			return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", tok))
		}
		if name == "gc-old-secrets" {
			v, pErr := clikit.ParseOptionalBool(name, inlineVal, hasEq)
			f.gcOld = v
			return pErr
		}
		if name == "sync-node-ids" {
			v, pErr := clikit.ParseOptionalBool(name, inlineVal, hasEq)
			f.syncNodeIDs = v
			return pErr
		}
		val, cErr := cur.ConsumeLongValue(name, inlineVal, hasEq)
		if cErr != nil {
			return cErr
		}
		return applyIdentityFlagValue(name, val, tok, &f)
	})
	return f, err
}

func applyIdentityFlagValue(name, val, rawTok string, f *identityUpsertFlags) error {
	switch name {
	case "id":
		f.idRaw = val
	case "user":
		f.userRaw = val
	case "auth-kind":
		f.authKind = strings.ToLower(strings.TrimSpace(val))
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
	case "desc", "description":
		f.desc = val
	case "tag", "tags":
		return assetfmt.ParseTagsCSV("--"+name, val, &f.tags)
	case "expected-revision":
		f.expRevRaw = val
	default:
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", rawTok))
	}
	return nil
}

func buildIdentityMutationReq(f identityUpsertFlags) (engine.IdentityMutationRequest, error) {
	id, err := inventory.ParseIdentityID(f.idRaw)
	if err != nil {
		return engine.IdentityMutationRequest{}, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--id"), i18n.BoundStr("value", f.idRaw))
	}
	user, err := option.ParseUsername(f.userRaw)
	if err != nil {
		return engine.IdentityMutationRequest{}, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--user"), i18n.BoundStr("value", f.userRaw))
	}
	auth, err := buildAuthMethod(f)
	if err != nil {
		return engine.IdentityMutationRequest{}, err
	}
	expRev, err := assetfmt.ParseOptionalRevision(f.expRevRaw)
	if err != nil {
		return engine.IdentityMutationRequest{}, err
	}
	ident, err := inventory.NewIdentity(inventory.IdentitySpec{ID: id, User: user, Auth: auth, Description: f.desc, Tags: f.tags})
	if err != nil {
		return engine.IdentityMutationRequest{}, domi18n.WrapSentinel(clikit.ErrUsage, err)
	}
	return engine.IdentityMutationRequest{
		Identity: ident, SyncDerivedNodeIDs: f.syncNodeIDs, ExpectedRevision: expRev, GCUnreferencedOldSecrets: f.gcOld,
	}, nil
}

func buildAuthMethod(f identityUpsertFlags) (inventory.AuthMethod, error) {
	switch f.authKind {
	case "agent":
		var specOpt algebraic.Option[inventory.AgentSpec]
		if strings.TrimSpace(f.agentSpec) != "" {
			s, err := inventory.ParseAgentSpec(f.agentSpec)
			if err != nil {
				return nil, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--agent-spec"), i18n.BoundStr("value", f.agentSpec))
			}
			specOpt = algebraic.Some(s)
		}
		return inventory.NewAuthAgent(specOpt)
	case "password":
		if strings.TrimSpace(f.passRefRaw) == "" {
			return inventory.NewAuthPasswordPrompt(), nil
		}
		ref, err := secret.ParseRef(f.passRefRaw)
		if err != nil {
			return nil, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--password-ref"), i18n.BoundStr("value", f.passRefRaw))
		}
		return inventory.NewAuthPassword(ref)
	case "private_key":
		return buildPrivateKeyAuth(f)
	default:
		return nil, i18n.EF(clikit.ErrUsage, i18n.KeyCLIInvalidFlagValueEnum, i18n.Str("flag", "--auth-kind"), i18n.Str("allowed", "agent|password|private_key"), i18n.BoundStr("value", f.authKind))
	}
}

func buildPrivateKeyAuth(f identityUpsertFlags) (inventory.AuthMethod, error) {
	neKeys, err := assetfmt.ParseKeyPaths(f.keyPaths)
	if err != nil {
		return nil, err
	}
	certs, err := assetfmt.ParseCertPaths(f.certPaths)
	if err != nil {
		return nil, err
	}
	pbOpt, err := assetfmt.BuildPassphraseBinding(f.passphrase, f.keyFP)
	if err != nil {
		return nil, err
	}
	return inventory.NewAuthPrivateKey(neKeys, pbOpt, certs)
}
