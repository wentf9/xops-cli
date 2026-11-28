package cmdasset

import (
	"context"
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
	"github.com/wentf9/xops-cli/internal/i18n"
)

type hostUpsertFlags struct {
	common    clikit.CommonFlags
	idRaw     string
	addrRaw   string
	aliasRaw  string
	desc      string
	tags      []inventory.Tag
	expRevRaw string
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
	req, err := buildHostMutationReq(f)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	initOpts := rt.EffectiveInitOptions(f.common.ConfigFile, f.common.Policy)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(runner clikit.SessionRunner) int {
		client, err := assetfmt.RequireInventoryClient(runner)
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		var res engine.MutationResult
		action := "create_host"
		if isUpdate {
			action = "update_host"
			res, err = client.UpdateHost(ctx, req)
		} else {
			res, err = client.CreateHost(ctx, req)
		}
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		return assetfmt.RenderMutationResult(rt, action, res, jsonOut)
	})
}

func parseHostUpsertFlags(args []string) (hostUpsertFlags, error) {
	var f hostUpsertFlags
	err := assetfmt.ParseValueLongFlags(args, &f.common, func(name, val, rawTok string) error {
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
	case "alias":
		f.aliasRaw = val
	case "desc", "description":
		f.desc = val
	case "tag", "tags":
		return assetfmt.ParseTagsCSV(val, &f.tags)
	case "expected-revision":
		f.expRevRaw = val
	default:
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", rawTok))
	}
	return nil
}

func buildHostMutationReq(f hostUpsertFlags) (engine.HostMutationRequest, error) {
	id, err := inventory.ParseHostID(f.idRaw)
	if err != nil {
		return engine.HostMutationRequest{}, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--id"), i18n.BoundStr("value", f.idRaw))
	}
	ep, err := netaddr.ParseEndpoint(f.addrRaw)
	if err != nil {
		return engine.HostMutationRequest{}, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--address"), i18n.BoundStr("value", f.addrRaw))
	}
	var aliasOpt algebraic.Option[inventory.Alias]
	if strings.TrimSpace(f.aliasRaw) != "" {
		a, err := inventory.ParseAlias(f.aliasRaw)
		if err != nil {
			return engine.HostMutationRequest{}, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--alias"), i18n.BoundStr("value", f.aliasRaw))
		}
		aliasOpt = algebraic.Some(a)
	}
	expRev, err := assetfmt.ParseOptionalRevision(f.expRevRaw)
	if err != nil {
		return engine.HostMutationRequest{}, err
	}
	host, err := inventory.NewHost(inventory.HostSpec{ID: id, Endpoint: ep, Alias: aliasOpt, Description: f.desc, Tags: f.tags})
	if err != nil {
		return engine.HostMutationRequest{}, domi18n.WrapSentinel(clikit.ErrUsage, err)
	}
	return engine.HostMutationRequest{Host: host, ExpectedRevision: expRev}, nil
}

type identityUpsertFlags struct {
	common     clikit.CommonFlags
	idRaw      string
	userRaw    string
	authKind   string
	passRefRaw string
	keyPaths   []string
	certPaths  []string
	passphrase string
	keyFP      string
	agentSpec  string
	desc       string
	tags       []inventory.Tag
	expRevRaw  string
	gcOld      bool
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
	initOpts := rt.EffectiveInitOptions(f.common.ConfigFile, f.common.Policy)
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
	err := assetfmt.ParseLongFlagsWithBool(args, &f.common, "gc-old-secrets", &f.gcOld, func(name, val, rawTok string) error {
		return applyIdentityFlagValue(name, val, rawTok, &f)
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
		return assetfmt.ParseTagsCSV(val, &f.tags)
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
	return engine.IdentityMutationRequest{Identity: ident, ExpectedRevision: expRev, GCUnreferencedOldSecrets: f.gcOld}, nil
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
