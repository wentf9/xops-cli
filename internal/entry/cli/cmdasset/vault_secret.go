package cmdasset

import (
	"context"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/cliflag"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetfmt"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type vaultSecretRefsClient interface {
	FindSecretReferences(ctx context.Context, req engine.FindSecretReferencesRequest) ([]inventory.SecretReference, error)
}

type vaultSecretDeleteClient interface {
	DeleteSecret(ctx context.Context, req engine.DeleteSecretRequest) error
}

type vaultSecretGCClient interface {
	GCUnreferencedSecrets(ctx context.Context, req engine.GCUnreferencedRequest) (engine.GCUnreferencedResult, error)
}

type enrollKeyIdentityClient interface {
	EnrollEncryptedPrivateKeyIdentity(ctx context.Context, req engine.EnrollEncryptedPrivateKeyRequest) (engine.EnrollEncryptedPrivateKeyResult, error)
}

var (
	_ vaultSecretRefsClient   = (*engine.VaultFacade)(nil)
	_ vaultSecretDeleteClient = (*engine.VaultFacade)(nil)
	_ vaultSecretGCClient     = (*engine.VaultFacade)(nil)
	_ enrollKeyIdentityClient = (*engine.InventoryFacade)(nil)
)

func runVaultRefs(ctx context.Context, rt *clikit.Runtime, args []string) int {
	spec := assetfmt.VaultLeafSpec("refs")
	var common clikit.CommonFlags
	pos, err := assetfmt.ParseSpecFlags(spec, args, true, &common, nil)
	lr := assetfmt.FinishLeafParse(rt, spec, args, common, err, helpOf(i18n.KeyCLIHelpVaultSecrets))
	if lr.Handled {
		return lr.ExitCode
	}
	rt, jsonOut := lr.RT, lr.JSONOut
	if len(pos) != 1 || strings.TrimSpace(pos[0]) == "" {
		return rt.Fail(clikit.ExitUsage, jsonOut, i18n.EF(clikit.ErrUsage, i18n.KeyCLIArgCountExact, i18n.Str("cmd", "vault refs"), i18n.Int("count", 1), i18n.Str("usage", "<store>/<item>")))
	}
	ref, err := assetfmt.ParseSecretRefField(pos[0])
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	initOpts := rt.EffectiveInitOptionsFromCommon(common)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(clients clikit.EngineClients) int {
		client, err := clikit.RequireCap[vaultSecretRefsClient](clients.Vault, "VaultSecretClient")
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		refs, err := client.FindSecretReferences(ctx, engine.FindSecretReferencesRequest{Ref: ref})
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		return assetfmt.RenderVaultRefs(rt, ref, refs, jsonOut)
	})
}

func runVaultDelete(ctx context.Context, rt *clikit.Runtime, args []string) int {
	spec := assetfmt.VaultLeafSpec("delete")
	var common clikit.CommonFlags
	pos, err := assetfmt.ParseSpecFlags(spec, args, true, &common, nil)
	lr := assetfmt.FinishLeafParse(rt, spec, args, common, err, helpOf(i18n.KeyCLIHelpVaultSecrets))
	if lr.Handled {
		return lr.ExitCode
	}
	rt, jsonOut := lr.RT, lr.JSONOut
	if len(pos) != 1 || strings.TrimSpace(pos[0]) == "" {
		return rt.Fail(clikit.ExitUsage, jsonOut, i18n.EF(clikit.ErrUsage, i18n.KeyCLIArgCountExact, i18n.Str("cmd", "vault delete"), i18n.Int("count", 1), i18n.Str("usage", "<store>/<item>")))
	}
	ref, err := assetfmt.ParseSecretRefField(pos[0])
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	initOpts := rt.EffectiveInitOptionsFromCommon(common)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(clients clikit.EngineClients) int {
		client, err := clikit.RequireCap[vaultSecretDeleteClient](clients.Vault, "VaultSecretClient")
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		if err := client.DeleteSecret(ctx, engine.DeleteSecretRequest{Ref: ref}); err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		return assetfmt.RenderVaultDeleted(rt, ref, jsonOut)
	})
}

func runVaultGC(ctx context.Context, rt *clikit.Runtime, args []string) int {
	spec := assetfmt.VaultLeafSpec("gc")
	var common clikit.CommonFlags
	pos, err := assetfmt.ParseSpecFlags(spec, args, true, &common, nil)
	lr := assetfmt.FinishLeafParse(rt, spec, args, common, err, helpOf(i18n.KeyCLIHelpVaultSecrets))
	if lr.Handled {
		return lr.ExitCode
	}
	rt, jsonOut := lr.RT, lr.JSONOut
	if len(pos) == 0 {
		return rt.Fail(clikit.ExitUsage, jsonOut, i18n.EF(clikit.ErrUsage, i18n.KeyCLIArgCountAtLeast, i18n.Str("cmd", "vault gc"), i18n.Int("count", 1), i18n.Str("usage", "<store>/<item>...")))
	}
	candidates, err := assetfmt.ParseSecretRefList(pos)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	initOpts := rt.EffectiveInitOptionsFromCommon(common)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(clients clikit.EngineClients) int {
		client, err := clikit.RequireCap[vaultSecretGCClient](clients.Vault, "VaultSecretClient")
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		res, err := client.GCUnreferencedSecrets(ctx, engine.GCUnreferencedRequest{Candidates: candidates})
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		return assetfmt.RenderVaultGC(rt, res, jsonOut)
	})
}

type enrollKeyFlags struct {
	common    clikit.CommonFlags
	idRaw     string
	userRaw   string
	keyRaw    string
	certPaths []string
	store     string
	fpRaw     string
	desc      string
	tags      []inventory.Tag
	expRevRaw string
	replace   bool
}

func runVaultEnrollKey(ctx context.Context, rt *clikit.Runtime, args []string) int {
	spec := assetfmt.VaultLeafSpec("enroll-key")
	f, err := parseEnrollKeyFlags(spec, args)
	lr := assetfmt.FinishLeafParse(rt, spec, args, f.common, err, helpOf(i18n.KeyCLIHelpVaultEnrollKey))
	if lr.Handled {
		return lr.ExitCode
	}
	rt, jsonOut := lr.RT, lr.JSONOut
	req, err := buildEnrollKeyRequest(f)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	initOpts := rt.EffectiveInitOptionsFromCommon(f.common)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(clients clikit.EngineClients) int {
		client, err := clikit.RequireCap[enrollKeyIdentityClient](clients.Inventory, "IdentityMutationClient")
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		res, err := client.EnrollEncryptedPrivateKeyIdentity(ctx, req)
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		return assetfmt.RenderVaultEnrolled(rt, res, jsonOut)
	})
}

func parseEnrollKeyFlags(spec cliflag.CommandSpec, args []string) (enrollKeyFlags, error) {
	var f enrollKeyFlags
	_, err := assetfmt.ParseSpecFlags(spec, args, false, &f.common, func(occ cliflag.Occurrence) error {
		switch occ.ID {
		case "replace":
			f.replace = occ.BoolVal
		case "id":
			f.idRaw = occ.Value
		case "user":
			f.userRaw = occ.Value
		case "key":
			f.keyRaw = occ.Value
		case "cert":
			f.certPaths = append(f.certPaths, occ.Value)
		case "store":
			f.store = occ.Value
		case "fingerprint":
			f.fpRaw = occ.Value
		case "desc":
			f.desc = occ.Value
		case "tag":
			return assetfmt.ParseTagsCSV(clikit.OccFlagLabel(occ), occ.Value, &f.tags)
		case "expected-revision":
			f.expRevRaw = occ.Value
		default:
			return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", clikit.OccFlagLabel(occ)))
		}
		return nil
	})
	return f, err
}

func buildEnrollKeyRequest(f enrollKeyFlags) (engine.EnrollEncryptedPrivateKeyRequest, error) {
	id, err := inventory.ParseIdentityID(f.idRaw)
	if err != nil {
		return engine.EnrollEncryptedPrivateKeyRequest{}, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--id"), i18n.BoundStr("value", f.idRaw))
	}
	user, err := option.ParseUsername(f.userRaw)
	if err != nil {
		return engine.EnrollEncryptedPrivateKeyRequest{}, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--user"), i18n.BoundStr("value", f.userRaw))
	}
	keySpec, err := inventory.ParseKeyPathSpec(f.keyRaw)
	if err != nil {
		return engine.EnrollEncryptedPrivateKeyRequest{}, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--key-path"), i18n.BoundStr("value", f.keyRaw))
	}
	certs, err := assetfmt.ParseCertPaths(f.certPaths)
	if err != nil {
		return engine.EnrollEncryptedPrivateKeyRequest{}, err
	}
	var fpOpt algebraic.Option[inventory.KeyFingerprint]
	if strings.TrimSpace(f.fpRaw) != "" {
		fp, err := inventory.ParseKeyFingerprint(f.fpRaw)
		if err != nil {
			return engine.EnrollEncryptedPrivateKeyRequest{}, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--fingerprint"), i18n.BoundStr("value", f.fpRaw))
		}
		fpOpt = algebraic.Some(fp)
	}
	expRev, err := assetfmt.ParseOptionalRevision(f.expRevRaw)
	if err != nil {
		return engine.EnrollEncryptedPrivateKeyRequest{}, err
	}
	prompt, err := assetfmt.NewVaultSecretPrompt(i18n.KeyInteractVaultEnrollKeyTitle, i18n.KeyInteractVaultEnrollKeyPrompt, keySpec.String())
	if err != nil {
		return engine.EnrollEncryptedPrivateKeyRequest{}, err
	}
	return engine.EnrollEncryptedPrivateKeyRequest{
		IdentityID: id, User: user, KeyPath: keySpec, CertPaths: certs,
		Description: f.desc, Tags: f.tags, TargetStore: strings.TrimSpace(f.store),
		ExpectedFingerprint: fpOpt, ReplaceExisting: f.replace,
		ExpectedRevision: expRev, Prompt: prompt,
	}, nil
}
