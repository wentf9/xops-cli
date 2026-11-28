package cmdasset

import (
	"context"
	"io"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetfmt"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func runVaultRefs(ctx context.Context, rt *clikit.Runtime, args []string) int {
	common, pos, err := assetfmt.ParsePositionalArgs(args)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSON(clikit.HasJSONFlagForCommand("vault", args)), err)
	}
	if common.ShowHelp {
		_, _ = io.WriteString(rt.Stdout, VaultHelpText(rt.Loc()))
		return clikit.ExitOK
	}
	jsonOut := rt.EffectiveJSON(common.JSON)
	if len(pos) != 1 {
		return rt.Fail(clikit.ExitUsage, jsonOut, i18n.EF(clikit.ErrUsage, i18n.KeyCLIArgCountExact, i18n.Str("cmd", "vault refs"), i18n.Int("count", 1), i18n.Str("usage", "<store>/<item>")))
	}
	ref, err := assetfmt.ParseSecretRefField(pos[0])
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	initOpts := rt.EffectiveInitOptions(common.ConfigFile, common.Policy)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(runner clikit.SessionRunner) int {
		client, err := assetfmt.RequireVaultClient(runner)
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
	common, pos, err := assetfmt.ParsePositionalArgs(args)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSON(clikit.HasJSONFlagForCommand("vault", args)), err)
	}
	if common.ShowHelp {
		_, _ = io.WriteString(rt.Stdout, VaultHelpText(rt.Loc()))
		return clikit.ExitOK
	}
	jsonOut := rt.EffectiveJSON(common.JSON)
	if len(pos) != 1 {
		return rt.Fail(clikit.ExitUsage, jsonOut, i18n.EF(clikit.ErrUsage, i18n.KeyCLIArgCountExact, i18n.Str("cmd", "vault delete"), i18n.Int("count", 1), i18n.Str("usage", "<store>/<item>")))
	}
	ref, err := assetfmt.ParseSecretRefField(pos[0])
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	initOpts := rt.EffectiveInitOptions(common.ConfigFile, common.Policy)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(runner clikit.SessionRunner) int {
		client, err := assetfmt.RequireVaultClient(runner)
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
	common, pos, err := assetfmt.ParsePositionalArgs(args)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSON(clikit.HasJSONFlagForCommand("vault", args)), err)
	}
	if common.ShowHelp {
		_, _ = io.WriteString(rt.Stdout, VaultHelpText(rt.Loc()))
		return clikit.ExitOK
	}
	jsonOut := rt.EffectiveJSON(common.JSON)
	if len(pos) == 0 {
		return rt.Fail(clikit.ExitUsage, jsonOut, i18n.EF(clikit.ErrUsage, i18n.KeyCLIArgCountAtLeast, i18n.Str("cmd", "vault gc"), i18n.Int("count", 1), i18n.Str("usage", "<store>/<item>...")))
	}
	candidates, err := assetfmt.ParseSecretRefList(pos)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	initOpts := rt.EffectiveInitOptions(common.ConfigFile, common.Policy)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(runner clikit.SessionRunner) int {
		client, err := assetfmt.RequireVaultClient(runner)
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
	f, err := parseEnrollKeyFlags(args)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSON(clikit.HasJSONFlagForCommand("vault", args)), err)
	}
	if f.common.ShowHelp {
		_, _ = io.WriteString(rt.Stdout, VaultHelpText(rt.Loc()))
		return clikit.ExitOK
	}
	jsonOut := rt.EffectiveJSON(f.common.JSON)
	req, err := buildEnrollKeyRequest(f)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	initOpts := rt.EffectiveInitOptions(f.common.ConfigFile, f.common.Policy)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(runner clikit.SessionRunner) int {
		client, err := assetfmt.RequireInventoryClient(runner)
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

func parseEnrollKeyFlags(args []string) (enrollKeyFlags, error) {
	var f enrollKeyFlags
	err := assetfmt.ParseLongFlagsWithBool(args, &f.common, "replace", &f.replace, func(name, val, rawTok string) error {
		return applyEnrollKeyFlag(name, val, rawTok, &f)
	})
	return f, err
}

func applyEnrollKeyFlag(name, val, rawTok string, f *enrollKeyFlags) error {
	switch name {
	case "id", "identity-id":
		f.idRaw = val
	case "user":
		f.userRaw = val
	case "key", "key-path":
		f.keyRaw = val
	case "cert", "cert-path":
		f.certPaths = append(f.certPaths, val)
	case "store":
		f.store = val
	case "fingerprint":
		f.fpRaw = val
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
