package cmdasset

import (
	"context"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetfmt"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type vaultTOTPEnrollClient interface {
	DefaultVaultStore() string
	EnsureVaultStoreUnlockedInteractive(ctx context.Context, store string) error
	//xops:syncclosure
	//xops:borrowed
	WithPromptedSecret(ctx context.Context, prompt engine.SecretPromptRequest, fn func(box *secret.SecretBox) error) error
	EnrollTOTP(ctx context.Context, req engine.EnrollTOTPRequest,
		//xops:borrowed
		seed *secret.SecretBox,
	) (engine.EnrollTOTPResult, error)
}

type vaultChallengeEnrollClient interface {
	EnrollChallenge(ctx context.Context, req engine.EnrollChallengeRequest) (engine.EnrollChallengeResult, error)
}

var (
	_ vaultTOTPEnrollClient      = (*engine.VaultFacade)(nil)
	_ vaultChallengeEnrollClient = (*engine.VaultFacade)(nil)
)

func resolveTOTPEnrollTargetStore(client vaultTOTPEnrollClient, req engine.EnrollTOTPRequest) string {
	if req.NewRef.IsValid() {
		return strings.TrimSpace(req.NewRef.Store())
	}
	if store := strings.TrimSpace(req.TargetStore); store != "" {
		return store
	}
	return strings.TrimSpace(client.DefaultVaultStore())
}

func runVaultEnrollTOTP(ctx context.Context, rt *clikit.Runtime, args []string) int {
	spec := assetfmt.VaultLeafSpec("enroll-totp")
	parsed, err := assetfmt.ParseEnrollTOTPArgs(args)
	lr := assetfmt.FinishLeafParse(rt, spec, args, parsed.Common, err, helpOf(i18n.KeyCLIHelpVaultMFA))
	if lr.Handled {
		return lr.ExitCode
	}
	rt, jsonOut := lr.RT, lr.JSONOut
	initOpts := rt.EffectiveInitOptionsFromCommon(parsed.Common)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(clients clikit.EngineClients) int {
		client, err := clikit.RequireCap[vaultTOTPEnrollClient](clients.Vault, "VaultMFAClient")
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		if err := client.EnsureVaultStoreUnlockedInteractive(ctx, resolveTOTPEnrollTargetStore(client, parsed.Req)); err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		var res engine.EnrollTOTPResult
		err = client.WithPromptedSecret(ctx, parsed.Prompt, func(seedBox *secret.SecretBox) error {
			var eErr error
			res, eErr = client.EnrollTOTP(ctx, parsed.Req, seedBox)
			return eErr
		})
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		return assetfmt.RenderEnrollTOTP(rt, res, jsonOut)
	})
}

func runVaultEnrollChallenge(ctx context.Context, rt *clikit.Runtime, args []string) int {
	spec := assetfmt.VaultLeafSpec("enroll-challenge")
	parsed, err := assetfmt.ParseEnrollChallengeArgs(args)
	lr := assetfmt.FinishLeafParse(rt, spec, args, parsed.Common, err, helpOf(i18n.KeyCLIHelpVaultMFA))
	if lr.Handled {
		return lr.ExitCode
	}
	rt, jsonOut := lr.RT, lr.JSONOut
	initOpts := rt.EffectiveInitOptionsFromCommon(parsed.Common)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(clients clikit.EngineClients) int {
		client, err := clikit.RequireCap[vaultChallengeEnrollClient](clients.Vault, "VaultMFAClient")
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		res, err := client.EnrollChallenge(ctx, parsed.Req)
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		return assetfmt.RenderEnrollChallenge(rt, res, jsonOut)
	})
}
