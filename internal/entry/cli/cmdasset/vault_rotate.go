package cmdasset

import (
	"context"
	"strings"

	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/cliflag"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetfmt"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type rotateSecretFlags struct {
	common    clikit.CommonFlags
	newRefRaw string
	store     string
	expRevRaw string
	pos       []string
}

type vaultRotateClient interface {
	RotateSecretInteractive(ctx context.Context, req engine.InteractiveRotateSecretRequest) (engine.SagaResult, error)
}

var _ vaultRotateClient = (*engine.VaultFacade)(nil)

func runVaultRotate(ctx context.Context, rt *clikit.Runtime, args []string) int {
	spec := assetfmt.VaultLeafSpec("rotate")
	f, err := parseRotateSecretFlags(spec, args)
	lr := assetfmt.FinishLeafParse(rt, spec, args, f.common, err, helpOf(i18n.KeyCLIHelpVaultRotate))
	if lr.Handled {
		return lr.ExitCode
	}
	rt, jsonOut := lr.RT, lr.JSONOut
	req, err := buildRotateSecretReq(f)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	initOpts := rt.EffectiveInitOptionsFromCommon(f.common)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(clients clikit.EngineClients) int {
		client, err := clikit.RequireCap[vaultRotateClient](clients.Vault, "VaultSecretClient")
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		res, err := client.RotateSecretInteractive(ctx, req)
		return assetfmt.RenderSagaResult(rt, "rotate_secret", res, err, jsonOut)
	})
}

func parseRotateSecretFlags(spec cliflag.CommandSpec, args []string) (rotateSecretFlags, error) {
	var f rotateSecretFlags
	pos, err := assetfmt.ParseSpecFlags(spec, args, true, &f.common, func(occ cliflag.Occurrence) error {
		switch occ.ID {
		case "new-ref":
			f.newRefRaw = occ.Value
		case "store":
			f.store = occ.Value
		case "expected-revision":
			f.expRevRaw = occ.Value
		default:
			return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", clikit.OccFlagLabel(occ)))
		}
		return nil
	})
	f.pos = pos
	return f, err
}

func buildRotateSecretReq(f rotateSecretFlags) (engine.InteractiveRotateSecretRequest, error) {
	if len(f.pos) != 1 || strings.TrimSpace(f.pos[0]) == "" {
		return engine.InteractiveRotateSecretRequest{}, i18n.EF(clikit.ErrUsage, i18n.KeyCLIArgCountExact, i18n.Str("cmd", "vault rotate"), i18n.Int("count", 1), i18n.Str("usage", "<store>/<item>"))
	}
	oldRef, err := assetfmt.ParseSecretRefField(f.pos[0])
	if err != nil {
		return engine.InteractiveRotateSecretRequest{}, err
	}
	newRef, store, err := assetfmt.ParseTargetRefOrStore(f.newRefRaw, f.store)
	if err != nil {
		return engine.InteractiveRotateSecretRequest{}, err
	}
	expRev, err := assetfmt.ParseOptionalRevision(f.expRevRaw)
	if err != nil {
		return engine.InteractiveRotateSecretRequest{}, err
	}
	prompt, err := assetfmt.NewVaultSecretPrompt(i18n.KeyInteractVaultRotateTitle, i18n.KeyInteractVaultRotatePrompt, oldRef.String())
	if err != nil {
		return engine.InteractiveRotateSecretRequest{}, err
	}
	return engine.InteractiveRotateSecretRequest{
		Prompt: prompt,
		Rotate: engine.RotateSecretRequest{
			OldRef:           oldRef,
			NewRef:           newRef,
			TargetStore:      store,
			ExpectedRevision: expRev,
			ScopeSummary:     "rotate secret " + oldRef.String(),
		},
	}, nil
}
