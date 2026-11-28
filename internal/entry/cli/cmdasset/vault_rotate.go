package cmdasset

import (
	"context"
	"io"
	"strings"

	"github.com/wentf9/xops-cli/core/engine"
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

// runVaultRotate 通过 RotateSecretInteractive 交互式采集新机密并将资产图全部 5 处位置中的旧引用安全轮换至新引用。
func runVaultRotate(ctx context.Context, rt *clikit.Runtime, args []string) int {
	f, err := parseRotateSecretFlags(args)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSON(clikit.HasJSONFlagForCommand("vault", args)), err)
	}
	if f.common.ShowHelp {
		_, _ = io.WriteString(rt.Stdout, VaultHelpText(rt.Loc()))
		return clikit.ExitOK
	}
	jsonOut := rt.EffectiveJSON(f.common.JSON)
	req, err := buildRotateSecretReq(f)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	initOpts := rt.EffectiveInitOptions(f.common.ConfigFile, f.common.Policy)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(runner clikit.SessionRunner) int {
		client, err := assetfmt.RequireVaultClient(runner)
		if err != nil {
			return rt.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		res, err := client.RotateSecretInteractive(ctx, req)
		return assetfmt.RenderSagaResult(rt, "rotate_secret", res, err, jsonOut)
	})
}

func parseRotateSecretFlags(args []string) (rotateSecretFlags, error) {
	var f rotateSecretFlags
	err := assetfmt.ParseLongFlags(args, &f.common, func(cur *clikit.FlagCursor, tok string) error {
		if !strings.HasPrefix(tok, "-") {
			f.pos = append(f.pos, tok)
			return nil
		}
		return assetfmt.ConsumeValueLongFlag(cur, tok, func(name, val, rawTok string) error {
			switch name {
			case "new-ref":
				f.newRefRaw = val
			case "store":
				f.store = val
			case "expected-revision":
				f.expRevRaw = val
			default:
				return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", rawTok))
			}
			return nil
		})
	})
	return f, err
}

func buildRotateSecretReq(f rotateSecretFlags) (engine.InteractiveRotateSecretRequest, error) {
	if len(f.pos) != 1 {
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
