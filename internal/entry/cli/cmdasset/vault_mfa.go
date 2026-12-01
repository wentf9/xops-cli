package cmdasset

import (
	"context"
	"io"

	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetfmt"
)

// runVaultEnrollTOTP 执行 `creds enroll-totp <identity> ...`：
// 严格通过 WithPromptedSecret 交互式采密（零明文 CLI 参数），调用 Engine.EnrollTOTP 经 VaultSagaFSM 原子入库。
func runVaultEnrollTOTP(ctx context.Context, rt *clikit.Runtime, args []string) int {
	parsed, err := assetfmt.ParseEnrollTOTPArgs(args)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSON(clikit.HasJSONFlagForCommand("vault", args)), err)
	}
	if parsed.Common.ShowHelp {
		_, _ = io.WriteString(rt.Stdout, VaultHelpText(rt.Loc()))
		return clikit.ExitOK
	}
	jsonOut := rt.EffectiveJSON(parsed.Common.JSON)
	initOpts := rt.EffectiveInitOptions(parsed.Common.ConfigFile, parsed.Common.Policy)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(runner clikit.SessionRunner) int {
		client, err := assetfmt.RequireInventoryEnrollClient(runner)
		if err != nil {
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

// runVaultEnrollChallenge 执行 `creds enroll-challenge <identity> ...`：
// 构造强类型封闭 inventory.ChallengeRule 并经 Engine.EnrollChallenge 单次 CAS 挂载至目标身份。
func runVaultEnrollChallenge(ctx context.Context, rt *clikit.Runtime, args []string) int {
	parsed, err := assetfmt.ParseEnrollChallengeArgs(args)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSON(clikit.HasJSONFlagForCommand("vault", args)), err)
	}
	if parsed.Common.ShowHelp {
		_, _ = io.WriteString(rt.Stdout, VaultHelpText(rt.Loc()))
		return clikit.ExitOK
	}
	jsonOut := rt.EffectiveJSON(parsed.Common.JSON)
	initOpts := rt.EffectiveInitOptions(parsed.Common.ConfigFile, parsed.Common.Policy)
	return rt.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(runner clikit.SessionRunner) int {
		client, err := assetfmt.RequireInventoryEnrollClient(runner)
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
