package cmdasset

import (
	"context"

	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetfmt"
)

// runVaultEnrollTOTP 执行 `creds enroll-totp <identity> ...`：
// 严格通过 WithPromptedSecret 交互式采密（零明文 CLI 参数），调用 Engine.EnrollTOTP 经 VaultSagaFSM 原子入库。
func runVaultEnrollTOTP(ctx context.Context, rt *clikit.Runtime, args []string) int {
	spec := assetfmt.VaultLeafSpec("enroll-totp")
	parsed, err := assetfmt.ParseEnrollTOTPArgs(args)
	lr := assetfmt.FinishLeafParse(rt, spec, args, parsed.Common, err, VaultHelpText)
	if lr.Handled {
		return lr.ExitCode
	}
	rt, jsonOut := lr.RT, lr.JSONOut
	initOpts := rt.EffectiveInitOptionsFromCommon(parsed.Common)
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
	spec := assetfmt.VaultLeafSpec("enroll-challenge")
	parsed, err := assetfmt.ParseEnrollChallengeArgs(args)
	lr := assetfmt.FinishLeafParse(rt, spec, args, parsed.Common, err, VaultHelpText)
	if lr.Handled {
		return lr.ExitCode
	}
	rt, jsonOut := lr.RT, lr.JSONOut
	initOpts := rt.EffectiveInitOptionsFromCommon(parsed.Common)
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
