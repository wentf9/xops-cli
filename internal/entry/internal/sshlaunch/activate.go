package sshlaunch

import (
	"context"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine"
)

type PolicyForwardsResult struct {
	Started      []engine.ForwardInfo
	Failed       []engine.ForwardActivationFailure
	FirstFailErr error
}

func StartControlMaster(
	ctx context.Context,
	client MasterClient,
	req engine.ControlMasterRequest,
) (info engine.ControlMasterInfo, err error) {
	if client == nil {
		return info, engine.ErrUnsupported
	}
	return client.StartControlMaster(ctx, req)
}

func ActivatePolicyForwards(
	ctx context.Context,
	client PolicyForwardsClient,
	rc engine.RemoteCall,
	pol option.EffectivePolicy,
) (PolicyForwardsResult, error) {
	if client == nil || !pol.IsValid() {
		return PolicyForwardsResult{}, nil
	}
	actRes, err := client.ActivateSSHPolicyForwards(ctx, engine.ActivateSSHForwardsRequest{
		RemoteCall:  rc,
		ExplicitCLI: true,
		Policy:      algebraic.Some(pol),
	})
	if err != nil {
		return PolicyForwardsResult{}, err
	}
	failed := actRes.Failed()
	var firstFail error
	if len(failed) > 0 {
		firstFail = failed[0].Err()
	}
	return PolicyForwardsResult{
		Started:      actRes.Started(),
		Failed:       failed,
		FirstFailErr: firstFail,
	}, nil
}

func ExecuteWithLocalCommand(
	ctx context.Context,
	client LocalCommandClient,
	rc engine.RemoteCall,
	pol option.EffectivePolicy,
	onAuthorized func(context.Context) (string, error),
) (res engine.ProcessResult, ran bool, err error) {
	if NeedsLocalCommand(pol) && client != nil {
		procRes, lcErr := client.ExecuteLocalCommand(ctx, engine.LocalCommandRequest{
			RemoteCall:   rc,
			ExplicitCLI:  true,
			Policy:       algebraic.Some(pol),
			OnAuthorized: onAuthorized,
		})
		if lcErr != nil {
			return res, false, lcErr
		}
		return procRes, true, nil
	}
	if onAuthorized != nil {
		_, err = onAuthorized(ctx)
	}
	return res, false, err
}
