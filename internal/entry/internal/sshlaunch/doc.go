// Package sshlaunch 为入站适配层提供统一的 SSH 目标预求解、策略激活与会话启动编排接缝。
package sshlaunch

import (
	"context"

	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine"
)

type TargetResolver interface {
	ResolveTarget(ctx context.Context, req engine.ResolveTargetRequest) (engine.ResolvedTarget, error)
}

type TargetPolicyResolver interface {
	ResolveTargetPolicy(ctx context.Context, req engine.ResolveTargetRequest) (engine.ResolvedTarget, option.EffectivePolicy, error)
}

type PolicyResolveFunc func(ctx context.Context, req engine.ResolveTargetRequest) (engine.ResolvedTarget, option.EffectivePolicy, error)

type MasterClient interface {
	StartControlMaster(ctx context.Context, req engine.ControlMasterRequest) (engine.ControlMasterInfo, error)
}

type PolicyForwardsClient interface {
	ActivateSSHPolicyForwards(ctx context.Context, req engine.ActivateSSHForwardsRequest) (engine.SSHForwardsActivationResult, error)
}

type LocalCommandClient interface {
	ExecuteLocalCommand(ctx context.Context, req engine.LocalCommandRequest) (engine.ProcessResult, error)
}

type ExplicitSessionClient interface {
	RunExplicitSSHSession(ctx context.Context, req engine.ExplicitSSHSessionRequest) (execution.ExecutionOutcome, error)
}

type InteractiveSessionClient interface {
	InteractiveSSH(ctx context.Context, req engine.InteractiveSSHRequest) (execution.ExecutionOutcome, error)
}

type SubsystemClient interface {
	RunSubsystem(ctx context.Context, req engine.SubsystemRequest) (execution.ExecutionOutcome, error)
}

type RunSSHClient interface {
	RunSSH(ctx context.Context, req engine.RunSSHRequest) (execution.ExecutionOutcome, error)
}

type TUNBoundAddrProvider interface {
	Spec() engine.ForwardSpec
	BoundAddr() string
}

var (
	_ TargetResolver           = (*engine.SessionFacade)(nil)
	_ MasterClient             = (*engine.SessionFacade)(nil)
	_ PolicyForwardsClient     = (*engine.SessionFacade)(nil)
	_ LocalCommandClient       = (*engine.SessionFacade)(nil)
	_ ExplicitSessionClient    = (*engine.SessionFacade)(nil)
	_ InteractiveSessionClient = (*engine.SessionFacade)(nil)
	_ SubsystemClient          = (*engine.SessionFacade)(nil)
	_ RunSSHClient             = (*engine.SessionFacade)(nil)
)
