package muxdaemon

import (
	"context"
	"io"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/engine"
)

type DaemonClient interface {
	StartControlMaster(ctx context.Context, req engine.ControlMasterRequest) (engine.ControlMasterInfo, error)
	StopControlMaster(ctx context.Context, handle plan.ManagedHandle[plan.KindMux]) error
	StartForward(ctx context.Context, req engine.StartForwardRequest) (engine.ForwardInfo, error)
	StopForward(ctx context.Context, handle plan.ManagedHandle[plan.KindTunnel]) error
}

var _ DaemonClient = (*engine.SessionFacade)(nil)

type ReadyForward struct {
	Spec      engine.ForwardSpec
	BoundAddr string
}

type ReadyInfo struct {
	TargetSpec       string
	SocketPath       string
	ReusedExisting   bool
	MasterPID        uint32
	EffectivePersist option.ControlPersistSpec
	Forwards         []ReadyForward
}

type Config struct {
	Client     DaemonClient
	TargetSpec string
	Target     engine.ResolvedTarget
	CLIOptions option.OptionLayer
	SocketPath algebraic.Option[pathalg.LocalSourcePath]
	Forwards   []engine.ForwardSpec

	Stdout io.Writer
	Stderr io.Writer

	ShutdownTimeout algebraic.Option[algebraic.Duration]
	OnReady         func(info ReadyInfo)

	CommandArgs          []string
	Subsystem            string
	NoCommand            bool
	MasterOnly           bool
	ExplicitForwardAgent bool
	ExplicitForwardX11   bool
}
