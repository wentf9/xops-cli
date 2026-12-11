package sim

import (
	"github.com/wentf9/xops-cli/core/internal/sim/simports"
	"github.com/wentf9/xops-cli/core/ports"
)

type SimRemoteFS = simports.RemoteFS

func NewSimRemoteFS(clk ports.Clock) *SimRemoteFS { return simports.NewRemoteFS(clk) }
