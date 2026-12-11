package sim

import "github.com/wentf9/xops-cli/core/internal/sim/simports"

type SimOperatorReadFS = simports.OperatorReadFS

func NewSimOperatorReadFS() *SimOperatorReadFS { return simports.NewOperatorReadFS() }
