package sim

import (
	"github.com/wentf9/xops-cli/core/internal/sim/simports"
	"github.com/wentf9/xops-cli/core/ports"
)

type (
	ProcessHandler    = simports.ProcessHandler
	SimProcessPort    = simports.ProcessPort
	SimDNSResolver    = simports.DNSResolver
	SimDiagnosticSink = simports.DiagnosticSink
)

func NewSimProcessPort() *SimProcessPort { return simports.NewProcessPort() }

func NewSimDNSResolver(clk ports.Clock) *SimDNSResolver {
	return simports.NewDNSResolver(clk)
}

func NewSimDiagnosticSink() *SimDiagnosticSink { return simports.NewDiagnosticSink() }

type SimTerminalPort = simports.TerminalPort

func NewSimTerminalPort(interactive bool, cols, rows uint16) *SimTerminalPort {
	return simports.NewTerminalPort(interactive, cols, rows)
}
