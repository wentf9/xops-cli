package sim

import (
	"github.com/wentf9/xops-cli/core/internal/sim/simports"
	"github.com/wentf9/xops-cli/core/ports"
)

// ProcessHandler、SimProcessPort、SimCanonicalResolver 与 SimDiagnosticSink 复用 simports 中的纯内存仿真器定义
// （//xops:opaque 与 //xops:failclosed 契约唯一归属 simports 原定义，不在别名处重复标注）。
type (
	ProcessHandler       = simports.ProcessHandler
	SimProcessPort       = simports.ProcessPort
	SimCanonicalResolver = simports.CanonicalResolver
	SimDiagnosticSink    = simports.DiagnosticSink
)

// NewSimProcessPort 创建纯内存子进程仿真器（"fail"/"false" 返回退出码 1，其余默认回显 stdin）。
func NewSimProcessPort() *SimProcessPort { return simports.NewProcessPort() }

// NewSimCanonicalResolver 创建零网络确定性规范化主机/CNAME 解析仿真器（clk 可为 nil）。
func NewSimCanonicalResolver(clk ports.Clock) *SimCanonicalResolver {
	return simports.NewCanonicalResolver(clk)
}

// NewSimDiagnosticSink 创建纯内存确定性诊断接收仿真器。
func NewSimDiagnosticSink() *SimDiagnosticSink { return simports.NewDiagnosticSink() }

// SimTerminalPort 复用 simports.TerminalPort 纯内存终端仿真器定义
// （//xops:opaque 与 //xops:failclosed 契约唯一归属 simports 原定义，不在别名处重复标注）。
type SimTerminalPort = simports.TerminalPort

// NewSimTerminalPort 创建纯内存终端仿真器（cols/rows 为 0 时默认 80x24）。
func NewSimTerminalPort(interactive bool, cols, rows uint16) *SimTerminalPort {
	return simports.NewTerminalPort(interactive, cols, rows)
}
