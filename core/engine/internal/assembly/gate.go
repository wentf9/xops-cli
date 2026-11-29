package assembly

import (
	"github.com/wentf9/xops-cli/core/engine/internal/engineutil"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/ports"
)

// GateWireInput 封装构造 Engine 内部安全门控与连接池熔断联动所需的全部构造期参数。
type GateWireInput struct {
	Profile     gate.PolicyProfileKind
	Policy      gate.GuardrailPolicy
	AuditSink   ports.AuditSink
	Reconciler  ports.AuditReconciler
	Interaction ports.InteractionPort
	Clock       ports.Clock
	Entropy     ports.Entropy
	SystemBus   *events.SystemBus
	Pool        *pool.Pool
	OnHalt      func(gate.HaltInfo)
}

// BuildGate 构造 gate.Gate 并将不可逆 Halted 熔断回调第一时间接线至 pool.GateHalted（ADR-008/ADR-009），
// 随后触发调用方可选外部熔断通知。
func BuildGate(in GateWireInput) (*gate.Gate, error) {
	onHalt := in.OnHalt
	p := in.Pool
	g, err := gate.NewGate(gate.GateConfig{
		Profile: in.Profile, Policy: in.Policy, AuditSink: in.AuditSink, Reconciler: in.Reconciler,
		Interaction: in.Interaction, Clock: in.Clock, Entropy: in.Entropy, SystemBus: in.SystemBus,
		OnHalt: func(info gate.HaltInfo) {
			p.GateHalted(info.Cause())
			if onHalt != nil {
				onHalt(info)
			}
		},
	})
	return g, engineutil.WrapInitErr("gate", err)
}
