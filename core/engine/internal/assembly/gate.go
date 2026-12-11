package assembly

import (
	"github.com/wentf9/xops-cli/core/engine/internal/engineutil"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/ports"
)

type GateWireInput struct {
	Profile    gate.PolicyProfileKind
	Policy     gate.GuardrailPolicy
	AuditSink  ports.AuditSink
	Reconciler ports.AuditReconciler
	Approver   ports.ApprovalPort
	Clock      ports.Clock
	Entropy    ports.Entropy
	SystemBus  *events.SystemBus
	Pool       *pool.Pool
	OnHalt     func(gate.HaltInfo)
}

func BuildGate(in GateWireInput) (*gate.Gate, error) {
	onHalt := in.OnHalt
	p := in.Pool
	g, err := gate.NewGate(gate.GateConfig{
		Profile: in.Profile, Policy: in.Policy, AuditSink: in.AuditSink, Reconciler: in.Reconciler,
		Approver: in.Approver, Clock: in.Clock, Entropy: in.Entropy, SystemBus: in.SystemBus,
		OnHalt: func(info gate.HaltInfo) {
			p.GateHalted(info.Cause())
			if onHalt != nil {
				onHalt(info)
			}
		},
	})
	return g, engineutil.WrapInitErr("gate", err)
}
