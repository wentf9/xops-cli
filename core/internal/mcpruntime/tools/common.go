package tools

import (
	"context"
	"fmt"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools/internal/toolutil"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	uctrans "github.com/wentf9/xops-cli/core/internal/usecase/transfer"
	"github.com/wentf9/xops-cli/core/ports"
)

func (r *Registry) resolveTarget(ctx context.Context, target string, cliOpts option.OptionLayer) (ucinv.ResolvedTarget, error) {
	if r.inventory == nil {
		return algebraic.Zero[ucinv.ResolvedTarget](), fmt.Errorf("%w: InventoryService is required", ErrServiceUnavailable)
	}
	if strings.TrimSpace(target) == "" {
		return algebraic.Zero[ucinv.ResolvedTarget](), fmt.Errorf("%w: target must not be empty", protocol.ErrInvalidParams)
	}
	if err := toolutil.ValidateMCPCLIOptions(cliOpts); err != nil {
		return algebraic.Zero[ucinv.ResolvedTarget](), err
	}
	resolved, err := r.inventory.ResolveTarget(ctx, ucinv.ResolveTargetRequest{
		Target:          target,
		CLIOptions:      cliOpts,
		AllowDNSResolve: false,
		AllowAdHocRules: false,
	})
	if err != nil {
		return resolved, err
	}
	hasFA := toolutil.PlanOrPolicyHasForwardAgent(resolved.Plan(), resolved.Policy())
	hasX11 := toolutil.PlanOrPolicyHasForwardX11(resolved.Plan(), resolved.Policy())
	if hasFA || hasX11 {
		clippedOpts := cliOpts
		if hasFA {
			clippedOpts = clippedOpts.WithForwardAgentSpec(option.DisabledForwardAgent())
		}
		if hasX11 {
			clippedOpts = clippedOpts.WithForwardX11(false).WithForwardX11Trusted(false)
		}
		clipped, cErr := r.inventory.ResolveTarget(ctx, ucinv.ResolveTargetRequest{
			Target:          target,
			CLIOptions:      clippedOpts,
			AllowDNSResolve: false,
			AllowAdHocRules: false,
		})
		if cErr != nil {
			return algebraic.Zero[ucinv.ResolvedTarget](), cErr
		}
		if hasFA {
			toolutil.EmitMCPForwardAgentClippedDiag(ctx, r.diagSink, clipped.NodeID())
		}
		if hasX11 {
			toolutil.EmitMCPForwardX11ClippedDiag(ctx, r.diagSink, clipped.NodeID())
		}
		return clipped, nil
	}
	return resolved, nil
}

func (r *Registry) buildTransferCallBase(ctx context.Context, target string, riskRaw algebraic.Option[security.RiskLevel], approver ports.ApprovalPort) (uctrans.CallBase, error) {
	resolved, err := r.resolveTarget(ctx, target, option.UnsetOptionLayer())
	if err != nil {
		return uctrans.CallBase{}, err
	}
	risk, err := toolutil.ValidateRisk(riskRaw)
	if err != nil {
		return uctrans.CallBase{}, err
	}
	return uctrans.CallBase{
		Plan:      resolved.Plan(),
		NodeID:    resolved.NodeID(),
		Privilege: uctrans.PrivilegeOptions{PromptMode: ports.PrivilegePromptDeny},
		Risk:      risk,
		Approver:  approver,
	}, nil
}

func (r *Registry) CloseEphemeralHandles(ctx context.Context) {
	if r == nil || !r.valid {
		return
	}
	r.mu.Lock()
	r.closed = true
	ptys := toolutil.SnapshotMapValues(r.ptyHandles)
	tunnels := toolutil.SnapshotMapValues(r.tunnelHandles)
	guis := toolutil.SnapshotMapValues(r.guiHandles)
	muxes := toolutil.SnapshotMapValues(r.muxHandles)
	clear(r.ptyHandles)
	clear(r.ptyMeta)
	clear(r.tunnelHandles)
	clear(r.guiHandles)
	clear(r.muxHandles)
	clear(r.transfers)
	ttlN := r.detachTTLTimersLocked()
	draining := r.drainingTTLs
	r.drainingTTLs = nil
	r.mu.Unlock()
	for _, n := range draining {
		_ = n.Close()
	}
	if ttlN != nil {
		_ = ttlN.Close()
	}
	if ctx == nil || r.gate.IsHalted() {
		return
	}
	r.releaseSessionEphemeral(ctx, ptys, tunnels, muxes)
	if r.guiOps != nil {
		for _, h := range guis {
			_ = r.guiOps.CloseGUISession(ctx, h)
		}
	}
}

func (r *Registry) releaseSessionEphemeral(ctx context.Context, ptys []plan.ManagedHandle[plan.KindPTY], tunnels []plan.ManagedHandle[plan.KindTunnel], muxes []plan.ManagedHandle[plan.KindMux]) {
	if r.ptyOps != nil {
		for _, h := range ptys {
			_ = r.ptyOps.ClosePTY(ctx, h)
		}
	}
	if r.session == nil {
		return
	}
	for _, h := range tunnels {
		_ = r.session.StopForward(ctx, h)
	}
	for _, h := range muxes {
		_ = r.session.StopControlMaster(ctx, h)
	}
}

func (r *Registry) ClearTrackedHandles() {
	if r == nil || !r.valid {
		return
	}
	r.mu.Lock()
	clear(r.ptyHandles)
	clear(r.ptyMeta)
	clear(r.tunnelHandles)
	clear(r.guiHandles)
	clear(r.muxHandles)
	clear(r.transfers)
	ttlN := r.detachTTLTimersLocked()
	if ttlN != nil {
		r.drainingTTLs = append(r.drainingTTLs, ttlN)
	}
	r.mu.Unlock()
	if ttlN != nil {
		// Cancel without blocking on wg.Wait(): ClearTrackedHandles can be invoked
		// synchronously from inside a ttlNursery expiry callback via Gate.triggerHalt ->
		// Server.OnGateHalted (or while holding Gate.haltOnce as an expiry callback waits
		// to enter Gate.triggerHalt). CloseEphemeralHandles drains canceled nurseries.
		ttlN.Cancel(nil)
	}
}

func (r *Registry) LookupTransfer(id security.OperationID) (TransferBinding, bool) {
	if r == nil || !r.valid || !id.IsValid() || r.gate.IsHalted() {
		return TransferBinding{}, false
	}
	r.mu.Lock()
	b, ok := r.transfers[id.String()]
	r.mu.Unlock()
	return b, ok && b.IsValid()
}

func (r *Registry) DropTransfer(id security.OperationID) {
	if r == nil || !r.valid || !id.IsValid() {
		return
	}
	r.mu.Lock()
	delete(r.transfers, id.String())
	r.mu.Unlock()
}

func (r *Registry) TransferService() *uctrans.Service {
	if r == nil || !r.valid {
		return nil
	}
	return r.transfer
}

func (r *Registry) ScopedFS() ports.ScopedRootFS {
	if r == nil || !r.valid {
		return nil
	}
	return r.scopedFS
}

func SynthesizeTargetNodeID(rawID string, kind option.OriginKind, connPlan plan.SealedConnectionPlan) (inventory.NodeID, error) {
	return toolutil.SynthesizeTargetNodeID(rawID, kind, connPlan)
}
