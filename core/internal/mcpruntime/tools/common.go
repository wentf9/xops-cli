package tools

import (
	"context"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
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

// resolveTarget 经 InventoryService 解析目标串并编译不可变 Merkle 多跳连接计划；
// 严格执行 ADR-019 / ADR-021 R-B3/R-B4 MCP 物理隔离：恒设 AllowDNSResolve=false（零 DNS 调用）、
// AllowAdHocRules=false（零 AdHocRule 规则匹配）、物理拒绝显式 ForwardAgent/ForkAfterAuth/LocalCommand，
// 并将来自配置继承的 ForwardAgent 裁剪为 Disabled 且向可选 DiagnosticSink 发出无锁警告。
func (r *Registry) resolveTarget(ctx context.Context, target string, cliOpts option.OptionLayer) (ucinv.ResolvedTarget, error) {
	if r.inventory == nil {
		return toolutil.ZeroVal[ucinv.ResolvedTarget](), domi18n.EF(ErrServiceUnavailable, domi18n.KeyCommonMissingDep, domi18n.Str("component", "InventoryService"))
	}
	if strings.TrimSpace(target) == "" {
		return toolutil.ZeroVal[ucinv.ResolvedTarget](), domi18n.EF(protocol.ErrInvalidParams, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "target"))
	}
	if err := toolutil.ValidateMCPCLIOptions(cliOpts); err != nil {
		return toolutil.ZeroVal[ucinv.ResolvedTarget](), err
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
	if toolutil.PlanOrPolicyHasForwardAgent(resolved.Plan(), resolved.Policy()) {
		clipped, cErr := r.inventory.ResolveTarget(ctx, ucinv.ResolveTargetRequest{
			Target:          target,
			CLIOptions:      cliOpts.WithForwardAgentSpec(option.DisabledForwardAgent()),
			AllowDNSResolve: false,
			AllowAdHocRules: false,
		})
		if cErr != nil {
			return toolutil.ZeroVal[ucinv.ResolvedTarget](), cErr
		}
		toolutil.EmitMCPForwardAgentClippedDiag(ctx, r.diagSink, clipped.NodeID())
		return clipped, nil
	}
	return resolved, nil
}

func (r *Registry) buildTransferCallBase(ctx context.Context, target string, riskRaw algebraic.Option[security.RiskLevel], approvalDTO algebraic.Option[protocol.ApprovalSubmissionDTO]) (uctrans.CallBase, error) {
	resolved, err := r.resolveTarget(ctx, target, option.UnsetOptionLayer())
	if err != nil {
		return uctrans.CallBase{}, err
	}
	approval, err := protocol.DecodeApprovalSubmission(approvalDTO)
	if err != nil {
		return uctrans.CallBase{}, err
	}
	return uctrans.CallBase{
		Plan:      resolved.Plan(),
		NodeID:    resolved.NodeID(),
		Privilege: uctrans.PrivilegeOptions{PromptMode: ports.PrivilegePromptDeny},
		Risk:      riskRaw,
		Approval:  approval,
	}, nil
}

// CloseEphemeralHandles 在独立关闭 MCP Server 时尽力释放追踪中的非持久化活跃句柄（PTY/Forward/GUI/Mux），
// 同时仅摘除本地 transfers 路由索引而不中止带 Journal 的可恢复 10 GiB 传输，保证断点续传与崩溃恢复语义不受破坏。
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
	clear(r.tunnelHandles)
	clear(r.guiHandles)
	clear(r.muxHandles)
	clear(r.transfers)
	ttlN := r.detachTunnelTimersLocked()
	r.mu.Unlock()
	if ttlN != nil {
		_ = ttlN.Close()
	}
	if ctx == nil || r.gate.IsHalted() {
		return
	}
	r.releaseSessionEphemeral(ctx, ptys, tunnels, muxes)
	if r.observability != nil {
		for _, h := range guis {
			_ = r.observability.CloseGUISession(ctx, h)
		}
	}
}

func (r *Registry) releaseSessionEphemeral(ctx context.Context, ptys []plan.ManagedHandle[plan.KindPTY], tunnels []plan.ManagedHandle[plan.KindTunnel], muxes []plan.ManagedHandle[plan.KindMux]) {
	if r.session == nil {
		return
	}
	for _, h := range ptys {
		_ = r.session.ClosePTY(ctx, h)
	}
	for _, h := range tunnels {
		_ = r.session.StopForward(ctx, h)
	}
	for _, h := range muxes {
		_ = r.session.StopControlMaster(ctx, h)
	}
}

// ClearTrackedHandles 在 Gate 进入 Halted 熔断态或运行时停机时清空全部缓存句柄索引。
func (r *Registry) ClearTrackedHandles() {
	if r == nil || !r.valid {
		return
	}
	r.mu.Lock()
	clear(r.ptyHandles)
	clear(r.tunnelHandles)
	clear(r.guiHandles)
	clear(r.muxHandles)
	clear(r.transfers)
	ttlN := r.detachTunnelTimersLocked()
	r.mu.Unlock()
	if ttlN != nil {
		_ = ttlN.Close()
	}
}

// LookupTransfer / DropTransfer / TransferService / ScopedFS 供 HTTP 10 GiB 流式传输端点安全消费。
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

// SynthesizeTargetNodeID 为批量/Playbook 目标构造确定性合法的 inventory.NodeID（供 tools 与 core/engine 复用）：
// 托管目标直接解析真实 NodeID；IPv6 或非默认端口 AdHoc 目标按末跳规范化端点合成无冲突合法标识。
func SynthesizeTargetNodeID(rawID string, kind option.OriginKind, connPlan plan.SealedConnectionPlan) (inventory.NodeID, error) {
	return toolutil.SynthesizeTargetNodeID(rawID, kind, connPlan)
}
