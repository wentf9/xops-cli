package nodeops

import (
	"context"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	"github.com/wentf9/xops-cli/core/internal/usecase/resolver"
)

// Inspect 执行 MCP nodes 工具的只读诊断与拓扑校验动作（resolve、validate_dag、doctor），
// 采用显式动作枚举与 fail-closed default 拒载，并对 inv/g 执行对称非空守卫。
func Inspect(
	ctx context.Context,
	inv *ucinv.Service,
	g gate.Authorizer,
	resolveFn ResolveTargetFunc,
	args Args,
	qReq ucinv.QueryRequest,
) (protocol.CallToolResult, error) {
	if err := requireInvGate(inv, g); err != nil {
		return protocol.CallToolResult{}, err
	}
	switch args.Action {
	case "resolve":
		return resolveAuthorized(ctx, inv, g, resolveFn, args.Target, qReq)
	case "validate_dag":
		rep, err := inv.ValidateDAG(ctx, qReq)
		if err != nil {
			return protocol.CallToolResult{}, err
		}
		return protocol.NewToolSuccessResult(rep)
	case "doctor":
		rep, err := inv.Doctor(ctx, ucinv.DoctorRequest{
			CheckVaultSecrets: args.CheckVaultSecrets,
			CheckPrivateKeys:  args.CheckPrivateKeys,
			Risk:              qReq.Risk,
			Approval:          qReq.Approval,
		})
		if err != nil {
			return protocol.CallToolResult{}, err
		}
		return protocol.NewToolSuccessResult(rep)
	default:
		return unknownNodesAction(args.Action)
	}
}

// resolveAuthorized 将 MCP nodes.resolve 收口进 gate.WithAuthorized[CapInspect]：
//   - 先查 IsHalted() 阻断熔断后越权只读探测；
//   - 离线预解析一次（覆盖 NodeID / Node.Aliases / Host.ID / Host.Aliases / Endpoint），以规范 NodeID 绑定门控；
//   - 预解析命中歧义错误时绑定全部候选 NodeIDs（主 NodeID 置空，不泄露候选清单，任一候选被拒即 fail-closed）；
//   - 其余报错若可离线归约至托管节点规范 ID 则绑定规范 ID；非法或超长目标仍经安全占位 ID 进 Gate 审计；
//   - 闭包直接返回同一离线快照或原始错误（零 TOCTOU、零存在性预言机）。
func resolveAuthorized(
	ctx context.Context,
	inv *ucinv.Service,
	g gate.Authorizer,
	resolveFn ResolveTargetFunc,
	rawTarget string,
	qReq ucinv.QueryRequest,
) (protocol.CallToolResult, error) {
	if g.IsHalted() {
		return protocol.CallToolResult{}, gate.ErrGateHalted
	}
	if resolveFn == nil {
		return protocol.CallToolResult{}, domi18n.EF(protocol.ErrInvalidParams, domi18n.KeyCommonFieldNil, domi18n.Str("field", "resolve_target"))
	}
	trimmed := strings.TrimSpace(rawTarget)
	if trimmed == "" {
		return protocol.CallToolResult{}, domi18n.EF(protocol.ErrInvalidParams, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "target"))
	}
	preResolved, preErr := resolveFn(ctx, trimmed, option.UnsetOptionLayer())
	authNodeID, authNodeIDs := resolveAuthBinding(ctx, inv, trimmed, preResolved, preErr)
	gReq, err := BuildNodesResolveGateRequest(trimmed, authNodeID, authNodeIDs, qReq)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	if err := gate.WithAuthorized[security.CapInspect](ctx, g, gReq, func(context.Context, gate.Authorized[security.CapInspect]) error {
		return preErr
	}); err != nil {
		return protocol.CallToolResult{}, err
	}
	return EncodeResolvedTarget(preResolved)
}

func resolveAuthBinding(
	ctx context.Context,
	inv *ucinv.Service,
	trimmed string,
	preResolved ucinv.ResolvedTarget,
	preErr error,
) (string, []string) {
	if preErr == nil && preResolved.IsValid() {
		return preResolved.NodeID(), nil
	}
	if cands, ok := ucinv.AmbiguousTargetCandidates(preErr); ok && len(cands) > 0 {
		return "", cands
	}
	if canon, ok, err := inv.ResolveAssetCanonicalID(ctx, resolver.AssetKindNode, trimmed); err == nil && ok {
		return canon, nil
	}
	if alt := ExtractTargetAliasCandidate(trimmed); alt != "" && alt != trimmed {
		if canon, ok, err := inv.ResolveAssetCanonicalID(ctx, resolver.AssetKindNode, alt); err == nil && ok {
			return canon, nil
		}
	}
	return trimmed, nil
}
