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
//   - 离线预解析一次（覆盖 NodeID / Node.Aliases / Host.ID / Host.Aliases / Endpoint），成功路径直接消费 TargetPolicyBinding；
//   - 预解析失败时优先提取歧义候选，否则经 ResolveTargetAuthSubjectsOffline 按四态（ManagedSingle / ManagedMultiple / NonManaged / Invalid）绑定授权主体；
//   - 失败与歧义路径严禁在 Parameters/ScopeSummary 中写入 resolved_node_id 或候选清单，保持零存在性预言机与零 TOCTOU。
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
	resolvedOK := preErr == nil && preResolved.IsValid()
	authNodeID, authNodeIDs := resolveAuthBinding(ctx, inv, trimmed, preResolved, preErr)
	gReq, err := BuildNodesResolveGateRequest(trimmed, authNodeID, authNodeIDs, resolvedOK, qReq)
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
		return resolveSuccessAuthBinding(preResolved)
	}
	if cands, ok := ucinv.AmbiguousTargetCandidates(preErr); ok && len(cands) > 0 {
		return "", cands
	}
	return resolveOfflineAuthBinding(inv.ResolveTargetAuthSubjectsOffline(ctx, trimmed))
}

func resolveSuccessAuthBinding(preResolved ucinv.ResolvedTarget) (string, []string) {
	tb := preResolved.PolicyBinding()
	if !tb.IsValid() {
		return preResolved.NodeID(), nil
	}
	if tb.Origin() == option.OriginManaged {
		return tb.SlotID(), nil
	}
	if gateIDs := tb.GateNodeIDs(); len(gateIDs) > 0 {
		return tb.SlotID(), gateIDs
	}
	return tb.SlotID(), nil
}

func resolveOfflineAuthBinding(authRes resolver.TargetAuthResolution) (string, []string) {
	switch authRes.Kind() {
	case resolver.TargetAuthSubjectManagedSingle:
		return authRes.PrimaryID(), nil
	case resolver.TargetAuthSubjectManagedMultiple:
		return "", authRes.Subjects()
	case resolver.TargetAuthSubjectNonManaged:
		subs := authRes.Subjects()
		if len(subs) == 1 && subs[0] == authRes.PrimaryID() {
			return authRes.PrimaryID(), nil
		}
		return authRes.PrimaryID(), subs
	default:
		return invalidTargetNodePlaceholder, nil
	}
}
