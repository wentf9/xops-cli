package nodeops

import (
	"context"
	"fmt"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	"github.com/wentf9/xops-cli/core/internal/usecase/resolver"
)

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
			Approver:          qReq.Approver,
		})
		if err != nil {
			return protocol.CallToolResult{}, err
		}
		return protocol.NewToolSuccessResult(rep)
	default:
		return unknownNodesAction(args.Action)
	}
}

func resolveAuthorized(
	ctx context.Context,
	inv *ucinv.Service,
	g gate.Authorizer,
	resolveFn ResolveTargetFunc,
	rawTarget string,
	qReq ucinv.QueryRequest,
) (protocol.CallToolResult, error) {
	if g.IsHalted() {
		return protocol.CallToolResult{}, gateHaltedOrClientCancelErr(ctx)
	}
	if resolveFn == nil {
		return protocol.CallToolResult{}, fmt.Errorf("%w: resolve_target must not be nil", protocol.ErrInvalidParams)
	}
	trimmed := strings.TrimSpace(rawTarget)
	if trimmed == "" {
		return protocol.CallToolResult{}, fmt.Errorf("%w: target must not be empty", protocol.ErrInvalidParams)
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
