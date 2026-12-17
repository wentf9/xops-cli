package nodeops

import (
	"cmp"
	"context"
	"fmt"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools/internal/toolutil"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	"github.com/wentf9/xops-cli/core/ports"
)

func Import(
	ctx context.Context,
	inv *ucinv.Service,
	g gate.Authorizer,
	args Args,
	risk algebraic.Option[security.RiskLevel],
	approver ports.ApprovalPort,
) (protocol.CallToolResult, error) {
	if err := requireInvGate(inv, g); err != nil {
		return protocol.CallToolResult{}, err
	}
	if g.IsHalted() {
		return protocol.CallToolResult{}, gateHaltedOrClientCancelErr(ctx)
	}
	switch args.Action {
	case "list_import_formats":
		return protocol.NewToolSuccessResult(struct {
			Formats []string `json:"formats"`
		}{inv.SupportedImportFormats()})
	case "plan_import":
		return planImport(ctx, inv, args, risk, approver)
	case "apply_import":
		return applyImport(ctx, inv, args, risk, approver)
	default:
		return unknownNodesAction(args.Action)
	}
}

func planImport(
	ctx context.Context,
	inv *ucinv.Service,
	args Args,
	risk algebraic.Option[security.RiskLevel],
	approver ports.ApprovalPort,
) (protocol.CallToolResult, error) {
	srcReq, err := buildSandboxedImportSourceRequest(args, risk, approver)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	prev, err := inv.PlanImport(ctx, srcReq)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	return EncodeImportPreview(prev)
}

func applyImport(
	ctx context.Context,
	inv *ucinv.Service,
	args Args,
	risk algebraic.Option[security.RiskLevel],
	approver ports.ApprovalPort,
) (protocol.CallToolResult, error) {
	srcReq, err := buildSandboxedImportSourceRequest(args, risk, approver)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	expRev, err := toolutil.ParseOptionalRevision(args.ExpectedRevision)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	res, err := inv.ApplyImport(ctx, ucinv.ApplyImportRequest{
		Source:           srcReq,
		ExpectedRevision: expRev,
		DryRun:           args.DryRun,
		ScopeSummary:     args.ScopeSummary,
	})
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	return EncodeImportResult(res)
}

func buildSandboxedImportSourceRequest(
	args Args,
	risk algebraic.Option[security.RiskLevel],
	approver ports.ApprovalPort,
) (ucinv.ImportSourceRequest, error) {
	if args.FilePath != "" || args.FollowIncludes {
		return ucinv.ImportSourceRequest{}, fmt.Errorf("%w: file-based import with follow_includes is forbidden in strict agent or MCP mode", gate.ErrAuthorizationDenied)
	}
	syncMode, err := parseMCPSyncMode(args.SyncMode)
	if err != nil {
		return ucinv.ImportSourceRequest{}, err
	}
	syncScope, err := parseMCPSyncScope(args, syncMode)
	if err != nil {
		return ucinv.ImportSourceRequest{}, err
	}
	mergePolicy, err := parseMCPMergePolicy(args.MergePolicy)
	if err != nil {
		return ucinv.ImportSourceRequest{}, err
	}
	srcReq := ucinv.ImportSourceRequest{
		Format:         args.Format,
		SourceName:     args.SourceName,
		FollowIncludes: false,
		SyncMode:       syncMode,
		SyncScope:      syncScope,
		MergePolicy:    mergePolicy,
		Bundle:         args.Bundle,
		Risk:           risk,
		Approver:       approver,
	}
	if args.Content != "" {
		srcReq.Reader = strings.NewReader(args.Content)
	}
	return srcReq, nil
}

func parseMCPSyncMode(raw string) (inventory.ImportSyncMode, error) {
	if raw == "" {
		return inventory.ImportSyncAddOnly, nil
	}
	mode, err := inventory.ParseImportSyncMode(strings.TrimSpace(raw))
	if err != nil {
		return inventory.ImportSyncInvalid, fmt.Errorf("%w: sync_mode is invalid: %w", protocol.ErrInvalidParams, err)
	}
	if mode == inventory.ImportSyncPrune {
		return inventory.ImportSyncInvalid, fmt.Errorf("%w: import sync mode prune is forbidden in strict agent or MCP mode", gate.ErrAuthorizationDenied)
	}
	return mode, nil
}

func parseMCPSyncScope(args Args, mode inventory.ImportSyncMode) (algebraic.Option[inventory.SyncScope], error) {
	if args.SyncSource == "" {
		if mode == inventory.ImportSyncUpsert {
			return algebraic.None[inventory.SyncScope](), fmt.Errorf("%w: sync_source scope is required for import mode %s", protocol.ErrInvalidParams, mode.String())
		}
		return algebraic.None[inventory.SyncScope](), nil
	}
	bundleFmt := ""
	if b, ok := args.Bundle.Get(); ok {
		bundleFmt = b.SourceFormat()
	}
	fmtName := cmp.Or(strings.TrimSpace(args.Format), bundleFmt)
	sc, err := inventory.NewSyncScope(fmtName, args.SyncSource)
	if err != nil {
		return algebraic.None[inventory.SyncScope](), fmt.Errorf("%w: sync_source is invalid: %w", protocol.ErrInvalidParams, err)
	}
	return algebraic.Some(sc), nil
}

func parseMCPMergePolicy(raw string) (algebraic.Option[inventory.ImportMergePolicy], error) {
	if raw == "" {
		return algebraic.None[inventory.ImportMergePolicy](), nil
	}
	mp, err := inventory.ParseImportMergePolicy(strings.TrimSpace(raw))
	if err != nil {
		return algebraic.None[inventory.ImportMergePolicy](), fmt.Errorf("%w: merge_policy is invalid: %w", protocol.ErrInvalidParams, err)
	}
	return algebraic.Some(mp), nil
}
