package nodeops

import (
	"cmp"
	"context"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools/internal/toolutil"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
)

// Import 执行 MCP nodes 工具的格式导入与沙箱化同步子操作（list_import_formats、plan_import、apply_import），
// 采用显式动作枚举与 fail-closed default 拒载及对称 inv/g 非空与熔断守卫：
// 所有文本输入均以内存只读 Reader 注入，参数层与用例层双重物理拒载 file_path、follow_includes=true 与 sync_mode=prune，
// 绝不引用 ports.OperatorReadFS 或触碰宿主机本地文件系统（ADR-021 R-B4 / R-B5）。
func Import(
	ctx context.Context,
	inv *ucinv.Service,
	g gate.Authorizer,
	args Args,
	risk algebraic.Option[security.RiskLevel],
	approval algebraic.Option[gate.ApprovalSubmission],
) (protocol.CallToolResult, error) {
	if err := requireInvGate(inv, g); err != nil {
		return protocol.CallToolResult{}, err
	}
	if g.IsHalted() {
		return protocol.CallToolResult{}, gate.ErrGateHalted
	}
	switch args.Action {
	case "list_import_formats":
		return protocol.NewToolSuccessResult(struct {
			Formats []string `json:"formats"`
		}{inv.SupportedImportFormats()})
	case "plan_import":
		return planImport(ctx, inv, args, risk, approval)
	case "apply_import":
		return applyImport(ctx, inv, args, risk, approval)
	default:
		return unknownNodesAction(args.Action)
	}
}

func planImport(
	ctx context.Context,
	inv *ucinv.Service,
	args Args,
	risk algebraic.Option[security.RiskLevel],
	approval algebraic.Option[gate.ApprovalSubmission],
) (protocol.CallToolResult, error) {
	srcReq, err := buildSandboxedImportSourceRequest(args, risk, approval)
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
	approval algebraic.Option[gate.ApprovalSubmission],
) (protocol.CallToolResult, error) {
	srcReq, err := buildSandboxedImportSourceRequest(args, risk, approval)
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

// buildSandboxedImportSourceRequest 在参数层执行 MCP 沙箱物理拦截与同步选项编译：
//   - 物理拒载 file_path 与 follow_includes=true（KeyUCInvImportFileForbidden）；
//   - 仅放行 sync_mode=add_only（缺省）与 upsert，物理拒载 prune（KeyUCInvSyncPruneForbidden）；
//   - upsert 强制要求规范 sync_source 作用域（KeyUCInvSyncScopeRequired），支持可选 merge_policy。
func buildSandboxedImportSourceRequest(
	args Args,
	risk algebraic.Option[security.RiskLevel],
	approval algebraic.Option[gate.ApprovalSubmission],
) (ucinv.ImportSourceRequest, error) {
	if args.FilePath != "" || args.FollowIncludes {
		return ucinv.ImportSourceRequest{}, domi18n.EF(gate.ErrAuthorizationDenied, domi18n.KeyUCInvImportFileForbidden)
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
		Approval:       approval,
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
		return inventory.ImportSyncInvalid, domi18n.WrapS(protocol.ErrInvalidParams, err, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "sync_mode"))
	}
	if mode == inventory.ImportSyncPrune {
		return inventory.ImportSyncInvalid, domi18n.EF(gate.ErrAuthorizationDenied, domi18n.KeyUCInvSyncPruneForbidden)
	}
	return mode, nil
}

func parseMCPSyncScope(args Args, mode inventory.ImportSyncMode) (algebraic.Option[inventory.SyncScope], error) {
	if args.SyncSource == "" {
		if mode == inventory.ImportSyncUpsert {
			return algebraic.None[inventory.SyncScope](), domi18n.EF(protocol.ErrInvalidParams, domi18n.KeyUCInvSyncScopeRequired, domi18n.Str("mode", mode.String()))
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
		return algebraic.None[inventory.SyncScope](), domi18n.WrapS(protocol.ErrInvalidParams, err, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "sync_source"))
	}
	return algebraic.Some(sc), nil
}

func parseMCPMergePolicy(raw string) (algebraic.Option[inventory.ImportMergePolicy], error) {
	if raw == "" {
		return algebraic.None[inventory.ImportMergePolicy](), nil
	}
	mp, err := inventory.ParseImportMergePolicy(strings.TrimSpace(raw))
	if err != nil {
		return algebraic.None[inventory.ImportMergePolicy](), domi18n.WrapS(protocol.ErrInvalidParams, err, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "merge_policy"))
	}
	return algebraic.Some(mp), nil
}
