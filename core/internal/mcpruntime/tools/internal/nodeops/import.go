package nodeops

import (
	"context"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools/internal/toolutil"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
)

// Import 执行 MCP nodes 工具的格式导入子操作（list_import_formats、plan_import、apply_import），
// 所有文本输入均以内存只读 Reader 注入，绝不触碰宿主机本地文件系统。
func Import(
	ctx context.Context,
	inv *ucinv.Service,
	args toolutil.NodesArgs,
	risk algebraic.Option[security.RiskLevel],
	approval algebraic.Option[gate.ApprovalSubmission],
) (protocol.CallToolResult, error) {
	if args.Action == "list_import_formats" {
		return protocol.NewToolSuccessResult(struct {
			Formats []string `json:"formats"`
		}{inv.SupportedImportFormats()})
	}
	srcReq := toolutil.BuildImportSourceRequest(args, risk, approval)
	if args.Action == "plan_import" {
		prev, err := inv.PlanImport(ctx, srcReq)
		if err != nil {
			return protocol.CallToolResult{}, err
		}
		return toolutil.EncodeImportPreview(prev)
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
	return toolutil.EncodeImportResult(res)
}
