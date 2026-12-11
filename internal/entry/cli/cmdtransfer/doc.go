// Package cmdtransfer 实现 XOps v2 的 scp 与 sftp 文件传输命令行入站适配器。
package cmdtransfer

import (
	"context"

	"github.com/wentf9/xops-cli/core/engine"
)

type selectionResolverClient interface {
	ResolveSelection(ctx context.Context, req engine.SelectionRequest) (engine.SelectionResult, error)
}

type scpTransferClient interface {
	SCPUpload(ctx context.Context, req engine.SCPUploadRequest) (engine.SCPUploadResult, error)
	SCPDownload(ctx context.Context, req engine.SCPDownloadRequest) (engine.SCPDownloadResult, error)
}

var (
	_ selectionResolverClient = (*engine.InventoryFacade)(nil)
	_ scpTransferClient       = (*engine.TransferFacade)(nil)
)
