package engine

import (
	"context"

	"github.com/wentf9/xops-cli/core/engine/internal/engineutil"
	uctrans "github.com/wentf9/xops-cli/core/internal/usecase/transfer"
)

// BatchSCPUpload 在单份聚合 CapTransfer 门控下向多个目标节点并行上传同一本地源（ADR-020）；
// 全路径确保主事件流与逐节点事件流确定性闭合。
func (e *Engine) BatchSCPUpload(ctx context.Context, req BatchSCPUploadRequest) (BatchSCPUploadReport, error) {
	defer engineutil.CloseOpStreams(req.OperationStream, req.NodeStreams)
	return runOp(e, ctx, func(c context.Context) (BatchSCPUploadReport, error) {
		targets, err := engineutil.ToBatchSCPTargets(req.Targets, req.Privilege)
		if err != nil {
			return BatchSCPUploadReport{}, err
		}
		return e.transfer.BatchSCPUpload(c, uctrans.BatchSCPUploadRequest{
			Targets: targets, Source: req.Source, RemoteDest: req.RemoteDest,
			Recursive: req.Recursive, ExpandIntoDir: req.ExpandIntoDir, NoClobber: req.NoClobber,
			Resume: req.Resume, PreserveMode: req.PreserveMode, PreserveTimes: req.PreserveTimes,
			SymlinkPolicy: req.SymlinkPolicy, Perm: req.Perm, ModTime: req.ModTime,
			ChunkSize: req.ChunkSize, Concurrency: req.Concurrency, NodeConcurrency: req.NodeConcurrency,
			MaxFiles: req.MaxFiles, MaxTotalBytes: req.MaxTotalBytes, ExpectedDigest: req.ExpectedDigest,
			FailFast: req.FailFast, Privilege: req.Privilege,
			Risk: req.Risk, Approval: req.Approval, OperationStream: req.OperationStream, NodeStreams: req.NodeStreams,
		})
	})
}

// RelayRemoteTransfer 经 pool.WithMultiLease 执行零本地临时文件的远端到远端纯内存流式直转（ADR-020）。
func (e *Engine) RelayRemoteTransfer(ctx context.Context, req RelayRemoteTransferRequest) (RelayRemoteTransferResult, error) {
	return runOpStream(e, ctx, req.OperationStream, func(c context.Context) (RelayRemoteTransferResult, error) {
		src, err := e.resolveTargetInput(c, req.SrcTarget)
		if err != nil {
			return RelayRemoteTransferResult{}, err
		}
		dst, err := e.resolveTargetInput(c, req.DstTarget)
		if err != nil {
			return RelayRemoteTransferResult{}, err
		}
		srcPriv := engineutil.InheritTransferPrivilege(req.SrcPrivilege, src)
		dstPriv := engineutil.InheritTransferPrivilege(req.DstPrivilege, dst)
		return e.transfer.RelayRemoteTransfer(c, uctrans.RelayRemoteTransferRequest{
			SrcPlan: src.Plan(), SrcNodeID: src.NodeID(), SrcPath: req.SrcPath, SrcPrivilege: srcPriv,
			DstPlan: dst.Plan(), DstNodeID: dst.NodeID(), DstPath: req.DstPath, DstPrivilege: dstPriv,
			Recursive: req.Recursive, ExpandIntoDir: req.ExpandIntoDir, NoClobber: req.NoClobber,
			PreserveMode: req.PreserveMode, PreserveTimes: req.PreserveTimes, SymlinkPolicy: req.SymlinkPolicy,
			ChunkSize: req.ChunkSize, MaxFiles: req.MaxFiles, MaxTotalBytes: req.MaxTotalBytes,
			ExpectedDigest: req.ExpectedDigest, Risk: req.Risk, Approval: req.Approval, OperationStream: req.OperationStream,
		})
	})
}

// CopyRemoteFile 执行同主机远端到远端流式原子文件拷贝（sftpshell cp，ADR-020）。
func (e *Engine) CopyRemoteFile(ctx context.Context, req CopyRemoteFileRequest) (CopyRemoteFileResult, error) {
	return runTrans(e, ctx, req.RemoteCall, req.Privilege, func(c context.Context, b uctrans.CallBase) (CopyRemoteFileResult, error) {
		return e.transfer.CopyRemoteFile(c, uctrans.CopyRemoteFileRequest{
			CallBase: b, SrcPath: req.SrcPath, DstPath: req.DstPath,
			NoClobber: req.NoClobber, PreserveMode: req.PreserveMode, PreserveTimes: req.PreserveTimes,
			ChunkSize: req.ChunkSize, ExpectedAnchor: req.ExpectedAnchor,
		})
	})
}

// StatTree 在单次门控、单次连接租约与单条 SFTP 会话内执行有界过滤广度优先目录树遍历（ADR-020）。
func (e *Engine) StatTree(ctx context.Context, req RemoteStatTreeRequest) (StatTreeResult, error) {
	return runTrans(e, ctx, req.RemoteCall, req.Privilege, func(c context.Context, b uctrans.CallBase) (StatTreeResult, error) {
		return e.transfer.StatTree(c, uctrans.StatTreeRequest{
			CallBase: b, Path: req.Path, FollowSymlinks: req.FollowSymlinks,
			TreeDepth: req.TreeDepth, MaxEntries: req.MaxEntries, IgnorePatterns: req.IgnorePatterns,
		})
	})
}

// LocalFsOp 在显式 CLI/sftpshell 边界执行受门控本机目录与文件写操作（lmkdir/lrm/lcp/lmv，ADR-020）；
// 仅面向显式 CLI 入口，MCP 路径物理不挂载且底层 MCPTransfer 强制 disallowLocalFsOp==true。
func (e *Engine) LocalFsOp(ctx context.Context, req LocalFsOpRequest) (LocalFsOpResult, error) {
	return runOpStream(e, ctx, req.OperationStream, func(c context.Context) (LocalFsOpResult, error) {
		return e.transfer.LocalFsOp(c, req)
	})
}
