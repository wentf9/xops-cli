package engine

import (
	"context"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine/internal/engineutil"
	uctrans "github.com/wentf9/xops-cli/core/internal/usecase/transfer"
)

func callBaseOf(r ResolvedTarget, o CallOptions, priv uctrans.PrivilegeOptions) uctrans.CallBase {
	priv = engineutil.InheritTransferPrivilege(priv, r)
	return uctrans.CallBase{Plan: r.Plan(), NodeID: r.NodeID(), Privilege: priv, Risk: o.Risk, Approver: o.Approver, OperationStream: o.OperationStream}
}

//xops:syncclosure
func runTrans[T any](e *Engine, ctx context.Context, rc RemoteCall, priv uctrans.PrivilegeOptions, fn func(context.Context, uctrans.CallBase) (T, error)) (T, error) {
	return runTargetOpWithTransferPriv(e, ctx, rc, priv, func(c context.Context, r ResolvedTarget) (T, error) {
		return fn(c, callBaseOf(r, rc.CallOptions, priv))
	})
}

//xops:syncclosure
func runTransErr(e *Engine, ctx context.Context, rc RemoteCall, priv uctrans.PrivilegeOptions, fn func(context.Context, uctrans.CallBase) error) error {
	_, err := runTrans(e, ctx, rc, priv, func(c context.Context, b uctrans.CallBase) (struct{}, error) { return struct{}{}, fn(c, b) })
	return err
}

func callTransPath[R any](e *Engine, ctx context.Context, req RemotePathOpRequest, fn func(*uctrans.Service, context.Context, uctrans.RemotePathRequest) (R, error)) (R, error) {
	return runTrans(e, ctx, req.RemoteCall, req.Privilege, func(c context.Context, b uctrans.CallBase) (R, error) {
		return fn(e.transfer, c, uctrans.RemotePathRequest{CallBase: b, Path: req.Path})
	})
}

func callTransPathErr(e *Engine, ctx context.Context, req RemotePathOpRequest, fn func(*uctrans.Service, context.Context, uctrans.RemotePathRequest) error) error {
	_, err := callTransPath(e, ctx, req, func(s *uctrans.Service, c context.Context, a uctrans.RemotePathRequest) (struct{}, error) {
		return struct{}{}, fn(s, c, a)
	})
	return err
}

func (f *TransferFacade) SCPUpload(ctx context.Context, req SCPUploadRequest) (SCPUploadResult, error) {
	e := f.engine()
	return runTrans(e, ctx, req.RemoteCall, req.Privilege, func(c context.Context, b uctrans.CallBase) (SCPUploadResult, error) {
		return e.transfer.SCPUpload(c, uctrans.SCPUploadRequest{
			CallBase: b, Source: req.Source, RemoteDest: req.RemoteDest, Recursive: req.Recursive, ExpandIntoDir: req.ExpandIntoDir,
			NoClobber: req.NoClobber, OverwritePolicy: req.OverwritePolicy, OverwritePrompt: req.OverwritePrompt,
			Resume: req.Resume, PreserveMode: req.PreserveMode, PreserveTimes: req.PreserveTimes,
			SymlinkPolicy: req.SymlinkPolicy, Perm: req.Perm, ModTime: req.ModTime, ChunkSize: req.ChunkSize,
			Concurrency: req.Concurrency, MaxFiles: req.MaxFiles, MaxTotalBytes: req.MaxTotalBytes, ExpectedDigest: req.ExpectedDigest,
		})
	})
}

func (f *TransferFacade) SCPDownload(ctx context.Context, req SCPDownloadRequest) (SCPDownloadResult, error) {
	e := f.engine()
	return runTrans(e, ctx, req.RemoteCall, req.Privilege, func(c context.Context, b uctrans.CallBase) (SCPDownloadResult, error) {
		return e.transfer.SCPDownload(c, uctrans.SCPDownloadRequest{
			CallBase: b, RemoteSource: req.RemoteSource, LocalRoot: req.LocalRoot, LocalDest: req.LocalDest,
			Recursive: req.Recursive, NoClobber: req.NoClobber, OverwritePolicy: req.OverwritePolicy,
			OverwritePrompt: req.OverwritePrompt, Resume: req.Resume, PreserveTimes: req.PreserveTimes,
			SymlinkPolicy: req.SymlinkPolicy, ChunkSize: req.ChunkSize, Concurrency: req.Concurrency,
			MaxFiles: req.MaxFiles, MaxTotalBytes: req.MaxTotalBytes, ExpectedDigest: req.ExpectedDigest,
		})
	})
}

func (f *TransferFacade) ReadRemoteFile(ctx context.Context, req RemoteFileReadRequest) (ReadFileResult, error) {
	e := f.engine()
	return runTrans(e, ctx, req.RemoteCall, req.Privilege, func(c context.Context, b uctrans.CallBase) (ReadFileResult, error) {
		return e.transfer.ReadFile(c, uctrans.ReadFileRequest{CallBase: b, Path: req.Path, MaxBytes: req.MaxBytes})
	})
}

func (f *TransferFacade) WriteRemoteFile(ctx context.Context, req RemoteFileWriteRequest) (WriteFileResult, error) {
	e := f.engine()
	return runTrans(e, ctx, req.RemoteCall, req.Privilege, func(c context.Context, b uctrans.CallBase) (WriteFileResult, error) {
		return e.transfer.WriteFile(c, uctrans.WriteFileRequest{
			CallBase:        b,
			Path:            req.Path,
			Content:         req.Content,
			Perm:            req.Perm,
			NoClobber:       req.NoClobber,
			CreateParents:   req.CreateParents,
			OverwritePolicy: req.OverwritePolicy,
			OverwritePrompt: req.OverwritePrompt,
			ExpectedAnchor:  req.ExpectedAnchor,
		})
	})
}

func (f *TransferFacade) PatchRemoteFile(ctx context.Context, req RemoteFilePatchRequest) (PatchFileResult, error) {
	e := f.engine()
	return runTrans(e, ctx, req.RemoteCall, req.Privilege, func(c context.Context, b uctrans.CallBase) (PatchFileResult, error) {
		return e.transfer.PatchFile(c, uctrans.PatchFileRequest{
			CallBase:       b,
			Path:           req.Path,
			Edits:          req.Edits,
			ExpectedAnchor: req.ExpectedAnchor,
			ExpectedDigest: req.ExpectedDigest,
			MaxBytes:       req.MaxBytes,
		})
	})
}

func (f *TransferFacade) StatRemoteFile(ctx context.Context, req RemoteStatRequest) (RemoteFileStat, error) {
	e := f.engine()
	return runTrans(e, ctx, req.RemoteCall, req.Privilege, func(c context.Context, b uctrans.CallBase) (RemoteFileStat, error) {
		return e.transfer.Stat(c, uctrans.StatRequest{CallBase: b, Path: req.Path, FollowSymlinks: req.FollowSymlinks})
	})
}

type RenameFileResult = uctrans.RenameFileResult

func (f *TransferFacade) RenameRemoteFile(ctx context.Context, req RemoteRenameRequest) error {
	_, err := f.RenameRemoteFileWithResult(ctx, req)
	return err
}

func (f *TransferFacade) RenameRemoteFileWithResult(ctx context.Context, req RemoteRenameRequest) (RenameFileResult, error) {
	e := f.engine()
	return runTrans(e, ctx, req.RemoteCall, req.Privilege, func(c context.Context, b uctrans.CallBase) (RenameFileResult, error) {
		return e.transfer.RenameFileWithResult(c, uctrans.RenameFileRequest{
			CallBase:        b,
			OldPath:         req.OldPath,
			NewPath:         req.NewPath,
			NoClobber:       req.NoClobber,
			OverwritePolicy: req.OverwritePolicy,
			OverwritePrompt: req.OverwritePrompt,
			ExpectedAnchor:  req.ExpectedAnchor,
		})
	})
}

func (f *TransferFacade) ListRemoteDir(ctx context.Context, req RemotePathOpRequest) (ListDirResult, error) {
	return callTransPath(f.engine(), ctx, req, (*uctrans.Service).ListDir)
}

func (f *TransferFacade) MkdirRemoteAll(ctx context.Context, req RemotePathOpRequest) error {
	e := f.engine()
	return runTransErr(e, ctx, req.RemoteCall, req.Privilege, func(c context.Context, b uctrans.CallBase) error {
		return e.transfer.MkdirAll(c, uctrans.MkdirAllRequest{CallBase: b, Path: req.Path, Perm: req.Perm})
	})
}

func (f *TransferFacade) RemoveRemoteFile(ctx context.Context, req RemotePathOpRequest) error {
	return callTransPathErr(f.engine(), ctx, req, (*uctrans.Service).Remove)
}

func (f *TransferFacade) RemoveRemoteDir(ctx context.Context, req RemotePathOpRequest) error {
	return callTransPathErr(f.engine(), ctx, req, (*uctrans.Service).RemoveDir)
}

func (f *TransferFacade) ChmodRemote(ctx context.Context, req RemotePathOpRequest) error {
	e := f.engine()
	return runTransErr(e, ctx, req.RemoteCall, req.Privilege, func(c context.Context, b uctrans.CallBase) error {
		return e.transfer.Chmod(c, uctrans.ChmodRequest{CallBase: b, Path: req.Path, Perm: req.Perm.OrElse(0)})
	})
}

func (f *TransferFacade) ChtimesRemote(ctx context.Context, req RemotePathOpRequest) error {
	e := f.engine()
	return runTransErr(e, ctx, req.RemoteCall, req.Privilege, func(c context.Context, b uctrans.CallBase) error {
		return e.transfer.Chtimes(c, uctrans.ChtimesRequest{CallBase: b, Path: req.Path, Atime: req.Atime, Mtime: req.Mtime})
	})
}

func (f *TransferFacade) RealPathRemote(ctx context.Context, req RemotePathOpRequest) (pathalg.RemotePath, error) {
	return callTransPath(f.engine(), ctx, req, (*uctrans.Service).RealPath)
}

func (f *TransferFacade) ReadLinkRemote(ctx context.Context, req RemotePathOpRequest) (string, error) {
	return callTransPath(f.engine(), ctx, req, (*uctrans.Service).ReadLink)
}

func (f *TransferFacade) StatRemoteVFS(ctx context.Context, req RemotePathOpRequest) (RemoteStatVFS, error) {
	return callTransPath(f.engine(), ctx, req, (*uctrans.Service).StatVFS)
}

func (f *TransferFacade) StartTransfer(ctx context.Context, req StartTransferRequest) (TransferHandleInfo, error) {
	e := f.engine()
	return runTrans(e, ctx, req.RemoteCall, req.Privilege, func(c context.Context, b uctrans.CallBase) (TransferHandleInfo, error) {
		return e.transfer.StartTransfer(c, uctrans.StartTransferRequest{
			CallBase:               b,
			TransferID:             req.TransferID,
			Dest:                   req.Dest,
			TotalBytes:             req.TotalBytes,
			ExpectedDigest:         req.ExpectedDigest,
			TransferSessionOptions: req.TransferSessionOptions,
		})
	})
}

func (f *TransferFacade) WriteTransferChunk(ctx context.Context, req WriteTransferChunkRequest) (WriteTransferChunkRes, error) {
	e := f.engine()
	return runTrans(e, ctx, req.RemoteCall, req.Privilege, func(c context.Context, b uctrans.CallBase) (WriteTransferChunkRes, error) {
		return e.transfer.WriteTransferChunk(c, uctrans.WriteTransferChunkRequest{CallBase: b, Handle: req.Handle, Offset: req.Offset, Data: req.Data})
	})
}

func (f *TransferFacade) PullTransferChunk(ctx context.Context, req PullTransferChunkRequest) (PullTransferChunkResult, error) {
	e := f.engine()
	return runTrans(e, ctx, req.RemoteCall, req.Privilege, func(c context.Context, b uctrans.CallBase) (PullTransferChunkResult, error) {
		return e.transfer.PullTransferChunk(c, uctrans.PullTransferChunkRequest{CallBase: b, Handle: req.Handle, MaxChunkBytes: req.MaxChunkBytes})
	})
}

func (f *TransferFacade) CommitTransfer(ctx context.Context, req TransferHandleOpRequest) (CommitTransferResult, error) {
	e := f.engine()
	return runTrans(e, ctx, req.RemoteCall, req.Privilege, func(c context.Context, b uctrans.CallBase) (CommitTransferResult, error) {
		return e.transfer.CommitTransfer(c, uctrans.CommitTransferRequest{CallBase: b, Handle: req.Handle})
	})
}

func (f *TransferFacade) AbortTransfer(ctx context.Context, req TransferHandleOpRequest) error {
	e := f.engine()
	return runTransErr(e, ctx, req.RemoteCall, req.Privilege, func(c context.Context, b uctrans.CallBase) error {
		return e.transfer.AbortTransfer(c, uctrans.AbortTransferRequest{CallBase: b, Handle: req.Handle, Reason: req.Reason})
	})
}

func (f *TransferFacade) ResumeTransfer(ctx context.Context, req ResumeTransferRequest) (TransferHandleInfo, error) {
	e := f.engine()
	return runTrans(e, ctx, req.RemoteCall, req.Privilege, func(c context.Context, b uctrans.CallBase) (TransferHandleInfo, error) {
		return e.transfer.ResumeTransfer(c, uctrans.ResumeTransferRequest{
			CallBase:               b,
			TransferID:             req.TransferID,
			StartNextGen:           req.StartNextGen,
			TransferSessionOptions: req.TransferSessionOptions,
		})
	})
}

func (f *TransferFacade) RecoverTransfer(ctx context.Context, req RecoverTransferRequest) (TransferRecoveryResult, error) {
	e := f.engine()
	return runTrans(e, ctx, req.RemoteCall, req.Privilege, func(c context.Context, b uctrans.CallBase) (TransferRecoveryResult, error) {
		return e.transfer.RecoverTransfer(c, uctrans.RecoverTransferRequest{CallBase: b, TransferID: req.TransferID, PruneSuperseded: req.PruneSuperseded, LocalRootForClean: req.LocalRootForClean})
	})
}

func (f *TransferFacade) RecoverAllTransfers(ctx context.Context, req RecoverAllTransfersRequest) (RecoverAllResult, error) {
	e := f.engine()
	return runOpStream(e, ctx, req.OperationStream, func(c context.Context) (RecoverAllResult, error) {
		return e.transfer.RecoverAllTransfersAuthorized(c, req)
	})
}

func (f *TransferFacade) InspectTransfer(ctx context.Context, req InspectTransferRequest) (TransferStatusSnapshot, error) {
	e := f.engine()
	return runTrans(e, ctx, req.RemoteCall, req.Privilege, func(c context.Context, b uctrans.CallBase) (TransferStatusSnapshot, error) {
		return e.transfer.InspectTransfer(c, uctrans.InspectTransferRequest{CallBase: b, TransferID: req.TransferID, Handle: req.Handle})
	})
}
