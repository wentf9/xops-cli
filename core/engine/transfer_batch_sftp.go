package engine

import (
	"context"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/engine/internal/assembly"
	"github.com/wentf9/xops-cli/core/engine/internal/engineutil"
	"github.com/wentf9/xops-cli/core/engine/internal/sftpsess"
	uctrans "github.com/wentf9/xops-cli/core/internal/usecase/transfer"
)

func (f *TransferFacade) BatchSCPUpload(ctx context.Context, req BatchSCPUploadRequest) (BatchSCPUploadReport, error) {
	defer engineutil.CloseOpStreams(req.OperationStream, req.NodeStreams)
	e := f.engine()
	return runOp(e, ctx, func(c context.Context) (BatchSCPUploadReport, error) {
		targets, err := engineutil.ToBatchSCPTargets(req.Targets, req.Privilege)
		if err != nil {
			return BatchSCPUploadReport{}, err
		}
		if uErr := e.ensureBatchSCPVaultsUnlockedInteractive(c, req.Targets, targets, req.Privilege, req.Approver); uErr != nil {
			return BatchSCPUploadReport{}, uErr
		}
		return e.transfer.BatchSCPUpload(c, uctrans.BatchSCPUploadRequest{
			Targets: targets, Source: req.Source, RemoteDest: req.RemoteDest,
			Recursive: req.Recursive, ExpandIntoDir: req.ExpandIntoDir, NoClobber: req.NoClobber,
			OverwritePolicy: req.OverwritePolicy, OverwritePrompt: req.OverwritePrompt,
			Resume: req.Resume, PreserveMode: req.PreserveMode, PreserveTimes: req.PreserveTimes,
			SymlinkPolicy: req.SymlinkPolicy, Perm: req.Perm, ModTime: req.ModTime,
			ChunkSize: req.ChunkSize, Concurrency: req.Concurrency, NodeConcurrency: req.NodeConcurrency,
			MaxFiles: req.MaxFiles, MaxTotalBytes: req.MaxTotalBytes, ExpectedDigest: req.ExpectedDigest,
			FailFast: req.FailFast, Privilege: req.Privilege,
			Risk: req.Risk, Approver: req.Approver, OperationStream: req.OperationStream, NodeStreams: req.NodeStreams,
		})
	})
}

func (f *TransferFacade) RelayRemoteTransfer(ctx context.Context, req RelayRemoteTransferRequest) (RelayRemoteTransferResult, error) {
	e := f.engine()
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
		if e.canPreUnlockInteractive() {
			srcStores, sErr := e.collectTargetUnlockStores(c, src, false, engineutil.ResolveTransferPrivilegeUnlockRef(src, srcPriv), req.SrcPrivilege.PasswordRef)
			if sErr != nil {
				return RelayRemoteTransferResult{}, sErr
			}
			dstStores, dErr := e.collectTargetUnlockStores(c, dst, false, engineutil.ResolveTransferPrivilegeUnlockRef(dst, dstPriv), req.DstPrivilege.PasswordRef)
			if dErr != nil {
				return RelayRemoteTransferResult{}, dErr
			}
			if uErr := e.ensureStoresUnlockedInteractive(c, engineutil.MergeSecretStores(srcStores, dstStores), req.Approver); uErr != nil {
				return RelayRemoteTransferResult{}, uErr
			}
		}
		return e.transfer.RelayRemoteTransfer(c, uctrans.RelayRemoteTransferRequest{
			SrcPlan: src.Plan(), SrcNodeID: src.NodeID(), SrcPath: req.SrcPath, SrcPrivilege: srcPriv,
			DstPlan: dst.Plan(), DstNodeID: dst.NodeID(), DstPath: req.DstPath, DstPrivilege: dstPriv,
			Recursive: req.Recursive, ExpandIntoDir: req.ExpandIntoDir, NoClobber: req.NoClobber,
			OverwritePolicy: req.OverwritePolicy, OverwritePrompt: req.OverwritePrompt,
			PreserveMode: req.PreserveMode, PreserveTimes: req.PreserveTimes, SymlinkPolicy: req.SymlinkPolicy,
			ChunkSize: req.ChunkSize, MaxFiles: req.MaxFiles, MaxTotalBytes: req.MaxTotalBytes,
			ExpectedDigest: req.ExpectedDigest, Risk: req.Risk, Approver: req.Approver, OperationStream: req.OperationStream,
		})
	})
}

func (f *TransferFacade) CopyRemoteFile(ctx context.Context, req CopyRemoteFileRequest) (CopyRemoteFileResult, error) {
	e := f.engine()
	return runTrans(e, ctx, req.RemoteCall, req.Privilege, func(c context.Context, b uctrans.CallBase) (CopyRemoteFileResult, error) {
		return e.transfer.CopyRemoteFile(c, uctrans.CopyRemoteFileRequest{
			CallBase: b, SrcPath: req.SrcPath, DstPath: req.DstPath,
			NoClobber: req.NoClobber, OverwritePolicy: req.OverwritePolicy, OverwritePrompt: req.OverwritePrompt,
			PreserveMode: req.PreserveMode, PreserveTimes: req.PreserveTimes,
			ChunkSize: req.ChunkSize, ExpectedAnchor: req.ExpectedAnchor,
		})
	})
}

func (f *TransferFacade) StatTree(ctx context.Context, req RemoteStatTreeRequest) (StatTreeResult, error) {
	e := f.engine()
	return runTrans(e, ctx, req.RemoteCall, req.Privilege, func(c context.Context, b uctrans.CallBase) (StatTreeResult, error) {
		return e.transfer.StatTree(c, uctrans.StatTreeRequest{
			CallBase: b, Path: req.Path, FollowSymlinks: req.FollowSymlinks,
			TreeDepth: req.TreeDepth, MaxEntries: req.MaxEntries, IgnorePatterns: req.IgnorePatterns,
		})
	})
}

func (f *TransferFacade) RemoveRemoteTree(ctx context.Context, req RemoveRemoteTreeRequest) (RemoveTreeResult, error) {
	e := f.engine()
	return runTrans(e, ctx, req.RemoteCall, req.Privilege, func(c context.Context, b uctrans.CallBase) (RemoveTreeResult, error) {
		return e.transfer.RemoveTree(c, uctrans.RemoveTreeRequest{CallBase: b, Path: req.Path, MaxEntries: req.MaxEntries})
	})
}

func (f *TransferFacade) CopyRemoteTree(ctx context.Context, req CopyRemoteTreeRequest) (CopyTreeResult, error) {
	e := f.engine()
	return runTrans(e, ctx, req.RemoteCall, req.Privilege, func(c context.Context, b uctrans.CallBase) (CopyTreeResult, error) {
		return e.transfer.CopyTree(c, uctrans.CopyRemoteTreeRequest{
			CallBase: b, SrcPath: req.SrcPath, DstPath: req.DstPath, ExpandIntoDir: req.ExpandIntoDir,
			NoClobber: req.NoClobber, OverwritePolicy: req.OverwritePolicy, OverwritePrompt: req.OverwritePrompt,
			PreserveMode: req.PreserveMode, PreserveTimes: req.PreserveTimes,
			SymlinkPolicy: req.SymlinkPolicy, ChunkSize: req.ChunkSize, MaxFiles: req.MaxFiles,
			MaxTotalBytes: req.MaxTotalBytes, ExpectedAnchor: req.ExpectedAnchor,
		})
	})
}

func (f *TransferFacade) LocalFsOp(ctx context.Context, req LocalFsOpRequest) (LocalFsOpResult, error) {
	e := f.engine()
	return runOpStream(e, ctx, req.OperationStream, func(c context.Context) (LocalFsOpResult, error) {
		if e.isMCPSandboxRestricted() {
			return e.mcpTransfer.LocalFsOp(c, req)
		}
		return e.transfer.LocalFsOp(c, req)
	})
}

func (f *TransferFacade) OpenSFTPSession(ctx context.Context, req OpenSFTPSessionRequest) (*SFTPSession, error) {
	e := f.engine()
	return runOpStream(e, ctx, req.OperationStream, func(c context.Context) (res *SFTPSession, err error) {
		if e.isMCPSandboxRestricted() || !req.ExplicitCLI {
			return nil, domi18n.EF(ErrAuthorizationDenied, domi18n.KeyCommonNotSupported, domi18n.Str("feature", "open_sftp_session"))
		}
		kaInterval, err := engineutil.ResolveOptionalPosDuration(req.KeepAliveInterval, "KeepAliveInterval")
		if err != nil {
			return nil, err
		}
		resolved, err := e.resolveTargetInput(c, req.TargetInput)
		if err != nil {
			return nil, err
		}
		effPriv := engineutil.InheritTransferPrivilege(req.Privilege, resolved)
		if uErr := e.ensureTargetVaultsUnlockedInteractive(
			c,
			resolved,
			false,
			req.Approver,
			engineutil.ResolveTransferPrivilegeUnlockRef(resolved, effPriv),
			req.Privilege.PasswordRef,
		); uErr != nil {
			return nil, uErr
		}
		remCtx, remFinish, remErr := e.remember.BeginOp(c, assembly.RememberOpSpec{
			Resolved: resolved, CLIOptions: req.CLIOptions, ModeOverride: req.RememberMode,
			AllowNonInteractive: req.RememberAllowNonInteractive,
			Alias:               req.RememberAlias, Approver: req.Approver, Stream: req.OperationStream,
		})
		if remErr != nil {
			return nil, remErr
		}
		defer func() { remFinish(err == nil) }()
		lease, err := e.transfer.OpenSFTPSession(remCtx, uctrans.OpenSFTPSessionRequest{
			CallBase: uctrans.CallBase{
				Plan: resolved.Plan(), NodeID: resolved.NodeID(), Privilege: effPriv,
				Risk: req.Risk, Approver: req.Approver, OperationStream: req.OperationStream,
			},
			ExplicitCLI:       req.ExplicitCLI,
			KeepAliveInterval: kaInterval,
			KeepAliveCountMax: req.KeepAliveCountMax,
		})
		if err != nil {
			return nil, err
		}
		return e.wrapAndRegisterSFTPSession(resolved, effPriv, lease)
	})
}

func (e *Engine) wrapAndRegisterSFTPSession(resolved ResolvedTarget, priv TransferPrivilegeOptions, lease uctrans.SFTPSessionLease) (*SFTPSession, error) {
	rollback := func() { _ = e.transfer.CloseSFTPSession(context.Background(), lease.Handle()) }
	sess, err := sftpsess.New(e.sftpSessionDeps(), resolved, priv, lease)
	if err != nil {
		rollback()
		return nil, err
	}
	if err = registerChild(e, e.sftpSessions, sess, rollback); err != nil {
		return nil, err
	}
	return sess, nil
}

func (e *Engine) sftpSessionDeps() sftpsess.Deps {
	return sftpsess.Deps{
		Transfer:                 e.transfer,
		IsEngineClosed:           e.IsClosed,
		RunOp:                    func(opCtx context.Context, fn func(context.Context) error) error { return runOpErr(e, opCtx, fn) },
		NewOperationStream:       e.NewOperationStream,
		Exec:                     e.Session().Exec,
		ExecPrivileged:           e.Session().ExecPrivileged,
		InteractiveSSH:           e.Session().InteractiveSSH,
		LocalFsOp:                e.Transfer().LocalFsOp,
		RunLocalShellCommand:     e.Session().RunLocalShellCommand,
		RunInteractiveLocalShell: e.Session().RunInteractiveLocalShell,
		Unregister:               func(s *SFTPSession) { unregisterChild(e, e.sftpSessions, s) },
	}
}
