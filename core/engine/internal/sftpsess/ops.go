package sftpsess

import (
	"context"
	"io/fs"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine/internal/engineutil"
	ucsess "github.com/wentf9/xops-cli/core/internal/usecase/session"
	uctrans "github.com/wentf9/xops-cli/core/internal/usecase/transfer"
	"github.com/wentf9/xops-cli/core/ports"
)

func runPathRead[T any](
	s *Session,
	ctx context.Context,
	path pathalg.RemotePath,
	fn func(*uctrans.Service, context.Context, uctrans.RemotePathRequest) (T, error),
) (T, error) {
	return runSessionTrans(s, ctx, engineutil.CallOptions{}, func(c context.Context, b uctrans.CallBase) (T, error) {
		return fn(s.deps.Transfer, c, uctrans.RemotePathRequest{CallBase: b, Path: path})
	})
}

func runPathMut(
	s *Session,
	ctx context.Context,
	path pathalg.RemotePath,
	fn func(*uctrans.Service, context.Context, uctrans.RemotePathRequest) error,
) error {
	return runSessionTransErr(s, ctx, engineutil.CallOptions{}, func(c context.Context, b uctrans.CallBase) error {
		return fn(s.deps.Transfer, c, uctrans.RemotePathRequest{CallBase: b, Path: path})
	})
}

func (s *Session) RealPath(ctx context.Context, path pathalg.RemotePath) (pathalg.RemotePath, error) {
	return runPathRead(s, ctx, path, (*uctrans.Service).RealPath)
}

func (s *Session) Stat(ctx context.Context, path pathalg.RemotePath, followSymlinks bool) (ports.RemoteFileStat, error) {
	return runSessionTrans(s, ctx, engineutil.CallOptions{}, func(c context.Context, b uctrans.CallBase) (ports.RemoteFileStat, error) {
		return s.deps.Transfer.Stat(c, uctrans.StatRequest{CallBase: b, Path: path, FollowSymlinks: followSymlinks})
	})
}

func (s *Session) StatVFS(ctx context.Context, path pathalg.RemotePath) (ports.RemoteStatVFS, error) {
	return runPathRead(s, ctx, path, (*uctrans.Service).StatVFS)
}

func (s *Session) ListDir(ctx context.Context, path pathalg.RemotePath) (uctrans.ListDirResult, error) {
	return runPathRead(s, ctx, path, (*uctrans.Service).ListDir)
}

func (s *Session) ReadLink(ctx context.Context, path pathalg.RemotePath) (string, error) {
	return runPathRead(s, ctx, path, (*uctrans.Service).ReadLink)
}

func (s *Session) ReadFile(ctx context.Context, path pathalg.RemotePath, maxBytes int64) (uctrans.ReadFileResult, error) {
	return runSessionTrans(s, ctx, engineutil.CallOptions{}, func(c context.Context, b uctrans.CallBase) (uctrans.ReadFileResult, error) {
		return s.deps.Transfer.ReadFile(c, uctrans.ReadFileRequest{CallBase: b, Path: path, MaxBytes: maxBytes})
	})
}

func (s *Session) WriteFile(ctx context.Context, req WriteFileRequest) (uctrans.WriteFileResult, error) {
	return runSessionTrans(s, ctx, req.CallOptions, func(c context.Context, b uctrans.CallBase) (uctrans.WriteFileResult, error) {
		return s.deps.Transfer.WriteFile(c, uctrans.WriteFileRequest{
			CallBase: b, Path: req.Path, Content: req.Content, Perm: req.Perm,
			NoClobber: req.NoClobber, CreateParents: req.CreateParents,
			OverwritePolicy: req.OverwritePolicy, OverwritePrompt: req.OverwritePrompt,
			ExpectedAnchor: req.ExpectedAnchor,
		})
	})
}

func (s *Session) MkdirAll(ctx context.Context, path pathalg.RemotePath, perm algebraic.Option[fs.FileMode]) error {
	return runSessionTransErr(s, ctx, engineutil.CallOptions{}, func(c context.Context, b uctrans.CallBase) error {
		return s.deps.Transfer.MkdirAll(c, uctrans.MkdirAllRequest{CallBase: b, Path: path, Perm: perm})
	})
}

func (s *Session) Remove(ctx context.Context, path pathalg.RemotePath) error {
	return runPathMut(s, ctx, path, (*uctrans.Service).Remove)
}

func (s *Session) RemoveDir(ctx context.Context, path pathalg.RemotePath) error {
	return runPathMut(s, ctx, path, (*uctrans.Service).RemoveDir)
}

func (s *Session) RemoveTree(ctx context.Context, req RemoveTreeRequest) (uctrans.RemoveTreeResult, error) {
	return runSessionTrans(s, ctx, req.CallOptions, func(c context.Context, b uctrans.CallBase) (uctrans.RemoveTreeResult, error) {
		return s.deps.Transfer.RemoveTree(c, uctrans.RemoveTreeRequest{CallBase: b, Path: req.Path, MaxEntries: req.MaxEntries})
	})
}

func (s *Session) Rename(ctx context.Context, oldPath, newPath pathalg.RemotePath, noClobber bool) error {
	return runSessionTransErr(s, ctx, engineutil.CallOptions{}, func(c context.Context, b uctrans.CallBase) error {
		return s.deps.Transfer.RenameFile(c, uctrans.RenameFileRequest{CallBase: b, OldPath: oldPath, NewPath: newPath, NoClobber: noClobber})
	})
}

func (s *Session) RenameWithOptions(
	ctx context.Context,
	oldPath, newPath pathalg.RemotePath,
	noClobber bool,
	overwritePolicy uctrans.OverwritePolicy,
	overwritePrompt uctrans.OverwritePromptFunc,
) (uctrans.RenameFileResult, error) {
	return runSessionTrans(s, ctx, engineutil.CallOptions{}, func(c context.Context, b uctrans.CallBase) (uctrans.RenameFileResult, error) {
		return s.deps.Transfer.RenameFileWithResult(c, uctrans.RenameFileRequest{
			CallBase: b, OldPath: oldPath, NewPath: newPath, NoClobber: noClobber,
			OverwritePolicy: overwritePolicy, OverwritePrompt: overwritePrompt,
		})
	})
}

func (s *Session) CopyFile(ctx context.Context, req CopyFileRequest) (uctrans.CopyRemoteFileResult, error) {
	return runSessionTrans(s, ctx, req.CallOptions, func(c context.Context, b uctrans.CallBase) (uctrans.CopyRemoteFileResult, error) {
		return s.deps.Transfer.CopyRemoteFile(c, uctrans.CopyRemoteFileRequest{
			CallBase: b, SrcPath: req.SrcPath, DstPath: req.DstPath, NoClobber: req.NoClobber,
			OverwritePolicy: req.OverwritePolicy, OverwritePrompt: req.OverwritePrompt,
			PreserveMode: req.PreserveMode, PreserveTimes: req.PreserveTimes,
			ChunkSize: req.ChunkSize, ExpectedAnchor: req.ExpectedAnchor,
		})
	})
}

func (s *Session) CopyTree(ctx context.Context, req CopyTreeRequest) (uctrans.CopyRemoteTreeResult, error) {
	return runSessionTrans(s, ctx, req.CallOptions, func(c context.Context, b uctrans.CallBase) (uctrans.CopyRemoteTreeResult, error) {
		return s.deps.Transfer.CopyTree(c, uctrans.CopyRemoteTreeRequest{
			CallBase: b, SrcPath: req.SrcPath, DstPath: req.DstPath, ExpandIntoDir: req.ExpandIntoDir,
			NoClobber: req.NoClobber, OverwritePolicy: req.OverwritePolicy, OverwritePrompt: req.OverwritePrompt,
			PreserveMode: req.PreserveMode, PreserveTimes: req.PreserveTimes,
			SymlinkPolicy: req.SymlinkPolicy, ChunkSize: req.ChunkSize, MaxFiles: req.MaxFiles,
			MaxTotalBytes: req.MaxTotalBytes, ExpectedAnchor: req.ExpectedAnchor,
		})
	})
}

func (s *Session) Chmod(ctx context.Context, path pathalg.RemotePath, perm fs.FileMode) error {
	return runSessionTransErr(s, ctx, engineutil.CallOptions{}, func(c context.Context, b uctrans.CallBase) error {
		return s.deps.Transfer.Chmod(c, uctrans.ChmodRequest{CallBase: b, Path: path, Perm: perm})
	})
}

func (s *Session) Chtimes(ctx context.Context, path pathalg.RemotePath, atime, mtime time.Time) error {
	return runSessionTransErr(s, ctx, engineutil.CallOptions{}, func(c context.Context, b uctrans.CallBase) error {
		return s.deps.Transfer.Chtimes(c, uctrans.ChtimesRequest{CallBase: b, Path: path, Atime: atime, Mtime: mtime})
	})
}

func (s *Session) Upload(ctx context.Context, req UploadRequest) (uctrans.SCPUploadResult, error) {
	return runSessionTrans(s, ctx, req.CallOptions, func(c context.Context, b uctrans.CallBase) (uctrans.SCPUploadResult, error) {
		return s.deps.Transfer.SCPUpload(c, uctrans.SCPUploadRequest{
			CallBase: b, Source: req.Source, RemoteDest: req.RemoteDest, Recursive: req.Recursive,
			ExpandIntoDir: req.ExpandIntoDir, NoClobber: req.NoClobber, OverwritePolicy: req.OverwritePolicy,
			OverwritePrompt: req.OverwritePrompt, Resume: req.Resume,
			PreserveMode: req.PreserveMode, PreserveTimes: req.PreserveTimes, SymlinkPolicy: req.SymlinkPolicy,
			Perm: req.Perm, ModTime: req.ModTime, ChunkSize: req.ChunkSize, Concurrency: req.Concurrency,
			MaxFiles: req.MaxFiles, MaxTotalBytes: req.MaxTotalBytes, ExpectedDigest: req.ExpectedDigest,
		})
	})
}

func (s *Session) Download(ctx context.Context, req DownloadRequest) (uctrans.SCPDownloadResult, error) {
	return runSessionTrans(s, ctx, req.CallOptions, func(c context.Context, b uctrans.CallBase) (uctrans.SCPDownloadResult, error) {
		return s.deps.Transfer.SCPDownload(c, uctrans.SCPDownloadRequest{
			CallBase: b, RemoteSource: req.RemoteSource, LocalRoot: req.LocalRoot, LocalDest: req.LocalDest,
			Recursive: req.Recursive, NoClobber: req.NoClobber, OverwritePolicy: req.OverwritePolicy,
			OverwritePrompt: req.OverwritePrompt, Resume: req.Resume, PreserveTimes: req.PreserveTimes,
			SymlinkPolicy: req.SymlinkPolicy, ChunkSize: req.ChunkSize, Concurrency: req.Concurrency,
			MaxFiles: req.MaxFiles, MaxTotalBytes: req.MaxTotalBytes, ExpectedDigest: req.ExpectedDigest,
		})
	})
}

func (s *Session) Exec(ctx context.Context, req ExecRequest) (execution.ExecutionOutcome, error) {
	if err := s.checkOpenCtx(ctx); err != nil {
		engineutil.CloseStreamIfNonNil(req.OperationStream)
		return engineutil.NotStartedOutcome(execution.StartPhaseValidate, "session_unavailable", err), err
	}
	if !s.privilege.IsActive() {
		return s.deps.Exec(ctx, engineutil.ExecRequest{
			Target: s.target, Command: req.Command, CommandPlan: req.CommandPlan, CommandIntent: req.CommandIntent,
			WorkDir: req.WorkDir, CommandArgs: req.CommandArgs, CommandTimeout: req.CommandTimeout,
			ExecutionOverride: req.ExecutionOverride, Stdin: req.Stdin, Stdout: req.Stdout, Stderr: req.Stderr,
			RequestTTY: req.RequestTTY, Term: req.Term, EscapeChar: req.EscapeChar, EscapeHelpText: req.EscapeHelpText,
			Risk: req.Risk, Approver: req.Approver, OperationStream: req.OperationStream,
		})
	}
	cmdPlan, cmdIntent, err := engineutil.CompileExecCommandOrIntent(req.CommandPlan, req.CommandIntent, req.Command, req.CommandArgs, req.CommandTimeout)
	if err != nil {
		engineutil.CloseStreamIfNonNil(req.OperationStream)
		return engineutil.NotStartedOutcome(execution.StartPhaseValidate, "invalid_command", err), err
	}
	var cmdPlanOpt algebraic.Option[execution.CommandPlan]
	if cmdPlan.IsValid() {
		cmdPlanOpt = algebraic.Some(cmdPlan)
	}
	return s.deps.ExecPrivileged(ctx, engineutil.PrivilegeExecRequest{
		RemoteCall: engineutil.RemoteCall{
			TargetInput: engineutil.TargetInput{Target: s.target},
			CallOptions: req.CallOptions,
		},
		Policy: s.privilege.Policy, Command: cmdPlanOpt, CommandIntent: cmdIntent, WorkDir: req.WorkDir,
		TargetUser: s.privilege.TargetUser, Timeout: s.privilege.Timeout, ExecutionOverride: req.ExecutionOverride,
		PasswordRef: s.privilege.PasswordRef, PromptMode: s.privilege.PromptMode,
		Stdin: req.Stdin, Stdout: req.Stdout, Stderr: req.Stderr,
		RequestTTY: req.RequestTTY, Term: req.Term, EscapeChar: req.EscapeChar, EscapeHelpText: req.EscapeHelpText,
	})
}

func (s *Session) OpenShell(ctx context.Context, req OpenShellRequest) (execution.ExecutionOutcome, error) {
	if err := s.checkOpenCtx(ctx); err != nil {
		engineutil.CloseStreamIfNonNil(req.OperationStream)
		return engineutil.NotStartedOutcome(execution.StartPhaseValidate, "session_unavailable", err), err
	}
	sshReq := engineutil.InteractiveSSHRequest{
		Target: s.target, Stdin: req.Stdin, Stdout: req.Stdout, Stderr: req.Stderr,
		RequestTTY: req.RequestTTY, Term: req.Term, EscapeChar: req.EscapeChar, EscapeHelpText: req.EscapeHelpText,
		Risk: req.Risk, Approver: req.Approver, OperationStream: req.OperationStream,
	}
	if s.privilege.IsActive() {
		sshReq.PrivilegePolicy = s.privilege.Policy
		sshReq.PrivilegeTargetUser = s.privilege.TargetUser
		sshReq.PasswordRef = s.privilege.PasswordRef
		sshReq.PromptMode = s.privilege.PromptMode
		sshReq.PrivilegeTimeout = s.privilege.Timeout
	}
	return s.deps.InteractiveSSH(ctx, sshReq)
}

func (s *Session) LocalFsOp(ctx context.Context, req uctrans.LocalFsOpRequest) (uctrans.LocalFsOpResult, error) {
	if err := s.checkOpenCtx(ctx); err != nil {
		engineutil.CloseStreamIfNonNil(req.OperationStream)
		return uctrans.LocalFsOpResult{}, err
	}
	return s.deps.LocalFsOp(ctx, req)
}

func (s *Session) RunLocalShellCommand(ctx context.Context, req ucsess.InteractiveLocalShellCommandRequest) (execution.ExitStatus, error) {
	if err := s.checkOpenCtx(ctx); err != nil {
		engineutil.CloseStreamIfNonNil(req.OperationStream)
		return nil, err
	}
	if req.NodeID == "" {
		req.NodeID = s.target.NodeID()
	}
	return s.deps.RunLocalShellCommand(ctx, req)
}

func (s *Session) RunInteractiveLocalShell(ctx context.Context, req ucsess.InteractiveLocalShellRequest) (execution.ExitStatus, error) {
	if err := s.checkOpenCtx(ctx); err != nil {
		engineutil.CloseStreamIfNonNil(req.OperationStream)
		return nil, err
	}
	if req.NodeID == "" {
		req.NodeID = s.target.NodeID()
	}
	return s.deps.RunInteractiveLocalShell(ctx, req)
}
