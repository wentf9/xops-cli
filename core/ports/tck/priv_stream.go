package tck

import (
	"context"
	"errors"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck/internal/tckutil"
)

type PrivilegedStreamFixture struct {
	NewStreamPort   func(t *testing.T) (ports.PrivilegedStreamPort, ports.SessionOpener)
	NewRemoteFSPort func(t *testing.T) (ports.PrivilegedRemoteFSPort, ports.SessionOpener)
	CorrectPassword string
	WrongPassword   string
	RequirePassword bool
}

func RunPrivilegedStreamSuite(t *testing.T, fx PrivilegedStreamFixture) {
	t.Helper()
	requireTrue(t, fx.NewStreamPort != nil, "PrivilegedStreamFixture.NewStreamPort 不能为 nil")
	t.Run("StreamValidationAuthAndRevocation", func(t *testing.T) {
		defer VerifyNoLeaks(t)
		verifyPrivilegedStreamContract(t, fx)
	})
	if fx.NewRemoteFSPort != nil {
		t.Run("PrivilegedRemoteFSValidationAndRevocation", func(t *testing.T) {
			defer VerifyNoLeaks(t)
			verifyPrivilegedRemoteFSContract(t, fx)
		})
	}
}

func verifyPrivilegedStreamContract(t *testing.T, fx PrivilegedStreamFixture) {
	t.Helper()
	ctx := context.Background()
	port, opener := fx.NewStreamPort(t)
	ptySize, err := ports.NewTerminalSize(80, 24)
	requireNoErr(t, err, "NewTerminalSize")
	ptyReq, err := ports.NewPTYRequest("xterm-256color", ptySize)
	requireNoErr(t, err, "NewPTYRequest")
	shellReq, err := ports.NewPrivilegeStreamRequest(ports.PrivilegeStreamRequestSpec{
		Method: ports.PrivilegeMethodSudo,
		Mode:   ports.PrivilegeStreamModeInteractiveShell,
	})
	requireNoErr(t, err, "NewPrivilegeStreamRequest(shell)")
	streams := ports.ExecStreams{PTY: algebraic.Some(ptyReq)}

	var nilCtx context.Context
	var zeroReq ports.PrivilegeStreamRequest
	var zeroBox secret.SecretBox
	noop := func(context.Context, ports.PrivilegedStreamHandle) error { return nil }
	_, err = port.WithPrivilegedStream(nilCtx, opener, shellReq, nil, streams, noop)
	requireErrIs(t, err, ports.ErrNilContext, "WithPrivilegedStream(nil ctx)")
	_, err = port.WithPrivilegedStream(ctx, nil, shellReq, nil, streams, noop)
	requireErr(t, err, "WithPrivilegedStream(nil opener)")
	_, err = port.WithPrivilegedStream(ctx, opener, zeroReq, nil, streams, noop)
	requireErr(t, err, "WithPrivilegedStream(zero req)")
	_, err = port.WithPrivilegedStream(ctx, opener, shellReq, &zeroBox, streams, noop)
	requireErr(t, err, "WithPrivilegedStream(zero box)")
	_, err = port.WithPrivilegedStream(ctx, opener, shellReq, nil, streams, nil)
	requireErrIs(t, err, ports.ErrNilCallback, "WithPrivilegedStream(nil fn)")

	runWithPass := func(fn func(context.Context, ports.PrivilegedStreamHandle) error) error {
		if !fx.RequirePassword {
			out, rErr := port.WithPrivilegedStream(ctx, opener, shellReq, nil, streams, fn)
			if rErr == nil {
				requireTrue(t, out != nil && out.IsValid(), "WithPrivilegedStream 须返回有效 ExecutionOutcome")
			}
			return rErr
		}
		_, nErr := port.WithPrivilegedStream(ctx, opener, shellReq, nil, streams, noop)
		requireErrIs(t, nErr, ports.ErrAuthFailed, "需要口令时传 nil 须返回 ErrAuthFailed")
		if fx.WrongPassword != "" {
			requireNoErr(t, secret.WithBytes([]byte(fx.WrongPassword), func(bad *secret.SecretBox) error {
				_, wErr := port.WithPrivilegedStream(ctx, opener, shellReq, bad, streams, noop)
				requireErrIs(t, wErr, ports.ErrAuthFailed, "错误提权口令须返回 ErrAuthFailed")
				return nil
			}), "wrong pass")
		}
		passStr := fx.CorrectPassword
		if passStr == "" {
			passStr = TestSecretTokenA
		}
		return secret.WithBytes([]byte(passStr), func(good *secret.SecretBox) error {
			out, rErr := port.WithPrivilegedStream(ctx, opener, shellReq, good, streams, fn)
			if rErr == nil {
				requireTrue(t, out != nil && out.IsValid(), "WithPrivilegedStream 须返回有效 ExecutionOutcome")
			}
			return rErr
		})
	}

	var captured ports.PrivilegedStreamHandle
	requireNoErr(t, runWithPass(func(cbCtx context.Context, stream ports.PrivilegedStreamHandle) error {
		captured = stream
		requireTrue(t, stream != nil && stream.Stdin() != nil && stream.Stdout() != nil, "回调流句柄与 Stdin/Stdout 不得为 nil")
		requireNoErr(t, stream.ResizePTY(cbCtx, ptySize), "ResizePTY")
		requireNoErr(t, stream.Signal(cbCtx, "TERM"), "Signal")
		return nil
	}), "WithPrivilegedStream(happy)")
	requireTrue(t, captured != nil, "回调应执行")
	assertPrivilegedStreamRevoked(t, ctx, captured, ptySize)

	sentinel := errors.New("tck stream callback sentinel")
	requireErrIs(t, runWithPass(func(context.Context, ports.PrivilegedStreamHandle) error { return sentinel }), sentinel, "回调错误须原样透传")

	verifyPrivilegedCommandStreamContract(t, ctx, fx, port, opener, ptySize, streams)
	verifyOpenPrivilegedStreamContract(t, ctx, fx, port, opener, shellReq, ptySize, streams)
}

func verifyOpenPrivilegedStreamContract(
	t *testing.T,
	ctx context.Context,
	fx PrivilegedStreamFixture,
	port ports.PrivilegedStreamPort,
	opener ports.SessionOpener,
	shellReq ports.PrivilegeStreamRequest,
	ptySize ports.TerminalSize,
	streams ports.ExecStreams,
) {
	t.Helper()
	var nilCtx context.Context
	var zeroReq ports.PrivilegeStreamRequest
	var zeroBox secret.SecretBox
	_, err := port.OpenPrivilegedStream(nilCtx, opener, shellReq, nil, streams)
	requireErrIs(t, err, ports.ErrNilContext, "OpenPrivilegedStream(nil ctx)")
	_, err = port.OpenPrivilegedStream(ctx, nil, shellReq, nil, streams)
	requireErr(t, err, "OpenPrivilegedStream(nil opener)")
	_, err = port.OpenPrivilegedStream(ctx, opener, zeroReq, nil, streams)
	requireErr(t, err, "OpenPrivilegedStream(zero req)")
	_, err = port.OpenPrivilegedStream(ctx, opener, shellReq, &zeroBox, streams)
	requireErr(t, err, "OpenPrivilegedStream(zero box)")

	var owned ports.OwnedPrivilegedStream
	openWithPass := func(pass *secret.SecretBox) error {
		var oErr error
		owned, oErr = port.OpenPrivilegedStream(ctx, opener, shellReq, pass, streams)
		return oErr
	}
	if fx.RequirePassword {
		passStr := fx.CorrectPassword
		if passStr == "" {
			passStr = TestSecretTokenA
		}
		requireNoErr(t, secret.WithBytes([]byte(passStr), openWithPass), "OpenPrivilegedStream(pass)")
	} else {
		requireNoErr(t, openWithPass(nil), "OpenPrivilegedStream(passwordless)")
	}
	requireTrue(t, owned != nil && owned.Stdin() != nil && owned.Stdout() != nil, "OpenPrivilegedStream 须返回有效自托管流")
	requireNoErr(t, owned.ResizePTY(ctx, ptySize), "OwnedPrivilegedStream.ResizePTY")
	requireNoErr(t, owned.Close(), "OwnedPrivilegedStream.Close(1)")
	requireNoErr(t, owned.Close(), "OwnedPrivilegedStream.Close(2, idempotent)")
	assertPrivilegedStreamRevoked(t, ctx, owned, ptySize)
}

func verifyPrivilegedCommandStreamContract(
	t *testing.T,
	ctx context.Context,
	fx PrivilegedStreamFixture,
	port ports.PrivilegedStreamPort,
	opener ports.SessionOpener,
	ptySize ports.TerminalSize,
	streams ports.ExecStreams,
) {
	t.Helper()
	cmdPlan, err := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind:    execution.PlanKindCommand,
		Profile: execution.DefaultServerLaunchProfile(),
		Command: "id",
	})
	requireNoErr(t, err, "NewCommandPlan(command stream)")
	cmdReq, err := ports.NewPrivilegeStreamRequest(ports.PrivilegeStreamRequestSpec{
		Method:  ports.PrivilegeMethodSudo,
		Mode:    ports.PrivilegeStreamModeCommand,
		Command: algebraic.Some(cmdPlan),
	})
	requireNoErr(t, err, "NewPrivilegeStreamRequest(command)")

	noop := func(context.Context, ports.PrivilegedStreamHandle) error { return nil }
	_, err = port.WithPrivilegedStream(ctx, opener, cmdReq, nil, ports.ExecStreams{}, noop)
	requireErrIs(t, err, ports.ErrInvalidArgument, "Command 模式缺少 PTY 须返回 ErrInvalidArgument")

	var captured ports.PrivilegedStreamHandle
	invoke := func(pass *secret.SecretBox) error {
		out, rErr := port.WithPrivilegedStream(ctx, opener, cmdReq, pass, streams, func(cbCtx context.Context, stream ports.PrivilegedStreamHandle) error {
			captured = stream
			requireTrue(t, stream != nil && stream.Stdin() != nil && stream.Stdout() != nil, "Command 流句柄与 Stdin/Stdout 不得为 nil")
			requireNoErr(t, stream.ResizePTY(cbCtx, ptySize), "Command ResizePTY")
			requireNoErr(t, stream.Signal(cbCtx, "TERM"), "Command Signal")
			return nil
		})
		if rErr == nil {
			requireTrue(t, out != nil && out.IsValid(), "Command WithPrivilegedStream 须返回有效 ExecutionOutcome")
		}
		return rErr
	}
	if fx.RequirePassword {
		passStr := fx.CorrectPassword
		if passStr == "" {
			passStr = TestSecretTokenA
		}
		requireNoErr(t, secret.WithBytes([]byte(passStr), invoke), "WithPrivilegedStream(command with pass)")
	} else {
		requireNoErr(t, invoke(nil), "WithPrivilegedStream(command passwordless)")
	}
	requireTrue(t, captured != nil, "Command 模式回调应执行")
	assertPrivilegedStreamRevoked(t, ctx, captured, ptySize)
}

func assertPrivilegedStreamRevoked(t *testing.T, ctx context.Context, captured ports.PrivilegedStreamHandle, ptySize ports.TerminalSize) {
	t.Helper()
	requireErrIs(t, captured.ResizePTY(ctx, ptySize), ports.ErrHandleExpired, "退出回调后 ResizePTY 须返回 ErrHandleExpired")
	requireErrIs(t, captured.Signal(ctx, "TERM"), ports.ErrHandleExpired, "退出回调后 Signal 须返回 ErrHandleExpired")
	_, waitErr := captured.Wait(ctx)
	requireErrIs(t, waitErr, ports.ErrHandleExpired, "退出回调后 Wait 须返回 ErrHandleExpired")
	_, wErr := captured.Stdin().Write([]byte("x"))
	requireErrIs(t, wErr, ports.ErrHandleExpired, "退出回调后 Stdin.Write 须返回 ErrHandleExpired")
	requireErrIs(t, captured.Stdin().Close(), ports.ErrHandleExpired, "退出回调后 Stdin.Close 须返回 ErrHandleExpired")
	var rdBuf [8]byte
	_, outErr := captured.Stdout().Read(rdBuf[:])
	requireErrIs(t, outErr, ports.ErrHandleExpired, "退出回调后 Stdout.Read 须返回 ErrHandleExpired")
	if stderr := captured.Stderr(); stderr != nil {
		_, errRdErr := stderr.Read(rdBuf[:])
		requireErrIs(t, errRdErr, ports.ErrHandleExpired, "退出回调后 Stderr.Read 须返回 ErrHandleExpired")
	}
}

func verifyPrivilegedRemoteFSContract(t *testing.T, fx PrivilegedStreamFixture) {
	t.Helper()
	ctx := context.Background()
	rfsPort, opener := fx.NewRemoteFSPort(t)
	sftpReq, err := ports.NewPrivilegeStreamRequest(ports.PrivilegeStreamRequestSpec{
		Method: ports.PrivilegeMethodSudo,
		Mode:   ports.PrivilegeStreamModeSFTPServer,
	})
	requireNoErr(t, err, "NewPrivilegeStreamRequest(sftp)")
	shellReq, err := ports.NewPrivilegeStreamRequest(ports.PrivilegeStreamRequestSpec{
		Method: ports.PrivilegeMethodSudo,
		Mode:   ports.PrivilegeStreamModeInteractiveShell,
	})
	requireNoErr(t, err, "NewPrivilegeStreamRequest(shell)")
	cmdPlan, err := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind:    execution.PlanKindCommand,
		Profile: execution.DefaultServerLaunchProfile(),
		Command: "id",
	})
	requireNoErr(t, err, "NewCommandPlan(command)")
	cmdReq, err := ports.NewPrivilegeStreamRequest(ports.PrivilegeStreamRequestSpec{
		Method:  ports.PrivilegeMethodSudo,
		Mode:    ports.PrivilegeStreamModeCommand,
		Command: algebraic.Some(cmdPlan),
	})
	requireNoErr(t, err, "NewPrivilegeStreamRequest(command)")
	rootPath, err := pathalg.ParseRemotePath("/")
	requireNoErr(t, err, "ParseRemotePath(/)")

	var nilCtx context.Context
	var zeroReq ports.PrivilegeStreamRequest
	noop := func(context.Context, ports.RemoteFSPort) error { return nil }
	requireErrIs(t, rfsPort.WithPrivilegedRemoteFS(nilCtx, opener, sftpReq, nil, noop), ports.ErrNilContext, "nil ctx")
	requireErr(t, rfsPort.WithPrivilegedRemoteFS(ctx, nil, sftpReq, nil, noop), "nil opener")
	requireErr(t, rfsPort.WithPrivilegedRemoteFS(ctx, opener, zeroReq, nil, noop), "zero req")
	requireErrIs(t, rfsPort.WithPrivilegedRemoteFS(ctx, opener, shellReq, nil, noop), ports.ErrInvalidArgument, "InteractiveShell mode rejected")
	requireErrIs(t, rfsPort.WithPrivilegedRemoteFS(ctx, opener, cmdReq, nil, noop), ports.ErrInvalidArgument, "Command mode rejected")
	requireErrIs(t, rfsPort.WithPrivilegedRemoteFS(ctx, opener, sftpReq, nil, nil), ports.ErrNilCallback, "nil fn")

	var captured ports.RemoteFSPort
	invoke := func(pass *secret.SecretBox) error {
		return rfsPort.WithPrivilegedRemoteFS(ctx, opener, sftpReq, pass, func(cbCtx context.Context, rfs ports.RemoteFSPort) error {
			captured = rfs
			got, rErr := rfs.RealPath(cbCtx, rootPath)
			requireNoErr(t, rErr, "RealPath(/)")
			requireTrue(t, got.IsValid(), "RealPath 须返回有效路径")
			return nil
		})
	}
	if fx.RequirePassword {
		requireErrIs(t, rfsPort.WithPrivilegedRemoteFS(ctx, opener, sftpReq, nil, noop), ports.ErrAuthFailed, "SFTP 提权需要口令时传 nil 须返回 ErrAuthFailed")
		if fx.WrongPassword != "" {
			requireNoErr(t, secret.WithBytes([]byte(fx.WrongPassword), func(bad *secret.SecretBox) error {
				requireErrIs(t, rfsPort.WithPrivilegedRemoteFS(ctx, opener, sftpReq, bad, noop), ports.ErrAuthFailed, "SFTP 提权错误口令须返回 ErrAuthFailed")
				return nil
			}), "wrong pass sftp")
		}
		passStr := fx.CorrectPassword
		if passStr == "" {
			passStr = TestSecretTokenA
		}
		requireNoErr(t, secret.WithBytes([]byte(passStr), invoke), "WithPrivilegedRemoteFS(pass)")
	} else {
		requireNoErr(t, invoke(nil), "WithPrivilegedRemoteFS(passwordless)")
	}
	requireTrue(t, captured != nil, "回调应执行")
	_, expErr := captured.RealPath(ctx, rootPath)
	requireErrIs(t, expErr, ports.ErrHandleExpired, "退出回调后 RemoteFSPort 须返回 ErrHandleExpired")
	requireErrIs(t, captured.Close(), ports.ErrHandleExpired, "退出回调后 RemoteFSPort.Close 须返回 ErrHandleExpired")
	tckutil.VerifyOpenPrivilegedRemoteFSContract(t, ctx, rfsPort, opener, sftpReq, shellReq, rootPath, fx.RequirePassword, fx.CorrectPassword)
	t.Run("FullRemoteFSSuite", func(t *testing.T) {
		RunRemoteFSSuite(t, RemoteFSFixture{
			NewRemoteFS: func(st *testing.T) (ports.RemoteFSPort, pathalg.RemotePath) {
				p, op := fx.NewRemoteFSPort(st)
				workDir, err := pathalg.ParseRemotePath("/tmp/tck-priv")
				requireNoErr(st, err, "ParseRemotePath(/tmp/tck-priv)")
				return tckutil.OpenPrivilegedRemoteFSForTCK(st, context.Background(), p, op, sftpReq, fx.RequirePassword, fx.CorrectPassword), workDir
			},
		})
	})
}
