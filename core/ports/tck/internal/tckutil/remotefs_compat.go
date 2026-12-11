package tckutil

import (
	"context"
	"io"
	"strings"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
)

func VerifyRemoteFSWinSFTPContract(t *testing.T, ctx context.Context, rfs ports.RemoteFSPort, workDir pathalg.RemotePath) {
	t.Helper()
	RequireTrue(t, workDir.IsValid(), "win workDir 必须有效")
	for _, bad := range []string{
		`C:\Users\alice\bad.txt`,
		`/Device/HarddiskVolume1/bad.txt`,
		`/DosDevices/C:/bad.txt`,
		`/GLOBALROOT/Device/bad.txt`,
		`/Volume{1234}/bad.txt`,
		`C:relative.txt`,
		`/C:/tmp/file.txt:ads`,
		`file.txt:$DATA`,
	} {
		p, err := pathalg.ParseRemotePath(bad)
		RequireNoErr(t, err, "ParseRemotePath("+bad+")")
		_, sErr := rfs.Stat(ctx, p)
		RequireErrIs(t, sErr, ports.ErrInvalidArgument, "Win32 SFTP Stat("+bad+") 必须失败关闭")
	}
	RequireNoErr(t, rfs.MkdirAll(ctx, workDir, 0o755), "Win32 MkdirAll(workDir)")
	fPath, err := pathalg.ParseRemotePath(strings.TrimRight(workDir.String(), "/") + "/win-ok.txt")
	RequireNoErr(t, err, "ParseRemotePath(win-ok.txt)")
	ws, err := ports.NewRemoteWriteSpec(ports.RemoteWriteSpecInput{Perm: 0o644})
	RequireNoErr(t, err, "NewRemoteWriteSpec(win)")
	st, err := rfs.WriteFileAtomic(ctx, fPath, ws, strings.NewReader("win-ok"))
	RequireNoErr(t, err, "Win32 WriteFileAtomic")
	RequireTrue(t, st.IsValid() && st.Size() == 6, "Win32 WriteFileAtomic 返回大小不匹配")
	lim, err := ports.NewReadLimits(64)
	RequireNoErr(t, err, "NewReadLimits(win)")
	var got string
	RequireNoErr(t, rfs.WithReadFile(ctx, fPath, lim, func(r io.Reader, _ int64) error {
		b, rErr := io.ReadAll(r)
		got = string(b)
		return rErr
	}), "Win32 WithReadFile")
	RequireTrue(t, got == "win-ok", "Win32 读取内容不匹配")
	RequireNoErr(t, rfs.Close(), "Win32 RemoteFSPort.Close")
}

// Linux /sys/** Stat 伪报页对齐大小（4096B）：须延迟至实读流判定，实际 <= MaxBytes 放行，超限返回 ErrLimitExceeded。
func VerifyRemoteFSSysFSContract(t *testing.T, ctx context.Context, rfs ports.RemoteFSPort, sysFile pathalg.RemotePath) {
	t.Helper()
	RequireTrue(t, pathalg.IsLinuxSysFSPath(sysFile), "sysFile 必须位于 /sys/ 下")
	st, err := rfs.Stat(ctx, sysFile)
	RequireNoErr(t, err, "SysFS Stat")
	RequireTrue(t, pathalg.IsSysFSPageSize(st.Size()), "SysFS 测试文件 Stat 大小应为页对齐值")
	okLim, err := ports.NewReadLimits(64)
	RequireNoErr(t, err, "NewReadLimits(64)")
	var body []byte
	RequireNoErr(t, rfs.WithReadFile(ctx, sysFile, okLim, func(r io.Reader, _ int64) error {
		var rErr error
		body, rErr = io.ReadAll(r)
		return rErr
	}), "SysFS 延迟强限读取应放行短于上限的实际内容")
	RequireTrue(t, len(body) > 0 && int64(len(body)) <= okLim.MaxBytes(), "SysFS 读出字节应非空且不超限")
	tinyLim, err := ports.NewReadLimits(1)
	RequireNoErr(t, err, "NewReadLimits(1)")
	if len(body) > 1 {
		err = rfs.WithReadFile(ctx, sysFile, tinyLim, func(r io.Reader, _ int64) error {
			_, rErr := io.ReadAll(r)
			return rErr
		})
		RequireErrIs(t, err, ports.ErrLimitExceeded, "SysFS 实际内容超出上限时必须返回 ErrLimitExceeded")
	}
	RequireNoErr(t, rfs.Close(), "SysFS RemoteFSPort.Close")
}

func VerifyOpenPrivilegedRemoteFSContract(
	t *testing.T,
	ctx context.Context,
	rfsPort ports.PrivilegedRemoteFSPort,
	opener ports.SessionOpener,
	sftpReq, shellReq ports.PrivilegeStreamRequest,
	rootPath pathalg.RemotePath,
	requirePass bool,
	correctPass string,
) {
	t.Helper()
	var nilCtx context.Context
	var zeroReq ports.PrivilegeStreamRequest
	_, err := rfsPort.OpenPrivilegedRemoteFS(nilCtx, opener, sftpReq, nil)
	RequireErrIs(t, err, ports.ErrNilContext, "OpenPrivilegedRemoteFS(nil ctx)")
	_, err = rfsPort.OpenPrivilegedRemoteFS(ctx, nil, sftpReq, nil)
	RequireErr(t, err, "OpenPrivilegedRemoteFS(nil opener)")
	_, err = rfsPort.OpenPrivilegedRemoteFS(ctx, opener, zeroReq, nil)
	RequireErr(t, err, "OpenPrivilegedRemoteFS(zero req)")
	_, err = rfsPort.OpenPrivilegedRemoteFS(ctx, opener, shellReq, nil)
	RequireErrIs(t, err, ports.ErrInvalidArgument, "OpenPrivilegedRemoteFS(InteractiveShell rejected)")

	owned := OpenPrivilegedRemoteFSForTCK(t, ctx, rfsPort, opener, sftpReq, requirePass, correctPass)
	got, rErr := owned.RealPath(ctx, rootPath)
	RequireNoErr(t, rErr, "OwnedPrivilegedRemoteFS.RealPath(/)")
	RequireTrue(t, got.IsValid(), "OwnedPrivilegedRemoteFS.RealPath 须返回有效路径")
	RequireNoErr(t, owned.Close(), "OwnedPrivilegedRemoteFS.Close(1)")
	RequireNoErr(t, owned.Close(), "OwnedPrivilegedRemoteFS.Close(2, idempotent)")
	_, postErr := owned.RealPath(ctx, rootPath)
	RequireErrIs(t, postErr, ports.ErrClosed, "关闭后 OwnedPrivilegedRemoteFS.RealPath 须返回 ErrClosed")
}

func OpenPrivilegedRemoteFSForTCK(
	t *testing.T,
	ctx context.Context,
	rfsPort ports.PrivilegedRemoteFSPort,
	opener ports.SessionOpener,
	sftpReq ports.PrivilegeStreamRequest,
	requirePass bool,
	correctPass string,
) ports.RemoteFSPort {
	t.Helper()
	var owned ports.RemoteFSPort
	openWithPass := func(pass *secret.SecretBox) error {
		var oErr error
		owned, oErr = rfsPort.OpenPrivilegedRemoteFS(ctx, opener, sftpReq, pass)
		return oErr
	}
	if requirePass {
		if correctPass == "" {
			correctPass = TestSecretTokenA
		}
		RequireNoErr(t, secret.WithBytes([]byte(correctPass), openWithPass), "OpenPrivilegedRemoteFS(pass)")
	} else {
		RequireNoErr(t, openWithPass(nil), "OpenPrivilegedRemoteFS(passwordless)")
	}
	RequireTrue(t, owned != nil, "OpenPrivilegedRemoteFS 须返回非空 RemoteFSPort")
	return owned
}
