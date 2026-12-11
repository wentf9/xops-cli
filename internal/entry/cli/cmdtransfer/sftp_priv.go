package cmdtransfer

import (
	"context"
	"io/fs"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func (a sftpArgs) transferPriv() engine.TransferPrivilegeOptions {
	return clikit.ToTransferPrivilegeOptions(a.priv)
}

func newSFTPPathOpReq(rt *clikit.Runtime, parsed sftpArgs, target string, rp pathalg.RemotePath, perm algebraic.Option[fs.FileMode]) engine.RemotePathOpRequest {
	return engine.RemotePathOpRequest{
		RemoteCall: sftpRemoteCall(rt, target, parsed.cliOpts, parsed.remember),
		Privilege:  parsed.transferPriv(),
		Path:       rp,
		Perm:       perm,
	}
}

func newSFTPStatReq(rt *clikit.Runtime, parsed sftpArgs, target string, rp pathalg.RemotePath) engine.RemoteStatRequest {
	return engine.RemoteStatRequest{
		RemoteCall:     sftpRemoteCall(rt, target, parsed.cliOpts, parsed.remember),
		Privilege:      parsed.transferPriv(),
		Path:           rp,
		FollowSymlinks: parsed.followSymlinks,
	}
}

func newSFTPReadReq(rt *clikit.Runtime, parsed sftpArgs, target string, rp pathalg.RemotePath) engine.RemoteFileReadRequest {
	return engine.RemoteFileReadRequest{
		RemoteCall: sftpRemoteCall(rt, target, parsed.cliOpts, parsed.remember),
		Privilege:  parsed.transferPriv(),
		Path:       rp,
		MaxBytes:   parsed.maxBytes,
	}
}

func newSFTPWriteReq(rt *clikit.Runtime, parsed sftpArgs, target string, rp pathalg.RemotePath, content []byte, jsonOut bool) engine.RemoteFileWriteRequest {
	ov := resolveRuntimeOverwrite(rt, parsed.force, parsed.noClobber, false, jsonOut, parsed.cliOpts.BatchMode().OrElse(false))
	return engine.RemoteFileWriteRequest{
		RemoteCall:      sftpRemoteCall(rt, target, parsed.cliOpts, parsed.remember),
		Privilege:       parsed.transferPriv(),
		Path:            rp,
		Content:         content,
		Perm:            parsed.perm,
		NoClobber:       ov.NoClobber,
		OverwritePolicy: ov.Policy,
		CreateParents:   parsed.createParents,
	}
}

func newSFTPPatchReq(rt *clikit.Runtime, parsed sftpArgs, target string, rp pathalg.RemotePath, edit engine.TextEdit) engine.RemoteFilePatchRequest {
	return engine.RemoteFilePatchRequest{
		RemoteCall: sftpRemoteCall(rt, target, parsed.cliOpts, parsed.remember),
		Privilege:  parsed.transferPriv(),
		Path:       rp,
		Edits:      []engine.TextEdit{edit},
		MaxBytes:   parsed.maxBytes,
	}
}

func newSFTPRenameReq(rt *clikit.Runtime, parsed sftpArgs, target string, oldPath, newPath pathalg.RemotePath, jsonOut bool) engine.RemoteRenameRequest {
	ov := resolveRuntimeOverwrite(rt, parsed.force, parsed.noClobber, false, jsonOut, parsed.cliOpts.BatchMode().OrElse(false))
	return engine.RemoteRenameRequest{
		RemoteCall:      sftpRemoteCall(rt, target, parsed.cliOpts, parsed.remember),
		Privilege:       parsed.transferPriv(),
		OldPath:         oldPath,
		NewPath:         newPath,
		NoClobber:       ov.NoClobber,
		OverwritePolicy: ov.Policy,
	}
}

func newSFTPRecoverReq(rt *clikit.Runtime, parsed sftpArgs, target string, tid security.OperationID) engine.RecoverTransferRequest {
	return engine.RecoverTransferRequest{
		RemoteCall:        sftpRemoteCall(rt, target, parsed.cliOpts, parsed.remember),
		Privilege:         parsed.transferPriv(),
		TransferID:        tid,
		LocalRootForClean: parsed.localRoot,
		PruneSuperseded:   parsed.prune,
	}
}

func runSFTPGet(ctx context.Context, rt *clikit.Runtime, clients clikit.EngineClients, client scpTransferClient, parsed sftpArgs, jsonOut bool) int {
	if len(parsed.pos) != 2 && len(parsed.pos) != 3 {
		return rt.Fail(
			clikit.ExitUsage, jsonOut,
			i18n.EF(clikit.ErrUsage, i18n.KeyCLIArgCountAtLeast, i18n.Str("cmd", "sftp get"), i18n.Int("count", 2), i18n.Str("usage", "<target> <remote_src> [local_dest]")),
		)
	}
	localRaw := "."
	if len(parsed.pos) == 3 {
		localRaw = parsed.pos[2]
	}
	return runSCPDownload(ctx, rt, clients, client, sftpToSCPArgs(parsed), parsed.pos[0], parsed.pos[1], localRaw, jsonOut)
}

func runSFTPPut(ctx context.Context, rt *clikit.Runtime, clients clikit.EngineClients, client scpTransferClient, parsed sftpArgs, jsonOut bool) int {
	if len(parsed.pos) != 3 {
		return rt.Fail(
			clikit.ExitUsage, jsonOut,
			i18n.EF(clikit.ErrUsage, i18n.KeyCLIArgCountExact, i18n.Str("cmd", "sftp put"), i18n.Int("count", 3), i18n.Str("usage", "<target> <local_src> <remote_dest>")),
		)
	}
	return runSCPUpload(ctx, rt, clients, client, sftpToSCPArgs(parsed), parsed.pos[1], parsed.pos[0], parsed.pos[2], jsonOut)
}

func sftpToSCPArgs(parsed sftpArgs) scpArgs {
	var maxTotalBytes uint64
	if parsed.maxBytes > 0 {
		maxTotalBytes = uint64(parsed.maxBytes)
	}
	return scpArgs{
		common:         parsed.common,
		diag:           parsed.diag,
		cliOpts:        parsed.cliOpts,
		recursive:      parsed.recursive,
		preserve:       parsed.preserve,
		force:          parsed.force,
		expandIntoDir:  true,
		noClobber:      parsed.noClobber,
		resume:         parsed.resume,
		noProgress:     parsed.noProgress,
		symlinkPolicy:  parsed.symlinkPolicy,
		localRoot:      parsed.localRoot,
		perm:           parsed.perm,
		chunkSize:      parsed.chunkSize,
		concurrency:    parsed.concurrency,
		maxFiles:       parsed.maxFiles,
		maxTotalBytes:  maxTotalBytes,
		expectedDigest: parsed.expectedDigest,
		priv:           parsed.priv,
		remember:       parsed.remember,
	}
}
