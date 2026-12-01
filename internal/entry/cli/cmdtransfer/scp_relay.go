package cmdtransfer

import (
	"context"
	"fmt"
	"io"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type scpRelayView struct {
	OK               bool                              `json:"ok"`
	Direction        string                            `json:"direction"`
	SrcTarget        string                            `json:"src_target"`
	SrcPath          pathalg.RemotePath                `json:"src_path"`
	DstTarget        string                            `json:"dst_target"`
	DstPath          pathalg.RemotePath                `json:"dst_path"`
	FilesTransferred int                               `json:"files_transferred"`
	DirsCreated      int                               `json:"dirs_created"`
	BytesTransferred int64                             `json:"bytes_transferred"`
	Digest           algebraic.Option[security.Digest] `json:"digest,omitzero"`
	ModTimePreserved bool                              `json:"mod_time_preserved,omitzero"`
}

func runSCPRelay(
	ctx context.Context,
	rt *clikit.Runtime,
	runner clikit.SessionRunner,
	parsed scpArgs,
	srcHost, srcRemoteRaw, dstHost, dstRemoteRaw string,
	jsonOut bool,
) int {
	relayClient, ok := runner.(clikit.TransferBatchRelayClient)
	if !ok {
		return rt.Fail(clikit.ExitGeneral, jsonOut, i18n.EF(clikit.ErrUnsupportedRunner, i18n.KeyCLICapabilityRequired, i18n.Str("capability", "TransferBatchRelayClient")))
	}
	srcPath, err := pathalg.ParseRemotePath(srcRemoteRaw)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidField, i18n.Msg("field", i18n.NewMessage(i18n.KeyCLIFieldRemoteSourcePath)), i18n.BoundStr("value", srcRemoteRaw)))
	}
	dstPath, err := pathalg.ParseRemotePath(dstRemoteRaw)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidField, i18n.Msg("field", i18n.NewMessage(i18n.KeyCLIFieldRemoteDestPath)), i18n.BoundStr("value", dstRemoteRaw)))
	}
	srcPriv, err := buildRelayEndpointPrivilege(parsed.priv, parsed.srcPrivKind)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	dstPriv, err := buildRelayEndpointPrivilege(parsed.priv, parsed.dstPrivKind)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	req := engine.RelayRemoteTransferRequest{
		SrcTarget: engine.TargetInput{
			TargetSpec:          srcHost,
			CLIOptions:          parsed.cliOpts,
			AllowDNSResolve:     true,
			AllowFullAdHocTier4: true,
		},
		SrcPath:      srcPath,
		SrcPrivilege: srcPriv,
		DstTarget: engine.TargetInput{
			TargetSpec:          dstHost,
			CLIOptions:          parsed.cliOpts,
			AllowDNSResolve:     true,
			AllowFullAdHocTier4: true,
		},
		DstPath:        dstPath,
		DstPrivilege:   dstPriv,
		Recursive:      parsed.recursive,
		ExpandIntoDir:  parsed.expandIntoDir,
		NoClobber:      parsed.noClobber,
		PreserveMode:   parsed.preserve,
		PreserveTimes:  parsed.preserve,
		SymlinkPolicy:  parsed.symlinkPolicy,
		ChunkSize:      parsed.chunkSize,
		MaxFiles:       parsed.maxFiles,
		MaxTotalBytes:  parsed.maxTotalBytes,
		ExpectedDigest: parsed.expectedDigest,
	}
	renderer := newTransferProgressRenderer(rt, parsed.isQuiet(), parsed.noProgress, jsonOut, srcHost+"->"+dstHost)
	var res engine.RelayRemoteTransferResult
	runErr := runWithTransferProgress(ctx, runner, renderer, func(runCtx context.Context, stream *events.OperationStream) error {
		req.OperationStream = stream
		var rErr error
		res, rErr = relayClient.RelayRemoteTransfer(runCtx, req)
		return rErr
	})
	if runErr != nil {
		return rt.Fail(clikit.ExitSSHError, jsonOut, runErr)
	}
	view := scpRelayView{
		OK:               true,
		Direction:        "relay",
		SrcTarget:        srcHost,
		SrcPath:          res.SrcPath,
		DstTarget:        dstHost,
		DstPath:          res.DstPath,
		FilesTransferred: res.FilesTransferred,
		DirsCreated:      res.DirsCreated,
		BytesTransferred: res.BytesTransferred,
		Digest:           res.Digest,
		ModTimePreserved: res.ModTimePreserved,
	}
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, view, func(w io.Writer) {
		_, _ = fmt.Fprintln(w, loc.T(
			i18n.KeyCLISCPRelayed,
			i18n.Int("files", res.FilesTransferred),
			i18n.Int64("bytes", res.BytesTransferred),
			i18n.BoundStr("src", srcHost+":"+res.SrcPath.String()),
			i18n.BoundStr("dst", dstHost+":"+res.DstPath.String()),
		))
	})
}

func buildRelayEndpointPrivilege(
	base clikit.PrivilegeFlags,
	override algebraic.Option[inventory.PrivilegePolicyKind],
) (engine.TransferPrivilegeOptions, error) {
	kind, hasOverride := override.Get()
	if !hasOverride {
		return clikit.ToTransferPrivilegeOptions(base), nil
	}
	if kind == inventory.PrivilegePolicyNone {
		return engine.TransferPrivilegeOptions{}, nil
	}
	polOpt, err := clikit.BuildOptionalPrivilegePolicy(kind.String(), base.NonInteractive, base.PromptPattern)
	if err != nil {
		return engine.TransferPrivilegeOptions{}, err
	}
	return engine.TransferPrivilegeOptions{
		Policy:         polOpt,
		TargetUser:     base.TargetUser,
		PasswordRef:    base.PasswordRef,
		PromptPassword: base.PromptPassword,
		Timeout:        base.Timeout,
		SFTPServerPath: base.SFTPServer,
	}, nil
}
