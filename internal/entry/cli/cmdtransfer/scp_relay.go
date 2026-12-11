package cmdtransfer

import (
	"context"
	"fmt"
	"io"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdtransfer/internal/xferfmt"
	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

type scpRelayView struct {
	OK               bool                              `json:"ok"`
	OperationID      security.OperationID              `json:"operation_id,omitzero"`
	TraceID          security.TraceID                  `json:"trace_id,omitzero"`
	Direction        string                            `json:"direction"`
	SrcTarget        string                            `json:"src_target"`
	SrcPath          pathalg.RemotePath                `json:"src_path"`
	DstTarget        string                            `json:"dst_target"`
	DstPath          pathalg.RemotePath                `json:"dst_path"`
	FilesTransferred int                               `json:"files_transferred"`
	DirsCreated      int                               `json:"dirs_created"`
	FilesSkipped     int                               `json:"files_skipped,omitzero"`
	BytesTransferred int64                             `json:"bytes_transferred"`
	Digest           algebraic.Option[security.Digest] `json:"digest,omitzero"`
	ModTimePreserved bool                              `json:"mod_time_preserved,omitzero"`
}

type relayTransferClient interface {
	RelayRemoteTransfer(ctx context.Context, req engine.RelayRemoteTransferRequest) (engine.RelayRemoteTransferResult, error)
}

var _ relayTransferClient = (*engine.TransferFacade)(nil)

func runSCPRelay(
	ctx context.Context,
	rt *clikit.Runtime,
	clients clikit.EngineClients,
	parsed scpArgs,
	srcHost, srcRemoteRaw, dstHost, dstRemoteRaw string,
	jsonOut bool,
) int {
	relayClient, err := clikit.RequireCap[relayTransferClient](clients.Transfer, "SCPClient")
	if err != nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, err)
	}
	srcPath, err := pathalg.ParseRemotePath(srcRemoteRaw)
	if err != nil {
		return rt.Fail(
			clikit.ExitUsage, jsonOut,
			i18n.WrapS(
				clikit.ErrUsage, err, i18n.KeyCLIInvalidField,
				i18n.Msg("field", i18n.NewMessage(i18n.KeyCLIFieldRemoteSourcePath)),
				i18n.BoundStr("value", srcRemoteRaw),
			),
		)
	}
	dstPath, err := pathalg.ParseRemotePath(dstRemoteRaw)
	if err != nil {
		return rt.Fail(
			clikit.ExitUsage, jsonOut,
			i18n.WrapS(
				clikit.ErrUsage, err, i18n.KeyCLIInvalidField,
				i18n.Msg("field", i18n.NewMessage(i18n.KeyCLIFieldRemoteDestPath)),
				i18n.BoundStr("value", dstRemoteRaw),
			),
		)
	}
	srcPriv, err := buildRelayEndpointPrivilege(parsed.priv, parsed.srcPrivKind)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	dstPriv, err := buildRelayEndpointPrivilege(parsed.priv, parsed.dstPrivKind)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	ov := resolveRuntimeOverwrite(rt, parsed.force, parsed.noClobber, parsed.recursive, jsonOut, parsed.cliOpts.BatchMode().OrElse(false))
	req := engine.RelayRemoteTransferRequest{
		SrcTarget: engine.TargetInput{
			TargetSpec:      srcHost,
			CLIOptions:      parsed.cliOpts,
			AllowDNSResolve: true,
			AllowAdHocRules: true,
		},
		SrcPath:      srcPath,
		SrcPrivilege: srcPriv,
		DstTarget: engine.TargetInput{
			TargetSpec:      dstHost,
			CLIOptions:      parsed.cliOpts,
			AllowDNSResolve: true,
			AllowAdHocRules: true,
		},
		DstPath:         dstPath,
		DstPrivilege:    dstPriv,
		Recursive:       parsed.recursive,
		ExpandIntoDir:   parsed.expandIntoDir,
		NoClobber:       ov.NoClobber,
		OverwritePolicy: ov.Policy,
		PreserveMode:    parsed.preserve,
		PreserveTimes:   parsed.preserve,
		SymlinkPolicy:   parsed.symlinkPolicy,
		ChunkSize:       parsed.chunkSize,
		MaxFiles:        parsed.maxFiles,
		MaxTotalBytes:   parsed.maxTotalBytes,
		ExpectedDigest:  parsed.expectedDigest,
	}
	renderer := newTransferProgressRenderer(rt, parsed.isQuiet(), parsed.noProgress, jsonOut, srcHost+"->"+dstHost)
	var res engine.RelayRemoteTransferResult
	trace, runErr := runWithTransferProgress(ctx, clients.Streams, renderer, jsonOut, func(runCtx context.Context, stream *events.OperationStream) error {
		req.OperationStream = stream
		var rErr error
		res, rErr = relayClient.RelayRemoteTransfer(runCtx, req)
		return rErr
	})
	if runErr != nil {
		if domi18n.HasErrorID(runErr, domi18n.KeyUCTransferRelayDestParentMissing) {
			parent := dstPath.Dir()
			if parent.IsValid() && parent.String() != "." {
				runErr = i18n.Wrap(runErr, i18n.KeyCLISCPRelayDestParentHint,
					i18n.BoundStr("dst", dstHost), i18n.BoundStr("parent", parent.String()))
			}
		}
		return failTransferErrWithTrace(rt, clikit.ExitSSHError, jsonOut, false, trace, runErr)
	}
	view := scpRelayView{
		OK:               true,
		OperationID:      trace.OperationID,
		TraceID:          trace.TraceID,
		Direction:        "relay",
		SrcTarget:        srcHost,
		SrcPath:          res.SrcPath,
		DstTarget:        dstHost,
		DstPath:          res.DstPath,
		FilesTransferred: res.FilesTransferred,
		DirsCreated:      res.DirsCreated,
		FilesSkipped:     res.FilesSkipped,
		BytesTransferred: res.BytesTransferred,
		Digest:           res.Digest,
		ModTimePreserved: res.ModTimePreserved,
	}
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, view, func(w io.Writer) {
		st := rt.StdoutStyle(false)
		_, _ = fmt.Fprintln(w, loc.T(
			i18n.KeyCLISCPRelayed,
			i18n.Str("files", xferfmt.FormatPositiveCount(res.FilesTransferred, st, termstyle.RoleSuccess)),
			i18n.Str("bytes", st.Success(termkit.FormatIEC(res.BytesTransferred))),
			i18n.BoundStr("src", xferfmt.PaintParam(st, termstyle.RoleAccent, srcHost+":"+res.SrcPath.String())),
			i18n.BoundStr("dst", xferfmt.PaintParam(st, termstyle.RoleAccent, dstHost+":"+res.DstPath.String())),
		))
		if res.FilesSkipped > 0 {
			_, _ = fmt.Fprintln(w, st.Warn(loc.T(i18n.KeyCLISCPFilesSkipped, i18n.Int("count", res.FilesSkipped))))
		}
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
		nonePol, err := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicyNone})
		if err != nil {
			return engine.TransferPrivilegeOptions{}, err
		}
		return engine.TransferPrivilegeOptions{Policy: algebraic.Some(nonePol)}, nil
	}
	polOpt, err := clikit.BuildOptionalPrivilegePolicy(kind.String(), base.NonInteractive, base.PromptPattern)
	if err != nil {
		return engine.TransferPrivilegeOptions{}, err
	}
	return engine.TransferPrivilegeOptions{
		Policy:         polOpt,
		TargetUser:     base.TargetUser,
		PasswordRef:    base.PasswordRef,
		PromptMode:     base.PromptMode(),
		Timeout:        base.Timeout,
		SFTPServerPath: base.SFTPServer,
	}, nil
}
