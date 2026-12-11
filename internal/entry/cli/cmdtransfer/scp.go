package cmdtransfer

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/clispec"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdtransfer/internal/xferfmt"
	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
	"github.com/wentf9/xops-cli/internal/entry/internal/xferpolicy"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

type scpUploadView struct {
	OK                bool                 `json:"ok"`
	OperationID       security.OperationID `json:"operation_id,omitzero"`
	TraceID           security.TraceID     `json:"trace_id,omitzero"`
	Direction         string               `json:"direction"`
	Target            string               `json:"target"`
	RemotePath        pathalg.RemotePath   `json:"remote_path"`
	FilesUploaded     int                  `json:"files_uploaded"`
	DirsCreated       int                  `json:"dirs_created"`
	SymlinksSkipped   int                  `json:"symlinks_skipped,omitzero"`
	FilesSkipped      int                  `json:"files_skipped,omitzero"`
	BytesTransferred  int64                `json:"bytes_transferred"`
	ResumedBytes      int64                `json:"resumed_bytes,omitzero"`
	ChunksTransferred int64                `json:"chunks_transferred"`
	Digest            string               `json:"digest,omitzero"`
	ModTimePreserved  bool                 `json:"mod_time_preserved,omitzero"`
}

type scpDownloadView struct {
	OK                bool                              `json:"ok"`
	OperationID       security.OperationID              `json:"operation_id,omitzero"`
	TraceID           security.TraceID                  `json:"trace_id,omitzero"`
	Direction         string                            `json:"direction"`
	Target            string                            `json:"target"`
	LocalRoot         pathalg.LocalDir                  `json:"local_root"`
	LocalDest         pathalg.LocalRootedDest           `json:"local_dest"`
	FilesDownloaded   int                               `json:"files_downloaded"`
	DirsCreated       int                               `json:"dirs_created"`
	SymlinksCreated   int                               `json:"symlinks_created,omitzero"`
	SymlinksSkipped   int                               `json:"symlinks_skipped,omitzero"`
	FilesSkipped      int                               `json:"files_skipped,omitzero"`
	BytesTransferred  int64                             `json:"bytes_transferred"`
	ResumedBytes      int64                             `json:"resumed_bytes,omitzero"`
	ChunksTransferred int64                             `json:"chunks_transferred"`
	Digest            algebraic.Option[security.Digest] `json:"digest,omitzero"`
	ModTimePreserved  bool                              `json:"mod_time_preserved,omitzero"`
}

func RunSCP(ctx context.Context, rt *clikit.Runtime, args []string) int {
	return runSCPWithBatchResolver(ctx, rt, args, nil)
}

func runSCPWithBatchResolver(ctx context.Context, rt *clikit.Runtime, args []string, batchResolver batchSCPTargetResolver) int {
	rt = rt.WithCommandPath("scp")
	parsed, err := parseSCPArgs(args)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSONForSpec(clispec.SCP(), args), err)
	}
	rt = rt.WithCommon(parsed.common)
	if parsed.common.ShowHelp {
		_, _ = io.WriteString(rt.Stdout, SCPHelpText(rt.Loc()))
		return clikit.ExitOK
	}
	jsonOut := rt.EffectiveJSONFromCommon(parsed.common)
	route, err := resolveSCPRoute(parsed)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	initOpts := rt.EffectiveInitOptionsFromCommon(parsed.common)
	return rt.WithEngineDiagnostic(ctx, initOpts, parsed.diag, clikit.ExitSSHError, jsonOut, func(scopedRT *clikit.Runtime, clients clikit.EngineClients) int {
		if parsed.isBatch() {
			return runBatchSCPUpload(ctx, scopedRT, clients, parsed, jsonOut, batchResolver)
		}
		if route.srcIsRemote && route.dstIsRemote {
			return runSCPRelay(ctx, scopedRT, clients, parsed, route.srcHost, route.srcRemote, route.dstHost, route.dstRemote, jsonOut)
		}
		client, err := clikit.RequireCap[scpTransferClient](clients.Transfer, "SCPClient")
		if err != nil {
			return scopedRT.Fail(clikit.ExitGeneral, jsonOut, err)
		}
		if route.dstIsRemote {
			return runSCPUpload(ctx, scopedRT, clients, client, parsed, parsed.srcRaw, route.dstHost, route.dstRemote, jsonOut)
		}
		return runSCPDownload(ctx, scopedRT, clients, client, parsed, route.srcHost, route.srcRemote, parsed.dstRaw, jsonOut)
	})
}

func validateSCPRoute(parsed scpArgs, srcIsRemote, dstIsRemote bool) error {
	isRelay := !parsed.isBatch() && srcIsRemote && dstIsRemote
	if parsed.remember.Enabled && (parsed.isBatch() || isRelay) {
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIRememberSCPModeConflict)
	}
	if err := validateSCPRelayPrivFlags(parsed, isRelay); err != nil {
		return err
	}
	if parsed.isBatch() {
		if srcIsRemote || dstIsRemote {
			return i18n.EF(clikit.ErrUsage, i18n.KeyCLISCPBatchRemoteConflict)
		}
		return nil
	}
	if !srcIsRemote && !dstIsRemote {
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLISCPEndpointMismatch)
	}
	if parsed.hasExclusions() && srcIsRemote {
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLISCPBatchRemoteConflict)
	}
	return nil
}

func validateSCPRelayPrivFlags(parsed scpArgs, isRelay bool) error {
	if isRelay {
		return nil
	}
	if parsed.srcPrivKind.IsSome() {
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLISCPRelayFlagConflict, i18n.Str("flag", "--src-privilege"))
	}
	if parsed.dstPrivKind.IsSome() {
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLISCPRelayFlagConflict, i18n.Str("flag", "--dst-privilege"))
	}
	return nil
}

func runSCPUpload(ctx context.Context, rt *clikit.Runtime, clients clikit.EngineClients, client scpTransferClient, parsed scpArgs, localRaw, targetHost, remoteRaw string, jsonOut bool) int {
	srcSpec, err := buildUploadSource(rt, parsed, localRaw)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	remotePath, err := pathalg.ParseRemotePath(remoteRaw)
	if err != nil {
		return rt.Fail(
			clikit.ExitUsage, jsonOut,
			i18n.WrapS(
				clikit.ErrUsage, err, i18n.KeyCLIInvalidField,
				i18n.Msg("field", i18n.NewMessage(i18n.KeyCLIFieldRemoteDestPath)),
				i18n.BoundStr("value", remoteRaw),
			),
		)
	}
	if parsed.hasExclusions() {
		if failCode, exErr := checkSingleSCPUploadExclusions(ctx, clients, parsed, targetHost); exErr != nil {
			return rt.Fail(failCode, jsonOut, exErr)
		}
	}
	remCall := clikit.RememberCallOptionsForRuntime(rt, parsed.remember)
	ov := resolveRuntimeOverwrite(rt, parsed.force, parsed.noClobber, parsed.recursive, jsonOut, parsed.cliOpts.BatchMode().OrElse(false))
	req := engine.SCPUploadRequest{
		RemoteCall: engine.RemoteCall{
			TargetInput: engine.TargetInput{
				TargetSpec:      targetHost,
				CLIOptions:      parsed.cliOpts,
				AllowDNSResolve: true,
				AllowAdHocRules: true,
			},
			CallOptions: remCall.CallOptions(),
		},
		Privilege:       clikit.ToTransferPrivilegeOptions(parsed.priv),
		Source:          srcSpec,
		RemoteDest:      remotePath,
		Recursive:       parsed.recursive,
		ExpandIntoDir:   parsed.expandIntoDir,
		NoClobber:       ov.NoClobber,
		OverwritePolicy: ov.Policy,
		Resume:          parsed.resume,
		PreserveMode:    parsed.preserve,
		PreserveTimes:   parsed.preserve,
		SymlinkPolicy:   parsed.symlinkPolicy,
		Perm:            parsed.perm,
		ChunkSize:       parsed.chunkSize,
		Concurrency:     parsed.concurrency,
		MaxFiles:        parsed.maxFiles,
		MaxTotalBytes:   parsed.maxTotalBytes,
		ExpectedDigest:  parsed.expectedDigest,
	}
	renderer := newTransferProgressRenderer(rt, parsed.isQuiet(), parsed.noProgress, jsonOut, targetHost+":"+remotePath.String())
	var res engine.SCPUploadResult
	trace, err := runWithTransferProgress(ctx, clients.Streams, renderer, jsonOut, func(runCtx context.Context, stream *events.OperationStream) error {
		req.OperationStream = stream
		var uErr error
		res, uErr = client.SCPUpload(runCtx, req)
		return uErr
	})
	if err != nil {
		return failTransferErrWithTrace(rt, clikit.ExitSSHError, jsonOut, false, trace, err)
	}
	view := scpUploadView{
		OK:                true,
		OperationID:       trace.OperationID,
		TraceID:           trace.TraceID,
		Direction:         "upload",
		Target:            targetHost,
		RemotePath:        res.RemotePath,
		FilesUploaded:     res.FilesUploaded,
		DirsCreated:       res.DirsCreated,
		SymlinksSkipped:   res.SymlinksSkipped,
		FilesSkipped:      res.FilesSkipped,
		BytesTransferred:  res.BytesTransferred,
		ResumedBytes:      res.ResumedBytes,
		ChunksTransferred: res.ChunksTransferred,
		Digest:            res.Digest.String(),
		ModTimePreserved:  res.ModTimePreserved,
	}
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, view, func(w io.Writer) {
		st := rt.StdoutStyle(false)
		line := loc.T(
			i18n.KeyCLISCPUploaded,
			i18n.Int("files", res.FilesUploaded),
			i18n.Str("bytes", termkit.FormatIEC(res.BytesTransferred)),
			i18n.BoundStr("target", xferfmt.PaintParam(st, termstyle.RoleAccent, targetHost)),
			i18n.BoundStr("path", xferfmt.SanitizeParam(st, res.RemotePath.String())),
		)
		_, _ = fmt.Fprintln(w, xferfmt.StyleBeforeArrow(line, st, termstyle.RoleSuccess))
		writeSCPSkipSummary(w, loc, st, res.SymlinksSkipped, res.FilesSkipped)
	})
}

func runSCPDownload(ctx context.Context, rt *clikit.Runtime, clients clikit.EngineClients, client scpTransferClient, parsed scpArgs, targetHost, remoteRaw, localRaw string, jsonOut bool) int {
	if parsed.symlinkPolicy == pathalg.SymlinkFollowOperatorSource {
		return rt.Fail(clikit.ExitUsage, jsonOut, i18n.EF(clikit.ErrUsage, i18n.KeyCLISCPDownloadSymlinkPolicy))
	}
	remotePath, err := pathalg.ParseRemotePath(remoteRaw)
	if err != nil {
		return rt.Fail(
			clikit.ExitUsage, jsonOut,
			i18n.WrapS(
				clikit.ErrUsage, err, i18n.KeyCLIInvalidField,
				i18n.Msg("field", i18n.NewMessage(i18n.KeyCLIFieldRemoteSourcePath)),
				i18n.BoundStr("value", remoteRaw),
			),
		)
	}
	localRoot, localDest, err := resolveDownloadTarget(rt, parsed.localRoot, localRaw, remotePath)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	remCall := clikit.RememberCallOptionsForRuntime(rt, parsed.remember)
	ov := resolveRuntimeOverwrite(rt, parsed.force, parsed.noClobber, parsed.recursive, jsonOut, parsed.cliOpts.BatchMode().OrElse(false))
	req := engine.SCPDownloadRequest{
		RemoteCall: engine.RemoteCall{
			TargetInput: engine.TargetInput{
				TargetSpec:      targetHost,
				CLIOptions:      parsed.cliOpts,
				AllowDNSResolve: true,
				AllowAdHocRules: true,
			},
			CallOptions: remCall.CallOptions(),
		},
		Privilege:       clikit.ToTransferPrivilegeOptions(parsed.priv),
		RemoteSource:    remotePath,
		LocalRoot:       localRoot,
		LocalDest:       localDest,
		Recursive:       parsed.recursive,
		NoClobber:       ov.NoClobber,
		OverwritePolicy: ov.Policy,
		Resume:          parsed.resume,
		PreserveTimes:   parsed.preserve,
		SymlinkPolicy:   parsed.symlinkPolicy,
		ChunkSize:       parsed.chunkSize,
		Concurrency:     parsed.concurrency,
		MaxFiles:        parsed.maxFiles,
		MaxTotalBytes:   parsed.maxTotalBytes,
		ExpectedDigest:  parsed.expectedDigest,
	}
	renderer := newTransferProgressRenderer(rt, parsed.isQuiet(), parsed.noProgress, jsonOut, targetHost+":"+remotePath.String())
	var res engine.SCPDownloadResult
	trace, err := runWithTransferProgress(ctx, clients.Streams, renderer, jsonOut, func(runCtx context.Context, stream *events.OperationStream) error {
		req.OperationStream = stream
		var dErr error
		res, dErr = client.SCPDownload(runCtx, req)
		return dErr
	})
	if err != nil {
		return failTransferErrWithTrace(rt, clikit.ExitSSHError, jsonOut, true, trace, err)
	}
	view := scpDownloadView{
		OK:                true,
		OperationID:       trace.OperationID,
		TraceID:           trace.TraceID,
		Direction:         "download",
		Target:            targetHost,
		LocalRoot:         localRoot,
		LocalDest:         res.LocalDest,
		FilesDownloaded:   res.FilesDownloaded,
		DirsCreated:       res.DirsCreated,
		SymlinksCreated:   res.SymlinksCreated,
		SymlinksSkipped:   res.SymlinksSkipped,
		FilesSkipped:      res.FilesSkipped,
		BytesTransferred:  res.BytesTransferred,
		ResumedBytes:      res.ResumedBytes,
		ChunksTransferred: res.ChunksTransferred,
		Digest:            res.Digest,
		ModTimePreserved:  res.ModTimePreserved,
	}
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, view, func(w io.Writer) {
		st := rt.StdoutStyle(false)
		line := loc.T(
			i18n.KeyCLISCPDownloaded,
			i18n.Int("files", res.FilesDownloaded),
			i18n.Str("bytes", termkit.FormatIEC(res.BytesTransferred)),
			i18n.BoundStr("root", xferfmt.SanitizeParam(st, localRoot.String())),
			i18n.BoundStr("dest", xferfmt.SanitizeParam(st, res.LocalDest.String())),
		)
		_, _ = fmt.Fprintln(w, xferfmt.StyleArrowSplit(line, st, termstyle.RoleSuccess, termstyle.RoleAccent))
		writeSCPSkipSummary(w, loc, st, res.SymlinksSkipped, res.FilesSkipped)
	})
}

func writeSCPSkipSummary(w io.Writer, loc *i18n.Localizer, st termstyle.Styler, symlinksSkipped, filesSkipped int) {
	if symlinksSkipped > 0 {
		_, _ = fmt.Fprintln(w, st.Warn(loc.T(i18n.KeyCLISCPSymlinksSkipped, i18n.Int("count", symlinksSkipped))))
	}
	if filesSkipped > 0 {
		_, _ = fmt.Fprintln(w, st.Warn(loc.T(i18n.KeyCLISCPFilesSkipped, i18n.Int("count", filesSkipped))))
	}
}

func failTransferErrWithTrace(rt *clikit.Runtime, code int, jsonOut, isDownload bool, trace clikit.OperationTrace, err error) int {
	exitCode := rt.FailWithTrace(code, jsonOut, trace, err)
	if jsonOut {
		return exitCode
	}
	errSt := rt.StderrStyle(false)
	if errors.Is(err, engine.ErrSymlinkRejected) {
		hintKey := i18n.KeyCLISCPUploadSymlinkHint
		if isDownload {
			hintKey = i18n.KeyCLISCPDownloadSymlinkHint
		}
		_, _ = fmt.Fprintln(rt.Stderr, errSt.Hint(rt.Loc().T(hintKey)))
	}
	if errors.Is(err, engine.ErrAlreadyExists) {
		_, _ = fmt.Fprintln(rt.Stderr, errSt.Hint(rt.Loc().T(i18n.KeyCLIHintSCPOverwrite)))
	}
	return exitCode
}

func buildUploadSource(rt *clikit.Runtime, parsed scpArgs, localRaw string) (src engine.LocalUploadSource, err error) {
	if parsed.symlinkPolicy == pathalg.SymlinkFollow {
		return src, i18n.EF(clikit.ErrUsage, i18n.KeyCLISCPUploadSymlinkPolicy)
	}
	if parsed.recursive && parsed.symlinkPolicy != pathalg.SymlinkReject && parsed.symlinkPolicy != pathalg.SymlinkSkip {
		return src, i18n.EF(clikit.ErrUsage, i18n.KeyCLISCPRecursiveSymlinkPolicy)
	}
	if root, ok := parsed.localRoot.Get(); ok {
		rel, pErr := pathalg.ParseLocalRootedDestFor(normalizeLocalRootedRel(localRaw), engine.HostLocalPathFlavor())
		if pErr != nil {
			return src, i18n.WrapS(clikit.ErrUsage, pErr, i18n.KeyCLISCPLocalRootRelative)
		}
		return engine.NewScopedUploadSource(root, rel)
	}
	if parsed.recursive {
		root, rel, rErr := resolveScopedRecursiveUploadSource(rt, localRaw)
		if rErr != nil {
			return src, rErr
		}
		return engine.NewScopedUploadSource(root, rel)
	}
	srcPath, pErr := pathalg.ParseLocalSourcePathFor(localRaw, engine.HostLocalPathFlavor())
	if pErr != nil {
		return src, i18n.WrapS(clikit.ErrUsage, pErr, i18n.KeyCLIInvalidField, i18n.Msg("field", i18n.NewMessage(i18n.KeyCLIFieldLocalSourcePath)), i18n.BoundStr("value", localRaw))
	}
	opPolicy := parsed.symlinkPolicy
	if opPolicy == pathalg.SymlinkSkip {
		opPolicy = pathalg.SymlinkReject
	}
	return engine.NewOperatorUploadSource(srcPath, opPolicy)
}

func resolveScopedRecursiveUploadSource(rt *clikit.Runtime, localRaw string) (root pathalg.LocalDir, rel pathalg.LocalRootedDest, err error) {
	wd, wErr := resolveWorkDirOrDot(rt)
	if wErr != nil {
		return root, rel, wErr
	}
	root, rel, err = xferpolicy.AnchorRecursiveSourceFor(wd, localRaw, engine.HostLocalPathFlavor(), clikit.ErrUsage)
	if err != nil {
		if domi18n.HasErrorID(err, i18n.KeyCLISCPRecursiveDotAbs) {
			return root, rel, err
		}
		return root, rel, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidField, i18n.Msg("field", i18n.NewMessage(i18n.KeyCLIFieldLocalSourcePath)), i18n.BoundStr("value", localRaw))
	}
	return root, rel, nil
}

func normalizeLocalRootedRel(raw string) string {
	s := strings.ReplaceAll(strings.TrimSpace(raw), `\`, "/")
	for strings.HasPrefix(s, "./") {
		s = strings.TrimPrefix(s, "./")
	}
	return strings.TrimSuffix(s, "/")
}

func resolveDownloadTarget(
	rt *clikit.Runtime,
	rootOpt algebraic.Option[pathalg.LocalDir],
	localRaw string,
	remotePath pathalg.RemotePath,
) (root pathalg.LocalDir, dest pathalg.LocalRootedDest, err error) {
	if fixedRoot, ok := rootOpt.Get(); ok {
		return resolveRootedDownload(fixedRoot, localRaw, remotePath)
	}
	wd, wErr := resolveWorkDirOrDot(rt)
	if wErr != nil {
		return root, dest, wErr
	}
	root, dest, err = xferpolicy.AnchorOperatorDownloadFor(wd, remotePath, localRaw, engine.HostLocalPathFlavor(), clikit.ErrUsage)
	if err != nil {
		if domi18n.HasErrorID(err, i18n.KeySFTPCannotInferLocalName) {
			return root, dest, err
		}
		return root, dest, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidField, i18n.Msg("field", i18n.NewMessage(i18n.KeyCLIFieldLocalDestPath)), i18n.BoundStr("value", localRaw))
	}
	return root, dest, nil
}

func resolveRootedDownload(fixedRoot pathalg.LocalDir, localRaw string, remotePath pathalg.RemotePath) (root pathalg.LocalDir, dest pathalg.LocalRootedDest, err error) {
	relRaw, rErr := resolveLocalRelName(localRaw, remotePath)
	if rErr != nil {
		return root, dest, rErr
	}
	d, dErr := pathalg.ParseLocalRootedDestFor(normalizeLocalRootedRel(relRaw), engine.HostLocalPathFlavor())
	if dErr != nil {
		return root, dest, i18n.WrapS(clikit.ErrUsage, dErr, i18n.KeyCLIInvalidField, i18n.Msg("field", i18n.NewMessage(i18n.KeyCLIFieldLocalDestRelPath)), i18n.BoundStr("value", localRaw))
	}
	return fixedRoot, d, nil
}

func resolveLocalRelName(localRaw string, remotePath pathalg.RemotePath) (string, error) {
	relRaw := strings.TrimSpace(localRaw)
	if relRaw != "." && relRaw != "./" {
		return relRaw, nil
	}
	base, ok := remotePath.Base()
	if !ok {
		return "", i18n.EF(clikit.ErrUsage, i18n.KeyCLISCPNoRemoteBase, i18n.BoundStr("path", remotePath.String()))
	}
	return base.String(), nil
}

// resolveRuntimeOverwrite 结合 stdin TTY 态求解覆盖策略，防止 `</dev/null` 等非 TTY 重定向场景穿透到控制终端弹窗阻塞。
func resolveRuntimeOverwrite(rt *clikit.Runtime, force, noClobber, recursive, jsonOut, batchMode bool) xferpolicy.OverwriteResolution {
	return xferpolicy.ResolveOverwrite(xferpolicy.OverwriteInput{
		Force:          force,
		NoClobber:      noClobber,
		Recursive:      recursive,
		NonInteractive: jsonOut || batchMode || rt == nil || !rt.IsStdinTTY(),
	})
}

func resolveWorkDirOrDot(rt *clikit.Runtime) (pathalg.LocalDir, error) {
	if rt.Hooks.ResolveWorkDir != nil {
		return rt.Hooks.ResolveWorkDir()
	}
	return pathalg.ParseLocalDirFor(".", engine.HostLocalPathFlavor())
}
